// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::interactive::{self, prompt_master_password};
use crate::totp::{self, TotpEntry};
use crate::vault::{self, Credential, VaultGuard};
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[arg(short, long, global = true, value_name = "PATH")]
    vault_path: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    #[command(about = "Initialize the vault with a master password")]
    Init {
        #[arg(help = "Master password (prompted silently if omitted)")]
        password: Option<String>,
    },
    #[command(about = "Add a new credential")]
    Add {
        #[arg(help = "Service name")]
        service: String,
        #[arg(help = "Username")]
        username: String,
        #[arg(
            help = "Password (prompted silently if not provided)",
            allow_hyphen_values = true
        )]
        password: Option<String>,
        #[arg(short, long, action = clap::ArgAction::SetTrue, help = "Generate a secure random password")]
        generate: bool,
    },
    #[command(about = "Get a credential password")]
    Get {
        #[arg(help = "Service name")]
        service: String,
        #[arg(short, long, action = clap::ArgAction::SetTrue, help = "Copy to clipboard")]
        copy: bool,
    },
    #[command(about = "List all stored services")]
    List,
    #[command(about = "Delete a credential")]
    Delete {
        #[arg(help = "Service name")]
        service: String,
    },
    #[command(about = "Enroll TOTP for a service (from raw base32 secret or otpauth URI)")]
    OtpAdd {
        #[arg(help = "Service name")]
        service: String,
        #[arg(long, help = "Secret as Base32 string or otpauth URI")]
        secret: Option<String>,
        #[arg(long, help = "OTPAUTH URI")]
        uri: Option<String>,
        #[arg(long, help = "Number of digits (6 or 8), defaults to 6")]
        digits: Option<u32>,
        #[arg(long, help = "Period in seconds, defaults to 30")]
        period: Option<u64>,
        #[arg(
            long,
            help = "Hash algorithm, one of sha1/sha256/sha512, defaults to sha1"
        )]
        algorithm: Option<String>,
    },
    #[command(about = "Get current TOTP code for a service")]
    OtpGet {
        #[arg(help = "Service name")]
        service: String,
        #[arg(short, long, action = clap::ArgAction::SetTrue, help = "Copy to clipboard")]
        copy: bool,
    },
    #[command(about = "List TOTP entries")]
    OtpList,
    #[command(about = "Remove TOTP configuration for a service")]
    OtpRemove {
        #[arg(help = "Service name")]
        service: String,
    },
    #[command(about = "Migrate a legacy vault into a new encrypted vault without overwriting")]
    MigrateLegacy {
        #[arg(help = "Legacy vault source (defaults to ~/.local/share/rust-pass/vault.enc)")]
        source: Option<PathBuf>,
    },
}

pub fn run() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let kind = error.kind();
            let exit_code = error.exit_code();
            error.print()?;
            if matches!(
                kind,
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return Ok(());
            }
            std::process::exit(exit_code);
        }
    };
    let vault_path = vault::resolve_vault_path(cli.vault_path.as_deref())?;
    let Some(command) = cli.command else {
        return interactive::run(&vault_path);
    };

    match command {
        Commands::Init { password } => {
            let password = match password {
                Some(password) => Zeroizing::new(password),
                None => interactive::prompt_new_master_password()?,
            };
            VaultGuard::init(&vault_path, password.as_str())?;
            println!("Vault initialized at {}", vault_path.display());
        }
        Commands::Add {
            service,
            username,
            password,
            generate,
        } => add_credential(&vault_path, &service, &username, password, generate)?,
        Commands::Get { service, copy } => get_credential(&vault_path, &service, copy)?,
        Commands::List => list_credentials(&vault_path)?,
        Commands::Delete { service } => delete_credential(&vault_path, &service)?,
        Commands::OtpAdd {
            service,
            secret,
            uri,
            digits,
            period,
            algorithm,
            ..
        } => add_totp_entry(
            &vault_path,
            &service,
            secret.map(Zeroizing::new),
            uri.map(Zeroizing::new),
            digits,
            period,
            algorithm,
        )?,
        Commands::OtpGet { service, copy } => get_totp_code(&vault_path, &service, copy)?,
        Commands::OtpList => list_totps(&vault_path)?,
        Commands::OtpRemove { service } => remove_totp(&vault_path, &service)?,
        Commands::MigrateLegacy { source } => migrate_legacy(&vault_path, source)?,
    }
    Ok(())
}

fn add_credential(
    vault_path: &std::path::Path,
    service: &str,
    username: &str,
    password: Option<String>,
    generate: bool,
) -> Result<()> {
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    if session
        .vault
        .credentials
        .iter()
        .any(|credential| credential.service == service)
    {
        return Err(anyhow!("Service '{service}' already exists"));
    }
    let password_value = if generate {
        interactive::generate_secure_password()?
    } else if let Some(password) = password {
        Zeroizing::new(password)
    } else {
        interactive::prompt_password("Enter password: ")?
    };
    let credential = Credential {
        service: service.to_string(),
        username: username.to_string(),
        password: password_value.as_str().to_string(),
    };
    session.mutate(|vault| {
        if vault
            .credentials
            .iter()
            .any(|existing| existing.service == service)
        {
            return Err(anyhow!("Service '{service}' already exists"));
        }
        vault.credentials.push(credential);
        Ok(())
    })?;
    println!("Credential added for service: {service}");
    Ok(())
}

fn get_credential(vault_path: &std::path::Path, service: &str, copy: bool) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    let password = {
        let credential = session
            .vault
            .credentials
            .iter()
            .find(|credential| credential.service == service)
            .ok_or_else(|| anyhow!("Service '{service}' not found"))?;
        Zeroizing::new(credential.password.clone())
    };
    if copy {
        crate::clipboard::copy_to_clipboard(password.as_str())?;
        println!("Password copied to clipboard");
    } else if !std::io::stdout().is_terminal() {
        println!("{}", password.as_str());
    } else {
        println!("Password for '{service}': {}", password.as_str());
    }
    Ok(())
}

fn list_credentials(vault_path: &std::path::Path) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    println!("Stored services:");
    for credential in &session.vault.credentials {
        println!("  - {}", credential.service);
    }
    Ok(())
}

fn delete_credential(vault_path: &std::path::Path, service: &str) -> Result<()> {
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    session.mutate(|vault| {
        let index = vault
            .credentials
            .iter()
            .position(|credential| credential.service == service)
            .ok_or_else(|| anyhow!("Service '{service}' not found"))?;
        vault.credentials.remove(index);
        Ok(())
    })?;
    println!("Credential deleted for service: {service}");
    Ok(())
}

fn add_totp_entry(
    vault_path: &std::path::Path,
    service: &str,
    secret: Option<Zeroizing<String>>,
    uri: Option<Zeroizing<String>>,
    digits: Option<u32>,
    period: Option<u64>,
    algorithm: Option<String>,
) -> Result<()> {
    if let Some(digits) = digits {
        if digits != 6 && digits != 8 {
            return Err(anyhow!("invalid digits: must be 6 or 8"));
        }
    }
    if period == Some(0) {
        return Err(anyhow!("period must be non-zero"));
    }
    if let Some(algorithm) = &algorithm {
        totp::Algorithm::from_str_value(algorithm)?;
    }
    if let Some(uri) = &uri {
        totp::parse_otpauth_uri(uri.as_str())?;
    } else if let Some(secret) = &secret {
        totp::parse_secret_or_uri(secret.as_str())?;
    }
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    if session
        .vault
        .totps
        .iter()
        .any(|entry| entry.service == service)
    {
        return Err(anyhow!("TOTP already configured for service '{service}'"));
    }

    let mut config = if let Some(uri) = uri {
        totp::parse_otpauth_uri(uri.as_str())?
    } else if let Some(secret) = secret {
        totp::parse_secret_or_uri(secret.as_str())?
    } else {
        let input = interactive::prompt_password("Enter TOTP secret (Base32) or otpauth URI: ")?;
        totp::parse_secret_or_uri(input.as_str())?
    };
    if let Some(digits) = digits {
        config.digits = digits;
    }
    if let Some(period) = period {
        config.period = period;
    }
    if let Some(algorithm) = algorithm {
        config.algorithm = totp::Algorithm::from_str_value(&algorithm)?;
    }
    config.validate()?;

    let entry = TotpEntry {
        service: service.to_string(),
        digits: config.digits,
        period: config.period,
        algorithm: config.algorithm,
        issuer: config.issuer.clone(),
        account: config.account.clone(),
        secret: config.secret.clone(),
    };
    drop(config);
    session.mutate(|vault| {
        if vault
            .totps
            .iter()
            .any(|existing| existing.service == service)
        {
            return Err(anyhow!("TOTP already configured for service '{service}'"));
        }
        vault.totps.push(entry);
        Ok(())
    })?;
    println!("TOTP added for '{service}'.");
    Ok(())
}

fn get_totp_code(vault_path: &std::path::Path, service: &str, copy: bool) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    let entry = session
        .vault
        .totps
        .iter()
        .find(|entry| entry.service == service)
        .ok_or_else(|| anyhow!("No TOTP configured for service '{service}'"))?;
    let config = entry.config();
    let now = totp::current_timestamp()?;
    let code = totp::totp_at(&config, now)?;
    let remaining = totp::remaining_seconds(config.period, now)?;
    if copy {
        crate::clipboard::copy_to_clipboard(&code)?;
        println!("OTP code copied to clipboard (expires in {remaining}s)");
    } else if !std::io::stdout().is_terminal() {
        println!("{code}");
    } else {
        println!("{code} (expires in {remaining}s)");
    }
    Ok(())
}

fn list_totps(vault_path: &std::path::Path) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    println!("TOTP-configured services ({}):", session.vault.totps.len());
    for entry in &session.vault.totps {
        let issuer = entry.issuer.as_deref().unwrap_or("");
        let account = entry.account.as_deref().unwrap_or("");
        let label = if !issuer.is_empty() && !account.is_empty() {
            format!(" ({issuer}:{account})")
        } else if !issuer.is_empty() {
            format!(" (issuer: {issuer})")
        } else if !account.is_empty() {
            format!(" (account: {account})")
        } else {
            String::new()
        };
        println!(
            "  - {}{} [digits={} period={} alg={:?}]",
            entry.service, label, entry.digits, entry.period, entry.algorithm
        );
    }
    Ok(())
}

fn remove_totp(vault_path: &std::path::Path, service: &str) -> Result<()> {
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    session.mutate(|vault| {
        let index = vault
            .totps
            .iter()
            .position(|entry| entry.service == service)
            .ok_or_else(|| anyhow!("No TOTP configured for service '{service}'"))?;
        vault.totps.remove(index);
        Ok(())
    })?;
    println!("TOTP removed for '{service}'.");
    Ok(())
}

fn migrate_legacy(destination: &std::path::Path, source: Option<PathBuf>) -> Result<()> {
    let source = match source {
        Some(source) => vault::expand_path(source)?,
        None => vault::home_dir()?
            .join(".local")
            .join("share")
            .join("rust-pass")
            .join("vault.enc"),
    };
    let master_password = prompt_master_password()?;
    vault::migrate_legacy(&source, destination, master_password.as_str())?;
    println!("Migrated legacy vault to {}", destination.display());
    Ok(())
}
