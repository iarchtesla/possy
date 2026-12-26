// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::interactive::{self, prompt_master_password};
use crate::totp::{self, TotpEntry};
use crate::vault::{self, Credential, VaultGuard};
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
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
        #[arg(help = "Master password (exposed in process arguments; omit to prompt silently)")]
        password: Option<String>,
    },
    #[command(about = "Add a new credential")]
    Add {
        #[arg(help = "Service name")]
        service: String,
        #[arg(help = "Username")]
        username: String,
        #[arg(
            help = "Password (exposed in process arguments; omit to prompt silently; use -- for values starting with '-')",
            conflicts_with = "generate"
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
        #[arg(
            long,
            help = "Secret as Base32 string or otpauth URI (prefer prompt; argv is visible)",
            conflicts_with = "uri"
        )]
        secret: Option<String>,
        #[arg(long, help = "OTPAUTH URI (prefer prompt; argv is visible)")]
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
        #[arg(help = "Legacy vault source (defaults to XDG_DATA_HOME/rust-pass/vault.enc)")]
        source: Option<PathBuf>,
    },
}

pub fn run() -> Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let kind = error.kind();
            let exit_code = error.exit_code();
            if let Err(io_error) = error.print() {
                if io_error.kind() != io::ErrorKind::BrokenPipe {
                    return Err(io_error.into());
                }
            }
            if matches!(
                kind,
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return Ok(ExitCode::SUCCESS);
            }
            let code = u8::try_from(exit_code).unwrap_or(1);
            return Ok(ExitCode::from(code));
        }
    };
    let vault_path = vault::resolve_vault_path(cli.vault_path.as_deref())?;
    let Some(command) = cli.command else {
        crate::tui::run(&vault_path)?;
        return Ok(ExitCode::SUCCESS);
    };

    match command {
        Commands::Init { password } => {
            let password = match password {
                Some(password) => {
                    let password = Zeroizing::new(password);
                    if password.is_empty() {
                        return Err(anyhow!("master password must not be empty"));
                    }
                    password
                }
                None => interactive::prompt_new_master_password()?,
            };
            VaultGuard::init(&vault_path, password.as_str())?;
            let path = sanitize_terminal(&vault_path.display().to_string());
            print_stdout(format_args!("Vault initialized at {path}"))?;
        }
        Commands::Add {
            service,
            username,
            password,
            generate,
        } => add_credential(
            &vault_path,
            &service,
            &username,
            password.map(Zeroizing::new),
            generate,
        )?,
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
    Ok(ExitCode::SUCCESS)
}

fn validate_service(service: &str) -> Result<()> {
    if service.trim().is_empty() {
        return Err(anyhow!("service name must not be empty"));
    }
    Ok(())
}

fn add_credential(
    vault_path: &std::path::Path,
    service: &str,
    username: &str,
    password: Option<Zeroizing<String>>,
    generate: bool,
) -> Result<()> {
    validate_service(service)?;
    if generate && password.is_some() {
        return Err(anyhow!(
            "cannot combine --generate with an explicit password argument"
        ));
    }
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
        password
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
    let service = sanitize_terminal(service);
    print_stdout(format_args!("Credential added for service: {service}"))?;
    Ok(())
}

fn get_credential(vault_path: &std::path::Path, service: &str, copy: bool) -> Result<()> {
    validate_service(service)?;
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    let credential = session
        .vault
        .credentials
        .iter()
        .find(|credential| credential.service == service)
        .ok_or_else(|| anyhow!("Service '{service}' not found"))?;
    if copy {
        crate::clipboard::copy_to_clipboard(&credential.password)?;
        print_stdout(format_args!("Password copied to clipboard"))?;
    } else {
        let sanitized = Zeroizing::new(sanitize_terminal(&credential.password));
        if !std::io::stdout().is_terminal() {
            print_stdout(format_args!("{}", sanitized.as_str()))?;
        } else {
            let service = sanitize_terminal(service);
            print_stdout(format_args!(
                "Password for '{service}': {}",
                sanitized.as_str()
            ))?;
        }
    }
    Ok(())
}

fn list_credentials(vault_path: &std::path::Path) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    print_stdout(format_args!("Stored services:"))?;
    for credential in &session.vault.credentials {
        let service = sanitize_terminal(&credential.service);
        print_stdout(format_args!("  - {service}"))?;
    }
    Ok(())
}

fn delete_credential(vault_path: &std::path::Path, service: &str) -> Result<()> {
    validate_service(service)?;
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
    let service = sanitize_terminal(service);
    print_stdout(format_args!("Credential deleted for service: {service}"))?;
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
    validate_service(service)?;
    if secret.is_some() && uri.is_some() {
        return Err(anyhow!("cannot specify both --secret and --uri"));
    }
    if let Some(digits) = digits {
        if digits != 6 && digits != 8 {
            return Err(anyhow!("invalid digits: must be 6 or 8"));
        }
    }
    if period == Some(0) {
        return Err(anyhow!("period must be non-zero"));
    }
    let algorithm = match algorithm {
        Some(value) => Some(totp::Algorithm::from_str_value(&value)?),
        None => None,
    };
    let mut config = if let Some(uri) = uri {
        Some(totp::parse_otpauth_uri(uri.as_str())?)
    } else if let Some(secret) = secret {
        Some(totp::parse_secret_or_uri(secret.as_str())?)
    } else {
        None
    };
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
    if config.is_none() {
        let input = interactive::prompt_password("Enter TOTP secret (Base32) or otpauth URI: ")?;
        config = Some(totp::parse_secret_or_uri(input.as_str())?);
    }
    let mut config = config.ok_or_else(|| anyhow!("missing TOTP secret"))?;
    if let Some(digits) = digits {
        config.digits = digits;
    }
    if let Some(period) = period {
        config.period = period;
    }
    if let Some(algorithm) = algorithm {
        config.algorithm = algorithm;
    }
    config.validate()?;

    let entry = TotpEntry {
        service: service.to_string(),
        digits: config.digits,
        period: config.period,
        algorithm: config.algorithm,
        issuer: config.issuer.take(),
        account: config.account.take(),
        secret: std::mem::take(&mut config.secret),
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
    let service = sanitize_terminal(service);
    print_stdout(format_args!("TOTP added for '{service}'."))?;
    Ok(())
}

fn get_totp_code(vault_path: &std::path::Path, service: &str, copy: bool) -> Result<()> {
    validate_service(service)?;
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    let entry = session
        .vault
        .totps
        .iter()
        .find(|entry| entry.service == service)
        .ok_or_else(|| anyhow!("No TOTP configured for service '{service}'"))?;
    let now = totp::current_timestamp()?;
    let code = Zeroizing::new(entry.totp_at(now)?);
    let remaining = totp::remaining_seconds(entry.period, now)?;
    if copy {
        crate::clipboard::copy_to_clipboard(code.as_str())?;
        print_stdout(format_args!(
            "OTP code copied to clipboard (expires in {remaining}s)"
        ))?;
    } else if !std::io::stdout().is_terminal() {
        print_stdout(format_args!("{}", code.as_str()))?;
    } else {
        print_stdout(format_args!("{} (expires in {remaining}s)", code.as_str()))?;
    }
    Ok(())
}

fn list_totps(vault_path: &std::path::Path) -> Result<()> {
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    print_stdout(format_args!(
        "TOTP-configured services ({}):",
        session.vault.totps.len()
    ))?;
    for entry in &session.vault.totps {
        let issuer = sanitize_terminal(entry.issuer.as_deref().unwrap_or(""));
        let account = sanitize_terminal(entry.account.as_deref().unwrap_or(""));
        let label = if !issuer.is_empty() && !account.is_empty() {
            format!(" ({issuer}:{account})")
        } else if !issuer.is_empty() {
            format!(" (issuer: {issuer})")
        } else if !account.is_empty() {
            format!(" (account: {account})")
        } else {
            String::new()
        };
        let service = sanitize_terminal(&entry.service);
        print_stdout(format_args!(
            "  - {service}{label} [digits={} period={} alg={:?}]",
            entry.digits, entry.period, entry.algorithm
        ))?;
    }
    Ok(())
}

fn remove_totp(vault_path: &std::path::Path, service: &str) -> Result<()> {
    validate_service(service)?;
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
    let service = sanitize_terminal(service);
    print_stdout(format_args!("TOTP removed for '{service}'."))?;
    Ok(())
}

fn migrate_legacy(destination: &std::path::Path, source: Option<PathBuf>) -> Result<()> {
    let source = match source {
        Some(source) => vault::expand_path(source)?,
        None => vault::default_legacy_vault_path()?,
    };
    let master_password = prompt_master_password()?;
    vault::migrate_legacy(&source, destination, master_password.as_str())?;
    let destination = sanitize_terminal(&destination.display().to_string());
    print_stdout(format_args!("Migrated legacy vault to {destination}"))?;
    Ok(())
}

pub(crate) fn sanitize_terminal(input: &str) -> String {
    input
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

fn print_stdout(args: fmt::Arguments<'_>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    let result = stdout
        .write_fmt(args)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush());
    if let Err(error) = result {
        if error.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_sanitization_removes_control_and_escape_bytes() {
        assert_eq!(sanitize_terminal("safe"), "safe");
        assert_eq!(sanitize_terminal("a\x1b[31mred\nb"), "a?[31mred?b");
        assert_eq!(sanitize_terminal("tab\there"), "tab?here");
    }
}
