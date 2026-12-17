// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::clipboard::copy_to_clipboard;
use crate::crypto;
use crate::totp::{self, TotpEntry};
use crate::vault::{Credential, VaultGuard};
use anyhow::{anyhow, Result};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let stdin_is_terminal = io::stdin().is_terminal();
    let password = if stdin_is_terminal {
        Zeroizing::new(rpassword::read_password()?)
    } else {
        let mut input = String::new();
        let bytes_read = io::stdin().lock().read_line(&mut input)?;
        if bytes_read == 0 {
            return Err(anyhow!("unexpected end of input"));
        }
        let trimmed = input.trim_end_matches(['\r', '\n']).to_string();
        input.zeroize();
        Zeroizing::new(trimmed)
    };
    eprintln!();
    Ok(password)
}

pub fn prompt_master_password() -> Result<Zeroizing<String>> {
    prompt_password("Enter master password: ")
}

pub fn prompt_new_master_password() -> Result<Zeroizing<String>> {
    let password = prompt_password("New master password: ")?;
    let confirmation = prompt_password("Confirm master password: ")?;
    if password.as_str() != confirmation.as_str() {
        return Err(anyhow!("Passwords do not match"));
    }
    Ok(password)
}

pub fn generate_secure_password() -> Result<Zeroizing<String>> {
    const CHARSET: &[u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?";
    const LENGTH: usize = 16;
    let threshold = 256 - (256 % CHARSET.len());
    let mut password = Zeroizing::new(String::with_capacity(LENGTH));
    while password.len() < LENGTH {
        let byte = crypto::random_array::<1>()?[0];
        if (byte as usize) < threshold {
            password.push(CHARSET[(byte as usize) % CHARSET.len()] as char);
        }
    }
    Ok(password)
}

pub fn run(vault_path: &Path) -> Result<()> {
    if !vault_path.try_exists()? {
        return Err(anyhow!(
            "No vault found at {}. Run 'possy init' first.",
            vault_path.display()
        ));
    }
    if !io::stdin().is_terminal() {
        return Err(anyhow!(
            "interactive mode requires a terminal (stdin is not a TTY)"
        ));
    }
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    eprintln!(
        "Vault unlocked. {} credential(s), {} TOTP entry(ies) stored.",
        session.vault.credentials.len(),
        session.vault.totps.len()
    );
    main_menu(&mut session)
}

fn main_menu(session: &mut VaultGuard) -> Result<()> {
    loop {
        let choice = dialoguer::Select::new()
            .with_prompt("Select an action")
            .items(&["Password Manager", "Authenticator", "Lock & Exit"])
            .default(0)
            .interact()?;
        match choice {
            0 => password_menu(session)?,
            1 => authenticator_menu(session)?,
            2 => {
                eprintln!("Vault locked. Goodbye!");
                return Ok(());
            }
            _ => return Err(anyhow!("invalid menu selection")),
        }
    }
}

fn password_menu(session: &mut VaultGuard) -> Result<()> {
    loop {
        let choice = dialoguer::Select::new()
            .with_prompt("Password Manager")
            .items(&[
                "Add credential",
                "Get credential",
                "List credentials",
                "Delete credential",
                "Back",
            ])
            .default(0)
            .interact()?;
        let result = match choice {
            0 => add_credential(session),
            1 => get_credential(session),
            2 => list_credentials(session),
            3 => delete_credential(session),
            4 => return Ok(()),
            _ => return Err(anyhow!("invalid menu selection")),
        };
        if let Err(error) = result {
            eprintln!("Error: {error}");
        }
    }
}

fn authenticator_menu(session: &mut VaultGuard) -> Result<()> {
    loop {
        let choice = dialoguer::Select::new()
            .with_prompt("Authenticator")
            .items(&[
                "Add TOTP",
                "Get TOTP code",
                "List TOTP entries",
                "Remove TOTP",
                "Back",
            ])
            .default(0)
            .interact()?;
        let result = match choice {
            0 => add_totp(session),
            1 => get_totp(session),
            2 => list_totps(session),
            3 => remove_totp(session),
            4 => return Ok(()),
            _ => return Err(anyhow!("invalid menu selection")),
        };
        if let Err(error) = result {
            eprintln!("Error: {error}");
        }
    }
}

fn add_credential(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    if service.trim().is_empty() {
        return Err(anyhow!("Service name must not be empty"));
    }
    let username = dialoguer::Input::<String>::new()
        .with_prompt("Username")
        .interact_text()?;
    let use_generated = dialoguer::Confirm::new()
        .with_prompt("Generate a secure password")
        .default(true)
        .interact()?;
    let generated = if use_generated {
        Some(generate_secure_password()?)
    } else {
        None
    };
    let password = match &generated {
        Some(password) => password.as_str().to_string(),
        None => {
            let entered = prompt_password("Enter password: ")?;
            entered.as_str().to_string()
        }
    };
    let credential = Credential {
        service: service.clone(),
        username,
        password,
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
    eprintln!("Credential saved for '{service}'.");
    if let Some(password) = &generated {
        eprintln!("Generated password: {}", password.as_str());
    }
    Ok(())
}

fn get_credential(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    session.refresh()?;
    let password = {
        let credential = session
            .vault
            .credentials
            .iter()
            .find(|credential| credential.service == service)
            .ok_or_else(|| anyhow!("Service '{}' not found", service))?;
        Zeroizing::new(credential.password.clone())
    };
    let copy = dialoguer::Confirm::new()
        .with_prompt("Copy to clipboard")
        .default(true)
        .interact()?;
    if copy {
        copy_to_clipboard(password.as_str())?;
        eprintln!("Password copied to clipboard");
    } else {
        eprintln!("Password for '{service}': {}", password.as_str());
    }
    Ok(())
}

fn list_credentials(session: &mut VaultGuard) -> Result<()> {
    session.refresh()?;
    if session.vault.credentials.is_empty() {
        eprintln!("No credentials stored.");
        return Ok(());
    }
    eprintln!("Stored credentials:");
    for credential in &session.vault.credentials {
        eprintln!(
            "  - {} (username: {})",
            credential.service, credential.username
        );
    }
    Ok(())
}

fn delete_credential(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    session.refresh()?;
    if !session
        .vault
        .credentials
        .iter()
        .any(|credential| credential.service == service)
    {
        return Err(anyhow!("Service '{}' not found", service));
    }
    let confirmed = dialoguer::Confirm::new()
        .with_prompt(format!("Delete credential for '{service}'?"))
        .default(false)
        .interact()?;
    if !confirmed {
        eprintln!("Deletion cancelled.");
        return Ok(());
    }
    session.mutate(|vault| {
        let index = vault
            .credentials
            .iter()
            .position(|credential| credential.service == service)
            .ok_or_else(|| anyhow!("Service '{}' not found", service))?;
        vault.credentials.remove(index);
        Ok(())
    })?;
    eprintln!("Credential deleted for '{service}'.");
    Ok(())
}

fn add_totp(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    if service.trim().is_empty() {
        return Err(anyhow!("Service name must not be empty"));
    }
    let secret_input = prompt_password("Enter TOTP secret (Base32) or otpauth URI: ")?;
    let config = totp::parse_secret_or_uri(secret_input.as_str())?;
    drop(secret_input);
    let entry = TotpEntry {
        service: service.clone(),
        digits: config.digits,
        period: config.period,
        algorithm: config.algorithm,
        issuer: config.issuer.clone(),
        account: config.account.clone(),
        secret: config.secret.clone(),
    };
    drop(config);
    session.mutate(|vault| {
        if vault.totps.iter().any(|entry| entry.service == service) {
            return Err(anyhow!("TOTP already configured for service '{service}'"));
        }
        vault.totps.push(entry);
        Ok(())
    })?;
    eprintln!("TOTP added for '{service}'.");
    Ok(())
}

fn get_totp(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    session.refresh()?;
    let entry = session
        .vault
        .totps
        .iter()
        .find(|entry| entry.service == service)
        .ok_or_else(|| anyhow!("No TOTP configured for service '{}'", service))?;
    let config = entry.config();
    let now = totp::current_timestamp()?;
    let code = Zeroizing::new(totp::totp_at(&config, now)?);
    let remaining = totp::remaining_seconds(config.period, now)?;
    drop(config);
    let copy = dialoguer::Confirm::new()
        .with_prompt("Copy to clipboard")
        .default(true)
        .interact()?;
    if copy {
        copy_to_clipboard(code.as_str())?;
        eprintln!("OTP code copied to clipboard (expires in {remaining}s)");
    } else {
        eprintln!(
            "OTP code for '{service}': {} (expires in {remaining}s)",
            code.as_str()
        );
    }
    Ok(())
}

fn list_totps(session: &mut VaultGuard) -> Result<()> {
    session.refresh()?;
    if session.vault.totps.is_empty() {
        eprintln!("No TOTP entries stored.");
        return Ok(());
    }
    eprintln!("TOTP entries ({}):", session.vault.totps.len());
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
        eprintln!(
            "  - {}{} [digits={} period={} algorithm={:?}]",
            entry.service, label, entry.digits, entry.period, entry.algorithm
        );
    }
    Ok(())
}

fn remove_totp(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    session.refresh()?;
    if !session
        .vault
        .totps
        .iter()
        .any(|entry| entry.service == service)
    {
        return Err(anyhow!("No TOTP configured for service '{}'", service));
    }
    let confirmed = dialoguer::Confirm::new()
        .with_prompt(format!("Remove TOTP for '{service}'?"))
        .default(false)
        .interact()?;
    if !confirmed {
        eprintln!("Removal cancelled.");
        return Ok(());
    }
    session.mutate(|vault| {
        let index = vault
            .totps
            .iter()
            .position(|entry| entry.service == service)
            .ok_or_else(|| anyhow!("No TOTP configured for service '{}'", service))?;
        vault.totps.remove(index);
        Ok(())
    })?;
    eprintln!("TOTP removed for '{service}'.");
    Ok(())
}
