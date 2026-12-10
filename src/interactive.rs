// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::clipboard::copy_to_clipboard;
use crate::crypto;
use crate::vault::{Credential, VaultGuard};
use anyhow::{anyhow, Result};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stdout().flush()?;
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
    if !stdin_is_terminal {
        eprintln!();
    }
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
        eprintln!(
            "No vault found at {}. Run 'possy init' first.",
            vault_path.display()
        );
        return Ok(());
    }
    let master_password = prompt_master_password()?;
    let mut session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    println!(
        "Vault unlocked. {} service(s) stored.",
        session.vault.credentials.len()
    );

    loop {
        let choice = dialoguer::Select::new()
            .with_prompt("Select an action")
            .items(&[
                "🔓 Get password (with clipboard option)",
                "➕ Add new entry",
                "🎲 Generate new password for service",
                "📋 List all services",
                "❌ Lock & Exit",
            ])
            .default(0)
            .interact()?;

        let result = match choice {
            0 => interactive_get(&mut session),
            1 => interactive_add(&mut session),
            2 => interactive_generate(&mut session),
            3 => {
                println!("\nStored services:");
                for credential in &session.vault.credentials {
                    println!("  - {}", credential.service);
                }
                println!();
                Ok(())
            }
            4 => {
                session.save()?;
                println!("Vault locked. Goodbye!");
                break;
            }
            _ => break,
        };
        if let Err(error) = result {
            eprintln!("Error: {error}");
        }
    }
    Ok(())
}

fn interactive_get(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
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
        println!("Password copied to clipboard");
    } else {
        println!("Password: {}", password.as_str());
    }
    Ok(())
}

fn interactive_add(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    let username = dialoguer::Input::<String>::new()
        .with_prompt("Username")
        .interact_text()?;
    if session
        .vault
        .credentials
        .iter()
        .any(|credential| credential.service == service)
    {
        return Err(anyhow!("Service '{}' already exists", service));
    }
    let use_generated = dialoguer::Confirm::new()
        .with_prompt("Generate a secure password")
        .default(true)
        .interact()?;
    let password_value = if use_generated {
        generate_secure_password()?
    } else {
        prompt_password("Enter password: ")?
    };
    session.vault.credentials.push(Credential {
        service: service.clone(),
        username,
        password: password_value.as_str().to_string(),
    });
    session.save()?;
    println!("Credential saved for '{service}'.");
    Ok(())
}

fn interactive_generate(session: &mut VaultGuard) -> Result<()> {
    let service = dialoguer::Input::<String>::new()
        .with_prompt("Service name")
        .interact_text()?;
    let new_password = generate_secure_password()?;
    let index = session
        .vault
        .credentials
        .iter()
        .position(|credential| credential.service == service)
        .ok_or_else(|| anyhow!("Service '{}' not found", service))?;
    session.vault.credentials[index].password.zeroize();
    session.vault.credentials[index].password = new_password.as_str().to_string();
    session.save()?;
    println!("New password generated and saved for '{service}'.");
    let copy = dialoguer::Confirm::new()
        .with_prompt("Copy to clipboard")
        .default(true)
        .interact()?;
    if copy {
        copy_to_clipboard(new_password.as_str())?;
        println!("New password copied to clipboard");
    } else {
        println!("New password: {}", new_password.as_str());
    }
    Ok(())
}
