// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::crypto;
use anyhow::{anyhow, Result};
use std::io::{self, BufRead, IsTerminal, Write};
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
