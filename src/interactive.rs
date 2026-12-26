// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::crypto::{self, MAX_PASSWORD_BYTES};
use anyhow::{anyhow, Result};
use std::io::{self, BufRead, IsTerminal, Write};
use zeroize::{Zeroize, Zeroizing};

pub fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
    }
    let stdin_is_terminal = io::stdin().is_terminal();
    let password = if stdin_is_terminal {
        Zeroizing::new(rpassword::read_password()?)
    } else {
        read_password_line(io::stdin().lock())?
    };
    writeln!(io::stderr().lock())?;
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(anyhow!("password input exceeds maximum length"));
    }
    Ok(password)
}

fn read_password_line<R: BufRead>(reader: R) -> Result<Zeroizing<String>> {
    let mut input = Zeroizing::new(Vec::new());
    reader
        .take((MAX_PASSWORD_BYTES + 1) as u64)
        .read_until(b'\n', &mut input)?;
    if input.is_empty() {
        return Err(anyhow!("unexpected end of input"));
    }
    if input.last() == Some(&b'\n') {
        input.pop();
        if input.last() == Some(&b'\r') {
            input.pop();
        }
    }
    if input.len() > MAX_PASSWORD_BYTES {
        return Err(anyhow!("password input exceeds maximum length"));
    }
    let bytes = std::mem::take(&mut *input);
    match String::from_utf8(bytes) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(error) => {
            let mut invalid = error.into_bytes();
            invalid.zeroize();
            Err(anyhow!("password input is not valid UTF-8"))
        }
    }
}

pub fn prompt_master_password() -> Result<Zeroizing<String>> {
    prompt_password("Enter master password: ")
}

pub fn prompt_new_master_password() -> Result<Zeroizing<String>> {
    let password = prompt_password("New master password: ")?;
    if password.is_empty() {
        return Err(anyhow!("master password must not be empty"));
    }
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
    const BATCH: usize = 32;
    let threshold = 256 - (256 % CHARSET.len());
    let mut password = Zeroizing::new(String::with_capacity(LENGTH));
    while password.len() < LENGTH {
        let batch = Zeroizing::new(crypto::random_array::<BATCH>()?);
        for byte in batch.iter().copied() {
            if (byte as usize) < threshold {
                password.push(CHARSET[(byte as usize) % CHARSET.len()] as char);
                if password.len() == LENGTH {
                    break;
                }
            }
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn non_tty_password_reads_are_bounded_and_utf8_checked() {
        let max_line = format!("{}\n", "a".repeat(MAX_PASSWORD_BYTES));
        let password = read_password_line(Cursor::new(max_line.as_bytes())).unwrap();
        assert_eq!(password.len(), MAX_PASSWORD_BYTES);

        let too_long = format!("{}\n", "a".repeat(MAX_PASSWORD_BYTES + 1));
        let error = read_password_line(Cursor::new(too_long.as_bytes())).unwrap_err();
        assert!(error.to_string().contains("maximum length"), "{error}");

        let crlf = read_password_line(Cursor::new(b"secret\r\n".as_slice())).unwrap();
        assert_eq!(crlf.as_str(), "secret");

        let invalid = read_password_line(Cursor::new([0xff_u8, b'\n'].as_slice()));
        assert!(invalid.is_err());
        assert!(read_password_line(Cursor::new(b"".as_slice())).is_err());
    }

    #[test]
    fn generated_passwords_use_the_expected_length_and_charset() {
        let password = generate_secure_password().unwrap();
        assert_eq!(password.chars().count(), 16);
        assert!(password
            .chars()
            .all(|character| character.is_ascii_graphic()));
    }
}
