// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

mod cli;
mod clipboard;
mod crypto;
mod interactive;
mod totp;
mod tui;
mod vault;

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run() {
        Ok(code) => code,
        Err(error) => {
            let message = cli::sanitize_terminal(&format!("{error:#}"));
            let _ = writeln!(io::stderr().lock(), "Error: {message}");
            ExitCode::from(1)
        }
    }
}
