// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

mod cli;
mod clipboard;
mod crypto;
mod interactive;
mod totp;
mod tui;
mod vault;

fn main() {
    if let Err(error) = cli::run() {
        eprintln!("Error: {error:#}");
        std::process::exit(1);
    }
}
