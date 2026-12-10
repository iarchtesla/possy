// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use anyhow::{anyhow, Result};
use std::io::Write;
use std::process::{Child, Command, Stdio};

pub fn copy_to_clipboard(secret: &str) -> Result<()> {
    if env_nonempty("WAYLAND_DISPLAY") {
        return run_pipe("wl-copy", &[], secret).map_err(|e| anyhow!("wl-copy failed: {e}"));
    }
    if env_nonempty("DISPLAY") {
        match run_pipe("xclip", &["-selection", "clipboard"], secret) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return run_pipe("xsel", &["--clipboard", "--input"], secret)
                    .map_err(|e| anyhow!("xsel failed: {e}"));
            }
            Err(error) => return Err(anyhow!("xclip failed: {error}")),
        }
    }
    Err(anyhow!(
        "no supported clipboard backend; install wl-copy, xclip, or xsel"
    ))
}

fn env_nonempty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

fn run_pipe(program: &str, args: &[&str], secret: &str) -> std::io::Result<()> {
    let mut child = spawn(program, args)?;
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(secret.as_bytes()),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "clipboard stdin unavailable",
        )),
    };
    if let Err(error) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "process exited with {status}"
        )))
    }
}

fn spawn(program: &str, args: &[&str]) -> std::io::Result<Child> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}
