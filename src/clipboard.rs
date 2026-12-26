// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use anyhow::{anyhow, Result};
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(1);
const CLIPBOARD_POLL: Duration = Duration::from_millis(10);

pub fn copy_to_clipboard(secret: &str) -> Result<()> {
    let display = env_nonempty("DISPLAY");
    let mut failures = Vec::new();
    if env_nonempty("WAYLAND_DISPLAY") {
        match run_pipe("wl-copy", &[], secret) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if !display => return Err(anyhow!("wl-copy failed: {error}")),
            Err(error) => failures.push(format!("wl-copy failed: {error}")),
        }
    }
    if display {
        match run_pipe("xclip", &["-selection", "clipboard"], secret) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match run_pipe("xsel", &["--clipboard", "--input"], secret) {
                    Ok(()) => return Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => failures.push(format!("xsel failed: {error}")),
                }
            }
            Err(error) => failures.push(format!("xclip failed: {error}")),
        }
    }
    if failures.is_empty() {
        Err(anyhow!(
            "no supported clipboard backend; install wl-copy, xclip, or xsel"
        ))
    } else {
        Err(anyhow!("{}", failures.join("; ")))
    }
}

fn env_nonempty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

fn run_pipe(program: &str, args: &[&str], secret: &str) -> io::Result<()> {
    let mut child = spawn(program, args)?;
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(secret.as_bytes()),
        None => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "clipboard stdin unavailable",
        )),
    };
    if let Err(error) = write_result {
        let cleanup = terminate_child(&mut child);
        return Err(attach_cleanup(error, cleanup));
    }
    let deadline = Instant::now() + CLIPBOARD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let cleanup = terminate_child(&mut child);
                    let timeout = io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("clipboard command '{program}' timed out"),
                    );
                    return Err(attach_cleanup(timeout, cleanup));
                }
                thread::sleep(CLIPBOARD_POLL);
            }
            Err(error) => {
                let cleanup = terminate_child(&mut child);
                return Err(attach_cleanup(error, cleanup));
            }
        }
    };
    let mut stderr_bytes = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_end(&mut stderr_bytes)?;
    }
    if status.success() {
        Ok(())
    } else {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        let detail = stderr_text.trim();
        if detail.is_empty() {
            Err(io::Error::other(format!("process exited with {status}")))
        } else {
            Err(io::Error::other(format!(
                "process exited with {status}: {detail}"
            )))
        }
    }
}

fn terminate_child(child: &mut Child) -> io::Result<()> {
    match child.try_wait() {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            child.kill()?;
            child.wait()?;
            Ok(())
        }
        Err(wait_error) => {
            let kill_error = child.kill().err();
            child.wait()?;
            match kill_error {
                Some(kill_error) => Err(io::Error::other(format!(
                    "failed to stop clipboard process after {wait_error}: {kill_error}"
                ))),
                None => Err(wait_error),
            }
        }
    }
}

fn attach_cleanup(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup_error) => io::Error::new(
            error.kind(),
            format!("{error}; failed to stop clipboard process: {cleanup_error}"),
        ),
    }
}

fn spawn(program: &str, args: &[&str]) -> io::Result<Child> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}
