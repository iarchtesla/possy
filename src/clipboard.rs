// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use anyhow::{anyhow, Result};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(1);
const CLIPBOARD_POLL: Duration = Duration::from_millis(10);
const CLIPBOARD_STDERR_LIMIT: usize = 4096;
const CLIPBOARD_STDERR_CAPTURE_LIMIT: usize = CLIPBOARD_STDERR_LIMIT * 4;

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
    run_pipe_with_timeout(program, args, secret, CLIPBOARD_TIMEOUT)
}

fn run_pipe_with_timeout(
    program: &str,
    args: &[&str],
    secret: &str,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut child = spawn(program, args)?;
    let write_result = match child.stdin.take() {
        Some(mut stdin) => {
            write_secret_with_deadline(program, &mut stdin, secret.as_bytes(), deadline)
        }
        None => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "clipboard stdin unavailable",
        )),
    };
    if let Err(error) = write_result {
        let cleanup = terminate_child(&mut child);
        return Err(attach_cleanup(error, cleanup));
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let cleanup = terminate_child(&mut child);
                    return Err(attach_cleanup(timeout_error(program), cleanup));
                }
                thread::sleep(CLIPBOARD_POLL.min(deadline.saturating_duration_since(now)));
            }
            Err(error) => {
                let cleanup = terminate_child(&mut child);
                return Err(attach_cleanup(error, cleanup));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let detail = match child.stderr.take() {
        Some(stderr) if secret.len() < CLIPBOARD_STDERR_LIMIT => {
            let limit = CLIPBOARD_STDERR_CAPTURE_LIMIT.saturating_add(secret.len());
            match read_stderr_bounded(stderr, deadline, limit) {
                Ok(bytes) => stderr_detail(&bytes, secret),
                Err(error) => format!("stderr read failed: {error}"),
            }
        }
        Some(_) | None => String::new(),
    };
    if detail.is_empty() {
        Err(io::Error::other(format!("process exited with {status}")))
    } else {
        Err(io::Error::other(format!(
            "process exited with {status}: {detail}"
        )))
    }
}

fn timeout_error(program: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("clipboard command '{program}' timed out"),
    )
}

fn write_secret_with_deadline(
    program: &str,
    stdin: &mut ChildStdin,
    secret: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let fd = stdin.as_raw_fd();
    set_nonblocking(fd)?;
    let mut offset = 0_usize;
    while offset < secret.len() {
        if Instant::now() >= deadline {
            return Err(timeout_error(program));
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = poll_fd(&mut pollfd, deadline)?;
        if ready == 0 {
            return Err(timeout_error(program));
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("clipboard command '{program}' closed stdin"),
            ));
        }
        let remaining = secret
            .get(offset..)
            .ok_or_else(|| io::Error::other("invalid clipboard write offset"))?;
        if remaining.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "clipboard stdin write made no progress",
            ));
        }
        let written = unsafe {
            // SAFETY: `fd` is an open descriptor owned by `stdin`, and the pointer and length describe `remaining`.
            libc::write(fd, remaining.as_ptr().cast(), remaining.len())
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted
                || error.kind() == io::ErrorKind::WouldBlock
            {
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "clipboard stdin write returned zero",
            ));
        }
        let count = usize::try_from(written)
            .map_err(|_| io::Error::other("invalid clipboard write length"))?;
        offset = offset
            .checked_add(count)
            .ok_or_else(|| io::Error::other("clipboard write offset overflow"))?;
        if offset > secret.len() {
            return Err(io::Error::other("clipboard write exceeded input"));
        }
    }
    Ok(())
}

fn read_stderr_bounded(
    mut stderr: ChildStderr,
    deadline: Instant,
    limit: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let fd = stderr.as_raw_fd();
    set_nonblocking(fd)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut buffer = Zeroizing::new([0_u8; 256]);
    loop {
        while bytes.len() < limit {
            match stderr.read(&mut buffer[..]) {
                Ok(0) => return Ok(bytes),
                Ok(count) => {
                    let remaining = limit.saturating_sub(bytes.len());
                    let take = count.min(remaining);
                    let chunk = buffer
                        .get(..take)
                        .ok_or_else(|| io::Error::other("invalid clipboard stderr length"))?;
                    bytes.extend_from_slice(chunk);
                    if take < count || bytes.len() >= limit {
                        return Ok(bytes);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        if bytes.len() >= limit || Instant::now() >= deadline {
            return Ok(bytes);
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = poll_fd(&mut pollfd, deadline)?;
        if ready == 0 {
            return Ok(bytes);
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Ok(bytes);
        }
        if pollfd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            return Ok(bytes);
        }
    }
}

fn stderr_detail(bytes: &[u8], secret: &str) -> String {
    if secret.len() >= CLIPBOARD_STDERR_LIMIT {
        return String::new();
    }
    let text = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
    let replaced = Zeroizing::new(if secret.is_empty() {
        text.as_str().to_string()
    } else {
        text.as_str().replace(secret, "[redacted]")
    });
    replaced
        .trim()
        .chars()
        .take(CLIPBOARD_STDERR_LIMIT)
        .collect()
}

fn set_nonblocking(fd: libc::c_int) -> io::Result<()> {
    let flags = unsafe {
        // SAFETY: `fd` is an open descriptor owned by the caller.
        libc::fcntl(fd, libc::F_GETFL)
    };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = unsafe {
        // SAFETY: `fd` is an open descriptor owned by the caller.
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn poll_fd(pollfd: &mut libc::pollfd, deadline: Instant) -> io::Result<libc::c_int> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(0);
        }
        let timeout_ms = poll_timeout_ms(remaining);
        let result = unsafe {
            // SAFETY: one valid pollfd entry is supplied.
            libc::poll(pollfd, 1, timeout_ms)
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(result);
    }
}

fn poll_timeout_ms(duration: Duration) -> libc::c_int {
    let millis = duration.as_millis().min(libc::c_int::MAX as u128);
    let millis = if millis == 0 && !duration.is_zero() {
        1
    } else {
        millis
    };
    libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn detached_child_holding_stderr_does_not_block_copy() {
        let directory = tempfile::tempdir().expect("tempdir");
        let pid_file = directory.path().join("child.pid");
        let pid_arg = pid_file.to_str().expect("utf8 temp path");
        let start = Instant::now();
        let result = run_pipe_with_timeout(
            "sh",
            &[
                "-c",
                "/bin/cat >/dev/null; /bin/sleep 5 & printf '%s\\n' \"$!\" > \"$1\"; exit 0",
                "sh",
                pid_arg,
            ],
            "fixture-input",
            Duration::from_secs(2),
        );
        assert!(result.is_ok(), "detached helper must not block: {result:?}");
        assert!(start.elapsed() < Duration::from_secs(1));
        let pid = fs::read_to_string(&pid_file)
            .expect("pid file")
            .trim()
            .parse::<i32>()
            .expect("pid");
        let killed = unsafe {
            // SAFETY: `pid` is the child PID recorded by the test helper.
            libc::kill(pid, libc::SIGKILL)
        };
        if killed != 0 {
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        }
    }

    #[test]
    fn resident_helper_times_out_and_is_killed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let pid_file = directory.path().join("child.pid");
        let pid_arg = pid_file.to_str().expect("utf8 temp path");
        let start = Instant::now();
        let error = run_pipe_with_timeout(
            "sh",
            &[
                "-c",
                "printf '%s\\n' \"$$\" > \"$1\"; exec /bin/sleep 5",
                "sh",
                pid_arg,
            ],
            "fixture-input",
            Duration::from_millis(120),
        )
        .expect_err("helper must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
        let pid = fs::read_to_string(&pid_file)
            .expect("pid file")
            .trim()
            .parse::<i32>()
            .expect("pid");
        let check = unsafe {
            // SAFETY: `pid` is the child PID recorded by the test helper.
            libc::kill(pid, 0)
        };
        if check == 0 {
            panic!("timed out helper is still running");
        }
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[test]
    fn non_reading_helper_bounds_large_stdin_write() {
        let input = "x".repeat(256 * 1024);
        let start = Instant::now();
        let error = run_pipe_with_timeout(
            "sh",
            &["-c", "exec /bin/sleep 5"],
            &input,
            Duration::from_millis(120),
        )
        .expect_err("blocked write must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn helper_stderr_is_bounded_error_and_redacts_input() {
        let fixture = "fixture-input-not-a-secret";
        let error = run_pipe_with_timeout(
            "sh",
            &[
                "-c",
                "value=$(/bin/cat); printf 'prefix %s suffix' \"$value\" >&2; exit 1",
            ],
            fixture,
            Duration::from_secs(1),
        )
        .expect_err("helper must fail");
        let message = error.to_string();
        assert!(message.contains("[redacted]"), "{message}");
        assert!(!message.contains(fixture), "{message}");
    }

    #[test]
    fn stderr_redacts_before_truncating() {
        let fixture = "fixture-input-not-a-secret";
        let mut bytes = vec![b'x'; CLIPBOARD_STDERR_LIMIT - 4];
        bytes.extend_from_slice(fixture.as_bytes());
        bytes.extend_from_slice(&vec![b'y'; CLIPBOARD_STDERR_LIMIT]);
        let detail = stderr_detail(&bytes, fixture);
        assert!(detail.starts_with('x'));
        assert!(!detail.contains("fixt"));
        assert!(detail.chars().count() <= CLIPBOARD_STDERR_LIMIT);
    }

    #[test]
    fn long_secret_suppresses_helper_stderr_detail() {
        let secret = "s".repeat(CLIPBOARD_STDERR_LIMIT);
        let detail = stderr_detail(secret.as_bytes(), &secret);
        assert!(detail.is_empty());
    }
}
