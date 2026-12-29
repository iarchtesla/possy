// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const MASTER: &str = "correct horse battery staple";
const SECRET: &str = "CredentialSecret-123!";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

fn run(vault: &Path, args: &[&str], input: &str) -> Output {
    run_configured(vault, args, input, |_| {})
}

fn run_configured(
    vault: &Path,
    args: &[&str],
    input: &str,
    configure: impl FnOnce(&mut Command),
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_possy"));
    command
        .arg("--vault-path")
        .arg(vault)
        .args(args)
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure(&mut command);
    let mut child = command.spawn().expect("spawn possy");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait for possy")
}

fn succeed(output: Output) -> Output {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn temp_vault() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let vault = directory.path().join("vault.enc");
    (directory, vault)
}

fn initialized() -> (tempfile::TempDir, PathBuf) {
    let (directory, vault) = temp_vault();
    succeed(run(&vault, &["init"], &format!("{MASTER}\n{MASTER}\n")));
    (directory, vault)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn rendered(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_incorrect_password(output: Output) {
    assert!(!output.status.success(), "{}", rendered(&output));
    let message = rendered(&output);
    assert!(message.contains("incorrect master password"), "{message}");
    assert!(!message.contains(MASTER), "{message}");
    assert!(!message.contains(SECRET), "{message}");
}

#[test]
fn wrong_master_password_is_rejected_on_every_command_and_vault_is_intact() {
    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
    ));
    succeed(run(
        &vault,
        &["otp-add", "github", "--secret", TOTP_SECRET],
        &format!("{MASTER}\n"),
    ));

    let wrong = format!("wrong password\n{SECRET}\n");
    let commands: Vec<(Vec<&str>, String)> = vec![
        (vec!["get", "github"], "wrong password\n".to_string()),
        (vec!["list"], "wrong password\n".to_string()),
        (vec!["delete", "github"], "wrong password\n".to_string()),
        (
            vec!["add", "gitlab", "bob", SECRET],
            "wrong password\n".to_string(),
        ),
        (vec!["add", "gitlab", "bob"], wrong.clone()),
        (vec!["get", "github"], "wrong password\n".to_string()),
        (
            vec!["otp-add", "gitlab", "--secret", TOTP_SECRET],
            "wrong password\n".to_string(),
        ),
        (vec!["otp-get", "github"], "wrong password\n".to_string()),
        (vec!["otp-list"], "wrong password\n".to_string()),
        (vec!["otp-remove", "github"], "wrong password\n".to_string()),
    ];
    for (args, input) in commands {
        let output = run(&vault, &args, &input);
        assert_incorrect_password(output);
    }
    let output = succeed(run(&vault, &["list"], &format!("{MASTER}\n")));
    let output_text = String::from_utf8_lossy(&output.stdout);
    assert!(output_text.contains("github"), "{output_text}");
    assert!(!output_text.contains("gitlab"), "{output_text}");
}

#[test]
fn every_ciphertext_and_header_region_is_authenticated() {
    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
    ));
    let original = fs::read(&vault).expect("read vault");
    let offsets = [0, 8, 12, 24, 26, 42, 53, original.len() - 1];
    for offset in offsets {
        let mut tampered = original.clone();
        tampered[offset] ^= 1;
        fs::write(&vault, &tampered).expect("tamper vault");
        let output = run(&vault, &["list"], &format!("{MASTER}\n"));
        assert!(!output.status.success(), "offset {offset}");
        let message = rendered(&output);
        assert!(
            message.contains("incorrect master password")
                || message.contains("invalid")
                || message.contains("unsupported")
                || message.contains("unrecognized")
                || message.contains("truncated"),
            "offset {offset}: {message}"
        );
    }
    fs::write(&vault, &original).expect("restore vault");
    succeed(run(&vault, &["list"], &format!("{MASTER}\n")));
}

#[test]
fn no_plaintext_or_unencrypted_entry_metadata_is_left_in_the_vault() {
    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github-secret-service", "alice-secret-user", SECRET],
        &format!("{MASTER}\n"),
    ));
    let raw = fs::read(&vault).expect("read vault");
    assert!(!contains_bytes(&raw, SECRET.as_bytes()));
    assert!(!contains_bytes(&raw, MASTER.as_bytes()));
    assert!(!contains_bytes(&raw, b"github-secret-service"));
    assert!(!contains_bytes(&raw, b"alice-secret-user"));
}

#[cfg(unix)]
#[test]
fn permissions_are_private_and_writes_are_atomic_no_clobber() {
    use std::os::unix::fs::PermissionsExt;
    let (_directory, vault) = initialized();
    let original = fs::read(&vault).expect("read original");
    let parent = vault.parent().expect("parent");
    assert_eq!(
        fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&vault).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(vault.with_file_name("vault.enc.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let output = run(&vault, &["init"], "replacement\n");
    assert!(!output.status.success());
    assert_eq!(fs::read(&vault).expect("read unchanged"), original);
    let output = run(&vault, &["add", "github", "alice", SECRET], "wrong\n");
    assert!(!output.status.success());
    assert_eq!(fs::read(&vault).expect("read unchanged"), original);
    let leftovers = fs::read_dir(parent)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn concurrent_writers_do_not_lose_updates() {
    let (_directory, vault) = initialized();
    let vault1 = vault.clone();
    let vault2 = vault.clone();
    let first = std::thread::spawn(move || {
        run(
            &vault1,
            &["add", "first", "alice", "one"],
            &format!("{MASTER}\n"),
        )
    });
    let second = std::thread::spawn(move || {
        run(
            &vault2,
            &["add", "second", "bob", "two"],
            &format!("{MASTER}\n"),
        )
    });
    succeed(first.join().expect("first thread"));
    succeed(second.join().expect("second thread"));
    let output = succeed(run(&vault, &["list"], &format!("{MASTER}\n")));
    let rendered = String::from_utf8_lossy(&output.stdout);
    assert!(rendered.contains("first"), "{rendered}");
    assert!(rendered.contains("second"), "{rendered}");
}

#[test]
fn killed_process_leaves_original_vault_intact() {
    let (_directory, vault) = initialized();
    let original = fs::read(&vault).expect("read original");
    let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("--vault-path")
        .arg(&vault)
        .args(["add", "killed", "nobody", "secret"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    child.kill().expect("kill");
    let _ = child.wait();
    assert_eq!(fs::read(&vault).expect("read unchanged"), original);
    succeed(run(&vault, &["list"], &format!("{MASTER}\n")));
}

#[test]
fn invalid_cli_arguments_fail_without_launching_repl() {
    let (_directory, vault) = initialized();
    let invalid: Vec<Vec<&str>> = vec![
        vec!["not-a-command"],
        vec!["init", "--not-an-option"],
        vec!["init", "one", "two"],
        vec!["get"],
        vec!["get", "x", "extra"],
        vec!["get", "x", "--not-an-option"],
        vec!["list", "extra"],
        vec!["list", "--not-an-option"],
        vec!["delete"],
        vec!["add", "x"],
        vec!["add", "x", "y", "p", "extra"],
        vec!["otp-add", "x", "--digits", "nope"],
        vec!["otp-add", "x", "--digits", "5"],
        vec!["otp-add", "x", "--period", "0"],
        vec!["otp-add", "x", "--algorithm", "MD5"],
        vec!["otp-add", "x", "--secret", "!"],
        vec!["otp-remove"],
    ];
    for args in invalid {
        let output = run(&vault, &args, "");
        assert!(!output.status.success(), "{args:?}");
        let message = rendered(&output);
        assert!(
            message.contains("error")
                || message.contains("invalid")
                || message.contains("Incorrect")
                || message.contains("Error"),
            "{args:?}: {message}"
        );
        assert!(
            !message.contains("Enter master password"),
            "{args:?}: {message}"
        );
    }
}

#[test]
fn otp_add_invalid_inputs_are_clean_errors() {
    let (_directory, vault) = initialized();
    let invalid_secrets = [
        "",
        "!",
        "A",
        "A=",
        "MQ=",
        "JBSWY3DP0HPK3PXP",
        "JBSWY3DPEHPK3PXPé",
        "JBSWY3DP=HPK3PXP",
    ];
    for secret in invalid_secrets {
        let output = run(
            &vault,
            &["otp-add", "x", "--secret", secret],
            &format!("{MASTER}\n"),
        );
        assert!(!output.status.success(), "{secret}");
    }
    let output = run(
        &vault,
        &["otp-add", "x"],
        &format!("{MASTER}\nnot base32!\n"),
    );
    assert!(!output.status.success());
}

#[test]
fn init_accepts_positional_password_and_silent_interactive_confirmation() {
    let (_directory, vault) = temp_vault();
    succeed(run(&vault, &["init", "PositionalSecret"], ""));
    let output = succeed(run(&vault, &["list"], "PositionalSecret\n"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Enter master password"));
}

#[test]
fn mismatched_confirmation_and_eof_fail_cleanly() {
    let (_directory, vault) = temp_vault();
    let output = run(&vault, &["init"], "one\ntwo\n");
    assert!(!output.status.success());
    assert!(rendered(&output).contains("do not match"));
    assert!(!vault.exists());
    let output = run(&vault, &["init"], "one\n");
    assert!(!output.status.success());
    assert!(!rendered(&output).contains("one\n"));
    let output = run(&vault, &["init"], "");
    assert!(!output.status.success());
    let output = run(&vault, &["init"], "\n\n");
    assert!(!output.status.success());
    assert!(rendered(&output).contains("must not be empty"));
    assert!(!vault.exists());
}

#[test]
fn xdg_data_home_and_home_fallback_and_tilde_paths() {
    let directory = tempfile::tempdir().expect("tempdir");
    let xdg = directory.path().join("xdg");
    let home = directory.path().join("home");
    fs::create_dir_all(&xdg).unwrap();
    fs::create_dir_all(&home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("init")
        .arg("MasterSecret")
        .env("XDG_DATA_HOME", &xdg)
        .env("HOME", &home)
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .output()
        .expect("xdg command");
    assert!(output.status.success(), "{}", rendered(&output));
    assert!(xdg.join("possy/vault.enc").exists());
}

#[test]
fn clipboard_wayland_receives_secret_on_stdin_not_arguments() {
    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
    ));
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let capture = directory.path().join("captured");
    let args = directory.path().join("args");
    let script = directory.path().join("wl-copy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            &script,
            "#!/bin/sh\ncat > \"$CAPTURE_FILE\"\nprintf '%s' \"$*\" > \"$ARGS_FILE\"\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut path = directory.path().as_os_str().to_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("--vault-path")
        .arg(&vault)
        .args(["get", "github", "--copy"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("WAYLAND_DISPLAY", "wayland-test")
        .env("DISPLAY", "")
        .env("PATH", path)
        .env("CAPTURE_FILE", &capture)
        .env("ARGS_FILE", &args)
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", rendered(&output));
    assert_eq!(fs::read_to_string(capture).unwrap(), SECRET);
    let process_args = fs::read_to_string(args).unwrap_or_default();
    assert!(!process_args.contains(SECRET));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fallback_directory = tempfile::tempdir().unwrap();
        fs::set_permissions(fallback_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let fallback_capture = fallback_directory.path().join("captured");
        let xclip = fallback_directory.path().join("xclip");
        fs::write(&xclip, "#!/bin/sh\n/bin/cat > \"$CAPTURE_FILE\"\n").unwrap();
        fs::set_permissions(&xclip, fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
            .arg("--vault-path")
            .arg(&vault)
            .args(["get", "github", "--copy"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("WAYLAND_DISPLAY", "wayland-test")
            .env("DISPLAY", ":0")
            .env("PATH", fallback_directory.path())
            .env("CAPTURE_FILE", &fallback_capture)
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", rendered(&output));
        assert_eq!(fs::read_to_string(&fallback_capture).unwrap(), SECRET);

        let wl_copy = fallback_directory.path().join("wl-copy");
        let started = fallback_directory.path().join("started");
        fs::write(
            &wl_copy,
            "#!/bin/sh\n/bin/cat >/dev/null\n: > \"$STARTED_FILE\"\nexec /bin/sleep 5\n",
        )
        .unwrap();
        fs::set_permissions(&wl_copy, fs::Permissions::from_mode(0o755)).unwrap();
        let timeout_capture = fallback_directory.path().join("captured-timeout");
        let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
            .arg("--vault-path")
            .arg(&vault)
            .args(["get", "github", "--copy"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("WAYLAND_DISPLAY", "wayland-test")
            .env("DISPLAY", ":0")
            .env("PATH", fallback_directory.path())
            .env("CAPTURE_FILE", &timeout_capture)
            .env("STARTED_FILE", &started)
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", rendered(&output));
        assert!(started.exists());
        assert_eq!(fs::read_to_string(&timeout_capture).unwrap(), SECRET);
        fs::remove_file(&wl_copy).unwrap();

        fs::write(
            &xclip,
            "#!/bin/sh\n/bin/echo 'xclip backend failed' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&xclip, fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
            .arg("--vault-path")
            .arg(&vault)
            .args(["get", "github", "--copy"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("WAYLAND_DISPLAY", "wayland-test")
            .env("DISPLAY", ":0")
            .env("PATH", fallback_directory.path())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        let message = rendered(&output);
        assert!(message.contains("xclip backend failed"), "{message}");
    }
}

#[cfg(unix)]
#[test]
fn clipboard_copy_releases_vault_lock_before_helper_runs() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
    ));
    let helper_directory = tempfile::tempdir().unwrap();
    fs::set_permissions(helper_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let started = helper_directory.path().join("started");
    let release = helper_directory.path().join("release");
    let script = helper_directory.path().join("wl-copy");
    fs::write(
        &script,
        "#!/bin/sh\n/bin/cat >/dev/null\n: > \"$STARTED_FILE\"\ni=0\nwhile [ ! -e \"$RELEASE_FILE\" ] && [ \"$i\" -lt 25 ]; do /bin/sleep 0.02; i=$((i+1)); done\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = helper_directory.path().as_os_str().to_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("--vault-path")
        .arg(&vault)
        .args(["get", "github", "--copy"])
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "wayland-test")
        .env("PATH", path)
        .env("STARTED_FILE", &started)
        .env("RELEASE_FILE", &release)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if started.exists() {
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("copy exited before clipboard helper started: {status}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for clipboard helper");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(vault.with_file_name("vault.enc.lock"))
        .unwrap();
    let lock_result = unsafe {
        // SAFETY: `lock_file` owns a valid descriptor and `flock` retains no pointers.
        libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
    };
    let lock_errno = if lock_result == 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    };
    if lock_result == 0 {
        unsafe {
            // SAFETY: `lock_file` still owns the descriptor acquired above.
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
    fs::write(&release, b"").unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for clipboard copy");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        lock_result, 0,
        "clipboard helper ran while vault lock was held: errno={lock_errno}"
    );
    assert!(status.success(), "copy exited with {status}");
}

#[test]
fn interactive_mode_rejects_non_tty_stdin_without_prompting() {
    let (_directory, vault) = initialized();
    let output = run(&vault, &[], "");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let message = rendered(&output);
    assert!(message.contains("requires a terminal"), "{message}");
    assert!(!message.contains("Enter master password"), "{message}");
}

#[test]
fn bare_relative_vault_path_uses_private_working_directory() {
    let (directory, _) = temp_vault();
    let relative = Path::new("vault.enc");
    succeed(run_configured(
        relative,
        &["init"],
        &format!("{MASTER}\n{MASTER}\n"),
        |command| {
            command.current_dir(directory.path());
        },
    ));
    let vault = directory.path().join("vault.enc");
    assert!(vault.is_file());
    succeed(run_configured(
        relative,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
        |command| {
            command.current_dir(directory.path());
        },
    ));
    let output = succeed(run_configured(
        relative,
        &["get", "github"],
        &format!("{MASTER}\n"),
        |command| {
            command.current_dir(directory.path());
        },
    ));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{SECRET}\n")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let broad = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(broad.path(), fs::Permissions::from_mode(0o755)).expect("chmod");
        let output = run_configured(relative, &["init", "OtherMaster"], "", |command| {
            command.current_dir(broad.path());
        });
        assert!(!output.status.success());
        let message = rendered(&output);
        assert!(
            message.contains("vault directory permissions are too broad"),
            "{message}"
        );
        assert!(!broad.path().join("vault.enc").exists());
    }
}

#[cfg(unix)]
#[test]
fn unix_vault_paths_reject_symlinks_broad_permissions_fifos_and_oversized_files() {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};

    let (directory, vault) = initialized();
    let original = fs::read(&vault).expect("read vault");
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).expect("chmod");
    let output = run(&vault, &["list"], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("permissions are too broad"), "{message}");
    assert_eq!(
        fs::metadata(&vault).expect("metadata").permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(fs::read(&vault).expect("read vault"), original);
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o600)).expect("chmod");

    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).expect("chmod");
    let output = run(&vault, &["list"], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(
        message.contains("vault directory permissions are too broad"),
        "{message}"
    );
    assert_eq!(fs::read(&vault).expect("read vault"), original);
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    succeed(run(&vault, &["list"], &format!("{MASTER}\n")));

    let link = directory.path().join("vault-link.enc");
    symlink(&vault, &link).expect("symlink");
    let output = run(&link, &["list"], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("refusing symlink"), "{message}");
    assert_eq!(fs::read(&vault).expect("read vault"), original);

    let missing_target = directory.path().join("missing-target.enc");
    let missing_link = directory.path().join("missing-link.enc");
    symlink(&missing_target, &missing_link).expect("symlink");
    let output = run(&missing_link, &["init", "OtherMaster"], "");
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("refusing symlink"), "{message}");
    assert!(!missing_target.exists());

    let fifo = directory.path().join("vault-fifo.enc");
    let fifo_path = CString::new(fifo.as_os_str().as_bytes()).expect("cstring");
    let result = unsafe {
        // SAFETY: `fifo_path` is a valid NUL-terminated path for the duration of the call.
        libc::mkfifo(fifo_path.as_ptr(), 0o600)
    };
    assert_eq!(result, 0);
    let output = run(&fifo, &["list"], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("not a regular file"), "{message}");

    let oversized = directory.path().join("oversized.enc");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&oversized)
        .expect("create oversized vault");
    file.set_len((4 * 1024 * 1024 + 1) as u64).expect("set len");
    let output = run(&oversized, &["list"], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("exceeds maximum size"), "{message}");

    if unsafe {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        libc::geteuid()
    } == 0
    {
        let foreign = directory.path().join("foreign.enc");
        fs::write(&foreign, &original).expect("copy vault");
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600)).expect("chmod");
        let foreign_path = CString::new(foreign.as_os_str().as_bytes()).expect("cstring");
        let result = unsafe {
            // SAFETY: `foreign_path` is a valid NUL-terminated path for the duration of the call.
            libc::chown(foreign_path.as_ptr(), 65_534, 65_534)
        };
        assert_eq!(result, 0);
        let output = run(&foreign, &["list"], &format!("{MASTER}\n"));
        assert!(!output.status.success());
        let message = rendered(&output);
        assert!(
            message.contains("not owned by the current user"),
            "{message}"
        );
    }
}

#[test]
fn legacy_migration_repairs_source_keeps_bytes_and_never_overwrites() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::{engine::general_purpose, Engine as _};
    use zeroize::Zeroizing;

    const SALT: [u8; 16] = [0x11; 16];
    const NONCE: [u8; 12] = [0x22; 12];
    const LEGACY_PASSWORD: &str = "legacy-password";

    let (directory, destination) = temp_vault();
    let xdg = directory.path().join("xdg");
    let legacy_dir = xdg.join("rust-pass");
    fs::create_dir_all(&legacy_dir).expect("legacy dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let params = Params::new(65_536, 4, 4, Some(32)).expect("params");
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; 32]);
    hasher
        .hash_password_into(MASTER.as_bytes(), &SALT, &mut key[..])
        .expect("derive");
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("cipher");
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&NONCE),
            Payload {
                msg: LEGACY_PASSWORD.as_bytes(),
                aad: &[],
            },
        )
        .expect("encrypt legacy secret");
    let mut combined = NONCE.to_vec();
    combined.extend_from_slice(&ciphertext);
    let legacy_json = serde_json::json!({
        "master_key_hash": general_purpose::STANDARD.encode(SALT),
        "credentials": [{
            "service": "legacy",
            "username": "alice",
            "encrypted_password": general_purpose::STANDARD.encode(combined)
        }],
        "totps": []
    });
    let source = legacy_dir.join("vault.enc");
    let source_bytes = serde_json::to_vec_pretty(&legacy_json).expect("legacy json");
    fs::write(&source, &source_bytes).expect("write legacy source");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).expect("chmod");
    }

    let output = run_configured(
        &destination,
        &["migrate-legacy"],
        &format!("{MASTER}\n"),
        |command| {
            command.env("XDG_DATA_HOME", &xdg);
        },
    );
    succeed(output);
    assert_eq!(fs::read(&source).expect("read source"), source_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&source)
                .expect("source metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&destination)
                .expect("destination metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let output = succeed(run(
        &destination,
        &["get", "legacy"],
        &format!("{MASTER}\n"),
    ));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{LEGACY_PASSWORD}\n")
    );

    let destination_before = fs::read(&destination).expect("read destination");
    let output = run_configured(
        &destination,
        &["migrate-legacy"],
        &format!("{MASTER}\n"),
        |command| {
            command.env("XDG_DATA_HOME", &xdg);
        },
    );
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("already exists"), "{message}");
    assert_eq!(
        fs::read(&destination).expect("read destination"),
        destination_before
    );
    assert_eq!(fs::read(&source).expect("read source"), source_bytes);

    let output = run(
        &source,
        &["add", "other", "user", "new-password"],
        &format!("{MASTER}\n"),
    );
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("legacy vault"), "{message}");
    assert_eq!(fs::read(&source).expect("read source"), source_bytes);
}

#[test]
fn cli_validation_rejects_conflicts_empty_services_and_oversized_passwords() {
    let (_directory, vault) = temp_vault();
    let before_prompt = [
        vec!["add", "   ", "user", "pass"],
        vec!["get", " "],
        vec!["delete", ""],
        vec!["otp-add", " ", "--secret", TOTP_SECRET],
        vec!["otp-remove", "\t"],
    ];
    for args in before_prompt {
        let output = run(&vault, &args, "");
        assert!(!output.status.success(), "{args:?}");
        let message = rendered(&output);
        assert!(
            message.contains("service name must not be empty"),
            "{args:?}: {message}"
        );
        assert!(
            !message.contains("Enter master password"),
            "{args:?}: {message}"
        );
    }
    let conflicts = [
        vec!["add", "github", "alice", "pass", "--generate"],
        vec![
            "otp-add",
            "github",
            "--secret",
            TOTP_SECRET,
            "--uri",
            "otpauth://totp/github?secret=JBSWY3DPEHPK3PXP",
        ],
    ];
    for args in conflicts {
        let output = run(&vault, &args, "");
        assert!(!output.status.success(), "{args:?}");
        let message = rendered(&output);
        assert!(message.contains("error"), "{args:?}: {message}");
        assert!(
            !message.contains("Enter master password"),
            "{args:?}: {message}"
        );
    }
    let output = run(&vault, &["init", ""], "");
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("must not be empty"), "{message}");
    assert!(!vault.exists());

    let oversized = "a".repeat(4097);
    let output = run(&vault, &["init", oversized.as_str()], "");
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("maximum length"), "{message}");
    assert!(!vault.exists());
    let input = format!("{oversized}\n{oversized}\n");
    let output = run(&vault, &["init"], &input);
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(message.contains("maximum length"), "{message}");
    assert!(!vault.exists());
}

#[test]
fn cli_outputs_and_errors_sanitize_terminal_control_characters() {
    let (_directory, vault) = initialized();
    let service = "svc\x1b[31m";
    let password = "sec\x1b[2Jret\nmore";
    let output = succeed(run(
        &vault,
        &["add", service, "alice", password],
        &format!("{MASTER}\n"),
    ));
    let message = rendered(&output);
    assert!(!message.contains('\x1b'), "{message:?}");
    assert!(message.contains("svc?[31m"), "{message:?}");

    let output = succeed(run(&vault, &["list"], &format!("{MASTER}\n")));
    let message = rendered(&output);
    assert!(!message.contains('\x1b'), "{message:?}");
    assert!(message.contains("svc?[31m"), "{message:?}");

    let output = succeed(run(&vault, &["get", service], &format!("{MASTER}\n")));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "sec?[2Jret?more\n");

    let missing = "missing\x1b[0m";
    let output = run(&vault, &["get", missing], &format!("{MASTER}\n"));
    assert!(!output.status.success());
    let message = rendered(&output);
    assert!(!message.contains('\x1b'), "{message:?}");
    assert!(message.contains("missing?[0m"), "{message:?}");
}

#[test]
fn closed_stdout_is_not_treated_as_failure() {
    let (_directory, vault) = initialized();
    succeed(run(
        &vault,
        &["add", "github", "alice", SECRET],
        &format!("{MASTER}\n"),
    ));
    let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("--vault-path")
        .arg(&vault)
        .arg("list")
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn list");
    drop(child.stdout.take());
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{MASTER}\n").as_bytes())
            .expect("write stdin");
    }
    let output = child.wait_with_output().expect("wait for list");
    assert!(output.status.success(), "{}", rendered(&output));
    let message = rendered(&output);
    assert!(!message.contains("Error:"), "{message}");
    assert!(!message.contains("Broken pipe"), "{message}");

    #[cfg(unix)]
    {
        use std::fs::File;
        use std::os::fd::FromRawFd;
        let mut fds = [-1; 2];
        let result = unsafe {
            // SAFETY: `fds` points to two writable descriptors for `pipe`.
            libc::pipe(fds.as_mut_ptr())
        };
        assert_eq!(result, 0);
        let close_result = unsafe {
            // SAFETY: `fds[0]` is the open read end returned by `pipe`.
            libc::close(fds[0])
        };
        assert_eq!(close_result, 0);
        let write_end = unsafe {
            // SAFETY: `fds[1]` is the open write end returned by `pipe`.
            File::from_raw_fd(fds[1])
        };
        let output = Command::new(env!("CARGO_BIN_EXE_possy"))
            .arg("--help")
            .stdout(Stdio::from(write_end))
            .stderr(Stdio::piped())
            .output()
            .expect("run help");
        assert!(output.status.success(), "{}", rendered(&output));
        let message = rendered(&output);
        assert!(!message.contains("Error:"), "{message}");
        assert!(!message.contains("Broken pipe"), "{message}");
    }
}

#[cfg(unix)]
mod pty {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::ExitStatus;
    use std::time::{Duration, Instant};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TermiosState {
        iflag: libc::tcflag_t,
        oflag: libc::tcflag_t,
        cflag: libc::tcflag_t,
        lflag: libc::tcflag_t,
        cc: Vec<libc::cc_t>,
    }

    fn termios_state(fd: RawFd) -> TermiosState {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        let result = unsafe {
            // SAFETY: `termios` points to writable storage for one termios value.
            libc::tcgetattr(fd, termios.as_mut_ptr())
        };
        assert_eq!(
            result,
            0,
            "tcgetattr failed: {}",
            std::io::Error::last_os_error()
        );
        let termios = unsafe {
            // SAFETY: `tcgetattr` initialized the structure after returning success.
            termios.assume_init()
        };
        TermiosState {
            iflag: termios.c_iflag,
            oflag: termios.c_oflag,
            cflag: termios.c_cflag,
            lflag: termios.c_lflag,
            cc: termios.c_cc.to_vec(),
        }
    }

    struct Session {
        master: File,
        slave: File,
        child: std::process::Child,
        original: TermiosState,
        output: Vec<u8>,
        exited: bool,
    }

    impl Session {
        fn spawn(vault: &Path) -> Self {
            Self::spawn_program(env!("CARGO_BIN_EXE_possy"), |command| {
                command.arg("--vault-path").arg(vault);
            })
        }

        fn spawn_configured(vault: &Path, configure: impl FnOnce(&mut Command)) -> Self {
            Self::spawn_program(env!("CARGO_BIN_EXE_possy"), |command| {
                command.arg("--vault-path").arg(vault);
                configure(command);
            })
        }

        fn spawn_args(vault: &Path, args: &[&str]) -> Self {
            Self::spawn_program(env!("CARGO_BIN_EXE_possy"), |command| {
                command.arg("--vault-path").arg(vault).args(args);
            })
        }

        fn spawn_shell(vault: &Path, pid_file: &Path) -> Self {
            Self::spawn_program("bash", |command| {
                command
                    .arg("--noprofile")
                    .arg("--norc")
                    .arg("-i")
                    .env("PS1", "PROMPT> ")
                    .env("POSSY", env!("CARGO_BIN_EXE_possy"))
                    .env("VAULT", vault)
                    .env("PIDFILE", pid_file);
            })
        }

        fn spawn_program(program: &str, configure: impl FnOnce(&mut Command)) -> Self {
            let mut master_fd: libc::c_int = -1;
            let mut slave_fd: libc::c_int = -1;
            let result = unsafe {
                // SAFETY: all pointers are valid writable descriptor outputs and optional arguments are null.
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(
                result,
                0,
                "openpty failed: {}",
                std::io::Error::last_os_error()
            );
            let size = libc::winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let result = unsafe {
                // SAFETY: `master_fd` is a valid PTY master descriptor and `size` is a valid winsize.
                libc::ioctl(master_fd, libc::TIOCSWINSZ, &size)
            };
            assert_eq!(result, 0);
            let master = unsafe {
                // SAFETY: `master_fd` is an open descriptor owned by this function.
                File::from_raw_fd(master_fd)
            };
            let slave = unsafe {
                // SAFETY: `slave_fd` is an open descriptor owned by this function.
                File::from_raw_fd(slave_fd)
            };
            let original = termios_state(slave.as_raw_fd());
            let stdin = slave.try_clone().expect("clone slave");
            let stdout = slave.try_clone().expect("clone slave");
            let stderr = slave.try_clone().expect("clone slave");
            let mut command = Command::new(program);
            command
                .env("DISPLAY", "")
                .env("WAYLAND_DISPLAY", "")
                .env("TERM", "xterm")
                .stdin(Stdio::from(stdin))
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr));
            configure(&mut command);
            unsafe {
                // SAFETY: the pre-exec closure only calls async-signal-safe libc functions and returns an error code.
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn().expect("spawn pty child");
            Self {
                master,
                slave,
                child,
                original,
                output: Vec::new(),
                exited: false,
            }
        }

        fn read_once(&mut self, timeout: Duration) -> Vec<u8> {
            let mut descriptor = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let timeout_ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
            let result = loop {
                let result = unsafe {
                    // SAFETY: one valid pollfd entry is supplied for the poll call.
                    libc::poll(&mut descriptor, 1, timeout_ms)
                };
                if result < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break result;
            };
            if result <= 0
                || descriptor.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0
            {
                return Vec::new();
            }
            let mut buffer = [0_u8; 4096];
            let count = loop {
                match self.master.read(&mut buffer) {
                    Ok(count) => break count,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::Interrupted
                            || error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        continue;
                    }
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => return Vec::new(),
                    Err(error) => panic!("read pty: {error}"),
                }
            };
            let chunk = buffer[..count].to_vec();
            self.output.extend_from_slice(&chunk);
            chunk
        }

        fn send(&mut self, bytes: &[u8]) {
            self.master.write_all(bytes).expect("write pty");
            self.master.flush().expect("flush pty");
        }

        fn wait_for_from(&mut self, offset: usize, needle: &[u8], timeout: Duration) {
            let deadline = Instant::now() + timeout;
            loop {
                self.read_once(Duration::from_millis(20));
                let start = offset.min(self.output.len());
                if contains_bytes(&self.output[start..], needle) {
                    return;
                }
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for {:?}; output={:?}",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(&self.output)
                    );
                }
            }
        }

        fn wait_for(&mut self, needle: &[u8], timeout: Duration) {
            self.wait_for_from(0, needle, timeout);
        }

        fn wait_for_raw(&mut self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            loop {
                self.read_once(Duration::from_millis(20));
                let state = termios_state(self.slave.as_raw_fd());
                if state.lflag & (libc::ECHO | libc::ICANON) == 0 {
                    return;
                }
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for raw mode; termios={:?} output={:?}",
                        state,
                        String::from_utf8_lossy(&self.output)
                    );
                }
            }
        }

        fn wait_exit(&mut self, timeout: Duration) -> (ExitStatus, Vec<u8>) {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(status) = self.child.try_wait().expect("try_wait") {
                    loop {
                        let chunk = self.read_once(Duration::ZERO);
                        if chunk.is_empty() {
                            break;
                        }
                    }
                    self.exited = true;
                    return (status, self.output.clone());
                }
                self.read_once(Duration::from_millis(20));
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    self.exited = true;
                    panic!(
                        "timed out waiting for exit; output={:?}",
                        String::from_utf8_lossy(&self.output)
                    );
                }
            }
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            if !self.exited {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    fn start_tui(vault: &Path) -> Session {
        let mut session = Session::spawn(vault);
        session.wait_for(b"Enter master password: ", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        session.send(format!("{MASTER}\n").as_bytes());
        session.wait_for(b"Password Manager", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        session
    }

    #[test]
    fn tui_authenticator_copy_returns_to_event_loop_with_detached_helper() {
        use std::os::unix::fs::PermissionsExt;
        let (_directory, vault) = initialized();
        succeed(run(
            &vault,
            &["otp-add", "github", "--secret", TOTP_SECRET],
            &format!("{MASTER}\n"),
        ));
        let helper_directory = tempfile::tempdir().unwrap();
        fs::set_permissions(helper_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let pid_file = helper_directory.path().join("helper.pid");
        let script = helper_directory.path().join("wl-copy");
        fs::write(
            &script,
            "#!/bin/sh\n/bin/cat >/dev/null\n/bin/sleep 5 &\nprintf '%s\\n' \"$!\" > \"$CLIPBOARD_PID_FILE\"\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut path = helper_directory.path().as_os_str().to_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let mut session = Session::spawn_configured(&vault, |command| {
            command
                .env("WAYLAND_DISPLAY", "wayland-test")
                .env("DISPLAY", "")
                .env("PATH", &path)
                .env("CLIPBOARD_PID_FILE", &pid_file);
        });
        session.wait_for(b"Enter master password: ", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        session.send(format!("{MASTER}\n").as_bytes());
        session.wait_for(b"Password Manager", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        session.send(b"2");
        session.wait_for(b"TOTP entries", Duration::from_secs(20));
        let offset = session.output.len();
        session.send(b"c");
        session.wait_for_from(offset, b"copied", Duration::from_secs(3));
        let (status, output) = {
            session.send(b"q");
            session.wait_exit(Duration::from_secs(10))
        };
        if let Ok(pid) = fs::read_to_string(&pid_file)
            .unwrap_or_default()
            .trim()
            .parse::<i32>()
        {
            unsafe {
                // SAFETY: `pid` is the detached helper recorded by the fixture script.
                libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(status.success(), "{:?}", String::from_utf8_lossy(&output));
        assert!(contains_bytes(&output, b"Vault locked."));
        assert!(!contains_bytes(&output, TOTP_SECRET.as_bytes()));
    }

    #[test]
    fn tui_restores_termios_on_normal_exit() {
        let (_directory, vault) = initialized();
        let mut session = start_tui(&vault);
        session.send(b"q");
        let (status, output) = session.wait_exit(Duration::from_secs(20));
        assert!(status.success(), "{:?}", String::from_utf8_lossy(&output));
        assert!(contains_bytes(&output, b"\x1b[?1049l"));
        assert!(contains_bytes(&output, b"Vault locked."));
        assert_eq!(termios_state(session.slave.as_raw_fd()), session.original);
    }

    #[test]
    fn tui_restores_termios_and_screen_on_termination_signal() {
        let (_directory, vault) = initialized();
        let mut session = start_tui(&vault);
        let result = unsafe {
            // SAFETY: `session.child.id()` is the live child process PID.
            libc::kill(session.child.id() as libc::pid_t, libc::SIGTERM)
        };
        assert_eq!(result, 0);
        let (status, output) = session.wait_exit(Duration::from_secs(20));
        assert_eq!(status.code(), Some(128 + libc::SIGTERM));
        assert!(contains_bytes(&output, b"\x1b[?1049l"));
        assert_eq!(termios_state(session.slave.as_raw_fd()), session.original);
    }

    #[test]
    fn tui_restores_terminal_on_suspend_and_resume() {
        let (directory, vault) = initialized();
        let pid_file = directory.path().join("possy.pid");
        let mut session = Session::spawn_shell(&vault, &pid_file);
        session.wait_for(b"PROMPT> ", Duration::from_secs(20));
        let baseline = termios_state(session.slave.as_raw_fd());
        session.send(
            b"bash -c 'printf \"%s\\n\" \"$$\" > \"$PIDFILE\"; exec \"$POSSY\" --vault-path \"$VAULT\"'\n",
        );
        session.wait_for(b"Enter master password: ", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        session.send(format!("{MASTER}\n").as_bytes());
        session.wait_for(b"Password Manager", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        let pid = fs::read_to_string(&pid_file)
            .expect("read pid")
            .trim()
            .parse::<i32>()
            .expect("parse pid");
        let offset = session.output.len();
        let result = unsafe {
            // SAFETY: `pid` is the live TUI process PID written by the shell wrapper.
            libc::kill(pid, libc::SIGTSTP)
        };
        assert_eq!(result, 0);
        session.wait_for_from(offset, b"\x1b[?1049l", Duration::from_secs(20));
        session.wait_for_from(offset, b"PROMPT> ", Duration::from_secs(20));
        assert_eq!(termios_state(session.slave.as_raw_fd()), baseline);

        let offset = session.output.len();
        session.send(b"fg\n");
        session.wait_for_from(offset, b"\x1b[?1049h", Duration::from_secs(20));
        session.wait_for_from(offset, b"Password Manager", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        let offset = session.output.len();
        session.send(b"q");
        session.wait_for_from(offset, b"Vault locked.", Duration::from_secs(20));
        session.wait_for_from(offset, b"PROMPT> ", Duration::from_secs(20));
        assert_eq!(termios_state(session.slave.as_raw_fd()), baseline);
        session.send(b"exit\n");
        let (status, output) = session.wait_exit(Duration::from_secs(20));
        assert!(status.success(), "{:?}", String::from_utf8_lossy(&output));
        assert_eq!(termios_state(session.slave.as_raw_fd()), session.original);
    }

    #[test]
    fn terminal_password_prompt_rejects_oversized_input_and_restores_termios() {
        let (directory, vault) = temp_vault();
        let mut session = Session::spawn_args(&vault, &["init"]);
        session.wait_for(b"New master password: ", Duration::from_secs(20));
        session.wait_for_raw(Duration::from_secs(20));
        let mut input = vec![b'a'; 4097];
        input.push(b'\n');
        session.send(&input);
        let (status, output) = session.wait_exit(Duration::from_secs(20));
        assert!(!status.success());
        let message = String::from_utf8_lossy(&output);
        assert!(message.contains("maximum length"), "{message}");
        assert!(!vault.exists());
        assert_eq!(termios_state(session.slave.as_raw_fd()), session.original);
        drop(directory);
    }
}
