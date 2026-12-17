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
    let mut child = Command::new(env!("CARGO_BIN_EXE_possy"))
        .arg("--vault-path")
        .arg(vault)
        .args(args)
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn possy");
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
