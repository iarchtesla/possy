# possy

`possy` is a local terminal password manager and TOTP authenticator written in Rust.
It stores encrypted credentials and one-time-password secrets in an encrypted vault.
Master-password and secret input is read silently.

## Build & Run

```bash
cargo build --release
install -Dm755 target/release/possy ~/.local/bin/possy
possy
possy --help
```

Requires `~/.local/bin` on `PATH`.

## Core Commands

```text
possy init [master-password]
possy add <service> <username> [password] [--generate]
possy get <service> [--copy]
possy list
possy delete <service>

possy otp-add <service> [--secret <secret> | --uri <otpauth-uri>]
possy otp-get <service> [--copy]
possy otp-list
possy otp-remove <service>

possy migrate-legacy [source]
possy                 # full-screen interactive TUI when no subcommand is given
```
