# possy

`possy` is a local terminal password manager and TOTP authenticator written in Rust.

## Build and run

```bash
cargo build --release
./target/release/possy init
./target/release/possy
```

## Security notes

- The vault and its parent directory must be private to the current user. New vaults are created with mode `0600` inside a `0700` directory. Existing vaults with broad permissions, wrong ownership, symlinks, or non-regular files are rejected instead of silently modified.
- Vault reads and updates use a locked, private descriptor and atomic replacement with directory syncing. Concurrent writers are serialized with `flock`, and the TUI refreshes without blocking when another process holds the lock.
- Secrets are kept in `Zeroizing` buffers where practical, clipboard commands receive secrets on stdin rather than in arguments, and output is sanitized for terminal control sequences.
- Clipboard contents are not automatically cleared after copying; clear or replace them manually after use. TOTP codes expire on their configured period. Wayland's `wl-copy` is used when available, with `xclip`/`xsel` as an X11 fallback.

## CLI secret exposure

For compatibility, `init` and `add` accept a positional password, and `otp-add` accepts `--secret` or `--uri`. Values passed on the command line are visible to other local processes through process arguments. Prefer the interactive prompt by omitting the password/secret argument. Use `--` before a positional value that starts with `-`. `--generate` conflicts with an explicit password, and `--secret` conflicts with `--uri`.

## Legacy migration

`migrate-legacy` reads the legacy `rust-pass` vault (defaulting to `$XDG_DATA_HOME/rust-pass/vault.enc`, or `~/.local/share/rust-pass/vault.enc`) and writes a new authenticated vault without overwriting an existing destination. The legacy format encrypts individual secrets but does not authenticate service names, usernames, or TOTP metadata; migration re-encrypts and authenticates all entries under the current format. Legacy vaults cannot be modified in place, and migration explicitly repairs overly broad permissions on the legacy source after a successful decrypt.
