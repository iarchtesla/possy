<div align="center"><pre>
█▀▀▀▀▄ ▄▀▀▀▀▄ ▄▀▀▀▀▀ ▄▀▀▀▀▀ █    █
█    █ █    █ ▀▄▄▄▄  ▀▄▄▄▄  █    █
█    █ █    █      █      █ █    █
█▀▀▀▀   ▀▀▀▀  ▀▀▀▀▀  ▀▀▀▀▀   ▀▀▀▀█
 █                                █ 
                               ▀▀▀▀▀    
                             
  

</pre></div>

## Overview

possy is a local terminal password manager and TOTP authenticator written in Rust. It stores credentials and TOTP entries in an encrypted vault and provides both a full-screen terminal interface and command-line subcommands.

## Purpose

possy keeps passwords and TOTP secrets in one encrypted local vault so they can be managed and retrieved from the terminal. It supports credential storage, TOTP generation from Base32 secrets or otpauth URIs, clipboard copying, and migration of legacy rust-pass vaults.

## Usage

Build with Cargo:

```bash
cargo build --release
```

Initialize a vault:

```bash
./target/release/possy init
```

Launch the terminal interface:

```bash
./target/release/possy
```

Use `--vault-path <PATH>` to select a vault other than the default, or `--help` to list command-line subcommands.
