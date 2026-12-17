// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::crypto::{self, KdfParams, KEY_LEN, NONCE_LEN, SALT_LEN};
use crate::totp::{Algorithm, TotpEntry};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"POSSYVLT";
const FORMAT_VERSION: u16 = 1;
const KDF_ID: u8 = 1;
const KDF_VERSION: u8 = 0x13;
const HEADER_LEN: usize = 54;
const GCM_TAG_LEN: usize = 16;
const LEGACY_KDF: KdfParams = KdfParams {
    m_cost: 65_536,
    t_cost: 4,
    p_cost: 4,
};

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub totps: Vec<TotpEntry>,
}

impl Vault {
    pub fn validate(&self) -> Result<()> {
        let mut services = std::collections::HashSet::new();
        for credential in &self.credentials {
            if credential.service.is_empty() {
                return Err(anyhow!("service name must not be empty"));
            }
            if !services.insert(credential.service.as_str()) {
                return Err(anyhow!("service '{}' already exists", credential.service));
            }
        }
        let mut totp_services = std::collections::HashSet::new();
        for entry in &self.totps {
            entry.validate()?;
            if !totp_services.insert(entry.service.as_str()) {
                return Err(anyhow!(
                    "TOTP already configured for service '{}'",
                    entry.service
                ));
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub service: String,
    pub username: String,
    pub password: String,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

pub struct VaultKey {
    pub key: zeroize::Zeroizing<[u8; KEY_LEN]>,
    pub salt: [u8; SALT_LEN],
    pub kdf: KdfParams,
}

impl VaultKey {
    fn from_password(master_password: &str, salt: [u8; SALT_LEN], kdf: KdfParams) -> Result<Self> {
        let key = crypto::derive_key(master_password, &salt, kdf)?;
        Ok(Self { key, salt, kdf })
    }

    fn new_random(master_password: &str) -> Result<Self> {
        let salt = crypto::random_array::<SALT_LEN>()?;
        Self::from_password(master_password, salt, KdfParams::default())
    }
}

pub struct VaultGuard {
    pub vault: Vault,
    pub key_material: VaultKey,
    pub path: PathBuf,
}

impl VaultGuard {
    pub fn init(path: &Path, master_password: &str) -> Result<()> {
        let _lock = FileLock::acquire(path)?;
        if path.try_exists()? {
            return Err(anyhow!("Vault already exists at {}", path.display()));
        }
        let key_material = VaultKey::new_random(master_password)?;
        let vault = Vault::default();
        let bytes = encrypt_vault(&vault, &key_material)?;
        atomic_write(path, &bytes, false)
    }

    pub fn open(path: &Path, master_password: &str) -> Result<Self> {
        if !is_regular_file(path)? {
            return Err(anyhow!("Vault does not exist. Run 'possy init' first."));
        }
        let _lock = FileLock::acquire(path)?;
        check_private_file(path)?;
        let raw = fs::read(path).with_context(|| format!("read vault {}", path.display()))?;
        let (vault, key_material, _) = read_vault_bytes(&raw, master_password)?;
        Ok(Self {
            vault,
            key_material,
            path: path.to_path_buf(),
        })
    }

    pub fn refresh(&mut self) -> Result<()> {
        let _lock = FileLock::acquire(&self.path)?;
        let vault = self.read_current()?;
        self.vault = vault;
        Ok(())
    }

    pub fn mutate<F>(&mut self, update: F) -> Result<()>
    where
        F: FnOnce(&mut Vault) -> Result<()>,
    {
        let _lock = FileLock::acquire(&self.path)?;
        let mut vault = self.read_current()?;
        update(&mut vault)?;
        vault.validate()?;
        let bytes = encrypt_vault(&vault, &self.key_material)?;
        atomic_write(&self.path, &bytes, true)?;
        self.vault = vault;
        Ok(())
    }

    fn read_current(&self) -> Result<Vault> {
        check_private_file(&self.path)?;
        let raw =
            fs::read(&self.path).with_context(|| format!("read vault {}", self.path.display()))?;
        decrypt_vault_with_key(&raw, &self.key_material)
    }
}

fn read_vault_bytes(raw: &[u8], master_password: &str) -> Result<(Vault, VaultKey, bool)> {
    if raw.first() == Some(&b'P') || raw.starts_with(MAGIC) {
        let (vault, key_material) = read_encrypted_vault(raw, master_password)?;
        return Ok((vault, key_material, false));
    }
    let first = raw
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .ok_or_else(|| anyhow!("empty vault"))?;
    if *first != b'{' {
        return Err(anyhow!("unrecognized vault format"));
    }
    let vault = read_legacy_vault(raw, master_password)?;
    let salt = legacy_salt(raw)?;
    let key = crypto::derive_key(master_password, &salt, LEGACY_KDF)?;
    Ok((
        vault,
        VaultKey {
            key,
            salt,
            kdf: LEGACY_KDF,
        },
        true,
    ))
}

fn read_encrypted_vault(raw: &[u8], master_password: &str) -> Result<(Vault, VaultKey)> {
    let header = read_header(raw)?;
    if raw.len() < HEADER_LEN + GCM_TAG_LEN {
        return Err(anyhow!("truncated encrypted vault"));
    }
    let key_material = VaultKey::from_password(master_password, header.salt, header.kdf)?;
    let aad = &raw[..HEADER_LEN];
    let ciphertext = &raw[HEADER_LEN..];
    let plaintext = crypto::decrypt(&key_material.key, &header.nonce, aad, ciphertext)
        .map_err(|_| incorrect_password_or_corrupted())?;
    let vault: Vault = serde_json::from_slice(plaintext.as_slice())
        .map_err(|_| incorrect_password_or_corrupted())?;
    vault
        .validate()
        .map_err(|_| incorrect_password_or_corrupted())?;
    Ok((vault, key_material))
}

fn incorrect_password_or_corrupted() -> anyhow::Error {
    anyhow!("incorrect master password or vault data is corrupted")
}

#[derive(Clone, Copy)]
struct Header {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
}

fn read_header(raw: &[u8]) -> Result<Header> {
    if raw.len() < HEADER_LEN {
        return Err(anyhow!("truncated encrypted vault header"));
    }
    if &raw[0..8] != MAGIC {
        return Err(anyhow!("invalid vault magic"));
    }
    let version = u16::from_be_bytes(array_at::<2>(raw, 8)?);
    if version != FORMAT_VERSION {
        return Err(anyhow!("unsupported vault format version: {version}"));
    }
    if raw[10] != KDF_ID || raw[11] != KDF_VERSION {
        return Err(anyhow!("unsupported vault key derivation"));
    }
    let kdf = KdfParams {
        m_cost: u32::from_be_bytes(array_at::<4>(raw, 12)?),
        t_cost: u32::from_be_bytes(array_at::<4>(raw, 16)?),
        p_cost: u32::from_be_bytes(array_at::<4>(raw, 20)?),
    };
    kdf.validate()?;
    let salt_len = raw[24];
    let nonce_len = raw[25];
    if usize::from(salt_len) != SALT_LEN || usize::from(nonce_len) != NONCE_LEN {
        return Err(anyhow!("invalid vault salt or nonce length"));
    }
    let salt = array_at::<SALT_LEN>(raw, 26)?;
    let nonce = array_at::<NONCE_LEN>(raw, 26 + SALT_LEN)?;
    Ok(Header { kdf, salt, nonce })
}

fn array_at<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| anyhow!("invalid vault offset"))?;
    if raw.len() < end {
        return Err(anyhow!("truncated vault"));
    }
    raw[offset..end]
        .try_into()
        .map_err(|_| anyhow!("invalid vault array"))
}

fn header_bytes(header: Header) -> Vec<u8> {
    let mut output = Vec::with_capacity(HEADER_LEN);
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    output.push(KDF_ID);
    output.push(KDF_VERSION);
    output.extend_from_slice(&header.kdf.m_cost.to_be_bytes());
    output.extend_from_slice(&header.kdf.t_cost.to_be_bytes());
    output.extend_from_slice(&header.kdf.p_cost.to_be_bytes());
    output.push(SALT_LEN as u8);
    output.push(NONCE_LEN as u8);
    output.extend_from_slice(&header.salt);
    output.extend_from_slice(&header.nonce);
    output
}

fn encrypt_vault(vault: &Vault, key_material: &VaultKey) -> Result<Vec<u8>> {
    vault.validate()?;
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(vault)?);
    let nonce = crypto::random_array::<NONCE_LEN>()?;
    let aad = header_bytes(Header {
        kdf: key_material.kdf,
        salt: key_material.salt,
        nonce,
    });
    let ciphertext = crypto::encrypt(&key_material.key, &nonce, &aad, plaintext.as_slice())?;
    let mut output = aad;
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

#[derive(Deserialize)]
struct LegacyVault {
    master_key_hash: String,
    #[serde(default)]
    credentials: Vec<LegacyCredential>,
    #[serde(default)]
    totps: Vec<LegacyTotpEntry>,
}

#[derive(Deserialize)]
struct LegacyCredential {
    service: String,
    username: String,
    encrypted_password: String,
}

#[derive(Deserialize)]
struct LegacyTotpEntry {
    service: String,
    #[serde(default = "default_digits")]
    digits: u32,
    #[serde(default = "default_period")]
    period: u64,
    #[serde(default)]
    algorithm: Algorithm,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    account: Option<String>,
    encrypted_secret: String,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

fn legacy_json(raw: &[u8]) -> Result<LegacyVault> {
    let json: LegacyVault =
        serde_json::from_slice(raw).map_err(|_| anyhow!("invalid legacy vault"))?;
    if json.master_key_hash.is_empty() {
        return Err(anyhow!("invalid legacy vault salt"));
    }
    Ok(json)
}

fn legacy_salt(raw: &[u8]) -> Result<[u8; SALT_LEN]> {
    let json = legacy_json(raw)?;
    let decoded = general_purpose::STANDARD
        .decode(json.master_key_hash)
        .map_err(|_| anyhow!("invalid legacy vault salt"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("invalid legacy vault salt length"))
}

fn decrypt_vault_with_key(raw: &[u8], key_material: &VaultKey) -> Result<Vault> {
    if raw.first() == Some(&b'P') || raw.starts_with(MAGIC) {
        let header = read_header(raw)?;
        if raw.len() < HEADER_LEN + GCM_TAG_LEN {
            return Err(anyhow!("truncated encrypted vault"));
        }
        if header.salt != key_material.salt || header.kdf != key_material.kdf {
            return Err(incorrect_password_or_corrupted());
        }
        let aad = &raw[..HEADER_LEN];
        let ciphertext = &raw[HEADER_LEN..];
        let plaintext = crypto::decrypt(&key_material.key, &header.nonce, aad, ciphertext)
            .map_err(|_| incorrect_password_or_corrupted())?;
        let vault: Vault = serde_json::from_slice(plaintext.as_slice())
            .map_err(|_| incorrect_password_or_corrupted())?;
        vault
            .validate()
            .map_err(|_| incorrect_password_or_corrupted())?;
        return Ok(vault);
    }
    let first = raw
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .ok_or_else(|| anyhow!("empty vault"))?;
    if *first != b'{' {
        return Err(anyhow!("unrecognized vault format"));
    }
    if legacy_salt(raw)? != key_material.salt {
        return Err(incorrect_password_or_corrupted());
    }
    decrypt_legacy_vault(legacy_json(raw)?, &key_material.key)
}

fn read_legacy_vault(raw: &[u8], master_password: &str) -> Result<Vault> {
    let legacy = legacy_json(raw)?;
    let salt = legacy_salt(raw)?;
    let key = crypto::derive_key(master_password, &salt, LEGACY_KDF)?;
    decrypt_legacy_vault(legacy, &key)
}

fn decrypt_legacy_vault(legacy: LegacyVault, key: &[u8; KEY_LEN]) -> Result<Vault> {
    let mut authenticated = false;
    let mut credentials = Vec::with_capacity(legacy.credentials.len());
    for credential in legacy.credentials {
        let password = legacy_decrypt_string(key, &credential.encrypted_password)
            .map_err(|_| incorrect_password_or_corrupted())?;
        authenticated = true;
        credentials.push(Credential {
            service: credential.service,
            username: credential.username,
            password: password.to_string(),
        });
    }
    let mut totps = Vec::with_capacity(legacy.totps.len());
    for entry in legacy.totps {
        let secret = legacy_decrypt(key, &entry.encrypted_secret)
            .map_err(|_| incorrect_password_or_corrupted())?;
        authenticated = true;
        let converted = TotpEntry {
            service: entry.service,
            digits: entry.digits,
            period: entry.period,
            algorithm: entry.algorithm,
            issuer: entry.issuer,
            account: entry.account,
            secret: secret.to_vec(),
        };
        totps.push(converted);
    }
    if !authenticated {
        return Err(anyhow!(
            "legacy vault has no authenticated entries; back it up and create a new vault"
        ));
    }
    let vault = Vault { credentials, totps };
    vault
        .validate()
        .map_err(|_| incorrect_password_or_corrupted())?;
    Ok(vault)
}

fn legacy_decrypt_string(key: &[u8; KEY_LEN], encoded: &str) -> Result<zeroize::Zeroizing<String>> {
    let plaintext = legacy_decrypt(key, encoded)?;
    let value = String::from_utf8(plaintext.to_vec()).map_err(|_| anyhow!("invalid UTF-8"))?;
    Ok(zeroize::Zeroizing::new(value))
}

fn legacy_decrypt(key: &[u8; KEY_LEN], encoded: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let combined = general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| anyhow!("invalid legacy ciphertext"))?;
    if combined.len() < NONCE_LEN + GCM_TAG_LEN {
        return Err(anyhow!("invalid legacy ciphertext length"));
    }
    let nonce: [u8; NONCE_LEN] = array_at::<NONCE_LEN>(&combined, 0)?;
    crypto::decrypt(key, &nonce, &[], &combined[NONCE_LEN..])
}

pub fn migrate_legacy(source: &Path, destination: &Path, master_password: &str) -> Result<()> {
    if source == destination {
        return Err(anyhow!("source and destination must differ"));
    }
    let _lock = FileLock::acquire(destination)?;
    if destination.try_exists()? {
        return Err(anyhow!(
            "destination vault already exists at {}",
            destination.display()
        ));
    }
    if !is_regular_file(source)? {
        return Err(anyhow!("legacy vault does not exist: {}", source.display()));
    }
    let raw =
        fs::read(source).with_context(|| format!("read legacy vault {}", source.display()))?;
    if raw.starts_with(MAGIC) || raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(anyhow!("source is not a legacy vault"));
    }
    let vault = read_legacy_vault(&raw, master_password)?;
    let key_material = VaultKey::new_random(master_password)?;
    let bytes = encrypt_vault(&vault, &key_material)?;
    atomic_write(destination, &bytes, false)
}

pub fn expand_path(path: impl AsRef<Path>) -> Result<PathBuf> {
    let path = path.as_ref();
    let lossy = path.to_string_lossy();
    if !lossy.starts_with('~') {
        return Ok(path.to_path_buf());
    }
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("tilde-expanded paths must be valid UTF-8"))?;
    if text == "~" {
        return home_dir();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        let rest = rest.trim_start_matches('/');
        return Ok(home_dir()?.join(rest));
    }
    if let Some(rest) = text.strip_prefix("~\\") {
        return Ok(home_dir()?.join(rest));
    }
    Err(anyhow!(
        "unsupported tilde syntax; only ~, ~/, and ~\\ are supported"
    ))
}

pub fn default_vault_path() -> Result<PathBuf> {
    let data_home = match std::env::var_os("XDG_DATA_HOME") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => home_dir()?.join(".local").join("share"),
    };
    Ok(data_home.join("possy").join("vault.enc"))
}

pub fn home_dir() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    Err(anyhow!("home directory is not available"))
}

pub fn resolve_vault_path(override_path: Option<&Path>) -> Result<PathBuf> {
    match override_path {
        Some(path) => expand_path(path),
        None => Ok(default_vault_path()?),
    }
}

fn check_private_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(anyhow!("vault is not a regular file"));
    }
    #[cfg(unix)]
    {
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

fn is_regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(anyhow!("refusing symlink vault path"));
            }
            Ok(metadata.is_file())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    let directory = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    match fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(anyhow!("vault parent is not a regular directory"));
            }
            #[cfg(unix)]
            {
                let mode = metadata.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(anyhow!(
                        "vault directory permissions are too broad; run chmod 700 {}",
                        directory.display()
                    ));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(directory)?;
                let mut permissions = fs::metadata(directory)?.permissions();
                permissions.set_mode(0o700);
                fs::set_permissions(directory, permissions)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(directory)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub struct FileLock {
    #[cfg(unix)]
    file: std::fs::File,
}

impl FileLock {
    pub fn acquire(vault_path: &Path) -> Result<Self> {
        let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let file_name = vault_path
            .file_name()
            .ok_or_else(|| anyhow!("vault path has no file name"))?;
        let mut lock_name = OsString::from(file_name);
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        if let Ok(metadata) = fs::symlink_metadata(&lock_path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(anyhow!("invalid vault lockfile"));
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&lock_path)?;
        #[cfg(unix)]
        {
            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&lock_path, permissions)?;
            let result = unsafe {
                // SAFETY: `file` owns a valid descriptor; `flock` retains no pointers.
                libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX)
            };
            if result != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            // SAFETY: `self.file` still owns its descriptor; `flock` retains no pointers.
            let _ = libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.file), libc::LOCK_UN);
        }
    }
}

pub struct TempFile {
    path: PathBuf,
    file: fs::File,
    published: bool,
}

impl TempFile {
    fn create(destination: &Path) -> Result<Self> {
        let parent = destination.parent().unwrap_or_else(|| Path::new("."));
        let file_name = destination
            .file_name()
            .ok_or_else(|| anyhow!("destination has no file name"))?;
        let suffix = crypto::random_array::<8>()?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut temp_name = OsString::from(".");
        temp_name.push(file_name);
        temp_name.push(".tmp-");
        temp_name.push(suffix);
        let path = parent.join(temp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&path)?;
        #[cfg(unix)]
        {
            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&path, permissions)?;
        }
        Ok(Self {
            path,
            file,
            published: false,
        })
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn atomic_write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(anyhow!("refusing to replace non-regular vault"));
            }
            if !replace {
                return Err(anyhow!("Vault already exists at {}", path.display()));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut temporary = TempFile::create(path)?;
    temporary.file.write_all(bytes)?;
    temporary.file.sync_all()?;
    #[cfg(unix)]
    {
        let mut permissions = temporary.file.metadata()?.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&temporary.path, permissions)?;
    }
    if replace {
        fs::rename(&temporary.path, path)?;
    } else {
        fs::hard_link(&temporary.path, path)?;
        fs::remove_file(&temporary.path)?;
    }
    temporary.published = true;
    #[cfg(unix)]
    {
        let directory = fs::File::open(parent)?;
        directory.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_encrypt(key: &[u8; KEY_LEN], plaintext: &[u8]) -> String {
        let nonce = crypto::random_array::<NONCE_LEN>().expect("nonce");
        let ciphertext = crypto::encrypt(key, &nonce, &[], plaintext).expect("encrypt");
        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ciphertext);
        general_purpose::STANDARD.encode(combined)
    }

    #[test]
    fn encrypted_header_layout_and_round_trip() {
        let key_material = VaultKey::new_random("master").expect("key");
        let bytes = encrypt_vault(&Vault::default(), &key_material).expect("encrypt vault");
        assert_eq!(HEADER_LEN, 54);
        assert!(bytes.len() > HEADER_LEN + GCM_TAG_LEN);
        assert_eq!(&bytes[..8], MAGIC);
        let (vault, _) = read_encrypted_vault(&bytes, "master").expect("decrypt vault");
        vault.validate().expect("validate");
        assert!(read_encrypted_vault(&bytes, "wrong").is_err());
    }

    #[test]
    fn expand_path_handles_tilde_without_filesystem_side_effects() {
        let home = home_dir().expect("home");
        assert_eq!(expand_path("~").unwrap(), home);
        assert_eq!(expand_path("~/").unwrap(), home);
        assert_eq!(expand_path("~/vault").unwrap(), home.join("vault"));
        assert_eq!(expand_path("relative").unwrap(), PathBuf::from("relative"));
        for unsupported in ["~user", "~user/vault", "~other", "~other/file"] {
            assert!(expand_path(unsupported).is_err(), "{unsupported}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let invalid = OsString::from_vec(b"~/\xff".to_vec());
            assert!(expand_path(PathBuf::from(invalid)).is_err());
            let untouched = OsString::from_vec(b"\xff".to_vec());
            assert!(expand_path(PathBuf::from(untouched)).is_ok());
        }
    }

    #[test]
    fn verified_legacy_format_migrates_without_touching_source_or_clobbering() {
        let directory = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            let mut permissions = fs::metadata(directory.path()).unwrap().permissions();
            permissions.set_mode(0o700);
            fs::set_permissions(directory.path(), permissions).unwrap();
        }
        let master = "legacy-master";
        let salt = crypto::random_array::<SALT_LEN>().expect("salt");
        let key = crypto::derive_key(master, &salt, LEGACY_KDF).expect("key");
        let legacy_secret = vec![1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let legacy_json = serde_json::json!({
            "master_key_hash": general_purpose::STANDARD.encode(salt),
            "credentials": [{
                "service": "github",
                "username": "alice",
                "encrypted_password": legacy_encrypt(&key, b"legacy-password")
            }],
            "totps": [{
                "service": "github",
                "digits": 8,
                "period": 60,
                "algorithm": "sha256",
                "issuer": "GitHub",
                "account": "alice",
                "encrypted_secret": legacy_encrypt(&key, &legacy_secret)
            }]
        });
        let source = directory.path().join("legacy.json");
        let destination = directory.path().join("vault.enc");
        let source_bytes = serde_json::to_vec_pretty(&legacy_json).unwrap();
        fs::write(&source, &source_bytes).unwrap();

        let opened = VaultGuard::open(&source, master).expect("open legacy");
        assert_eq!(opened.vault.credentials.len(), 1);
        drop(opened);

        migrate_legacy(&source, &destination, master).expect("migrate");
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
        assert!(destination.exists());
        let migrated = VaultGuard::open(&destination, master).expect("open migrated");
        assert_eq!(migrated.vault.credentials[0].password, "legacy-password");
        let totp = &migrated.vault.totps[0];
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.algorithm, Algorithm::Sha256);
        assert_eq!(totp.issuer.as_deref(), Some("GitHub"));
        assert_eq!(totp.account.as_deref(), Some("alice"));
        assert_eq!(totp.secret, legacy_secret);
        drop(migrated);
        assert!(migrate_legacy(&source, &destination, master).is_err());

        let destination_before = fs::read(&destination).unwrap();
        assert!(VaultGuard::open(&source, "wrong").is_err());
        assert_eq!(fs::read(&destination).unwrap(), destination_before);
    }
}
