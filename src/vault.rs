// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::crypto::{self, KdfParams, KEY_LEN, NONCE_LEN, SALT_LEN};
use crate::totp::{Algorithm, TotpEntry};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"POSSYVLT";
const FORMAT_VERSION: u16 = 1;
const KDF_ID: u8 = 1;
const KDF_VERSION: u8 = 0x13;
const HEADER_LEN: usize = 54;
const GCM_TAG_LEN: usize = 16;
pub const MAX_VAULT_BYTES: usize = 4 * 1024 * 1024;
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
            if credential.service.trim().is_empty() {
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RefreshOutcome {
    Unchanged,
    Locked,
    Updated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    size: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl FileFingerprint {
    fn from_metadata(metadata: &Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
                mtime: metadata.mtime(),
                mtime_nsec: metadata.mtime_nsec(),
                size: metadata.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                size: metadata.len(),
                modified: metadata.modified().ok(),
            }
        }
    }
}

pub struct VaultGuard {
    pub vault: Vault,
    pub key_material: VaultKey,
    pub path: PathBuf,
    pub is_legacy: bool,
    pub(crate) fingerprint: Option<FileFingerprint>,
}

impl VaultGuard {
    pub fn init(path: &Path, master_password: &str) -> Result<()> {
        let _lock = FileLock::acquire(path)?;
        if let Some(metadata) = path_lstat(path)? {
            return Err(existing_destination_error(path, &metadata));
        }
        let key_material = VaultKey::new_random(master_password)?;
        let vault = Vault::default();
        let bytes = encrypt_vault(&vault, &key_material)?;
        let result = atomic_write(path, &bytes, false)?;
        if let Some(error) = result.sync_error {
            return Err(error);
        }
        Ok(())
    }

    pub fn open(path: &Path, master_password: &str) -> Result<Self> {
        match path_lstat(path)? {
            None => return Err(anyhow!("Vault does not exist. Run 'possy init' first.")),
            Some(metadata) if metadata.file_type().is_symlink() => {
                return Err(anyhow!("refusing symlink vault path"));
            }
            Some(metadata) if !metadata.is_file() => {
                return Err(anyhow!("vault is not a regular file"));
            }
            Some(_) => {}
        }
        let _lock = FileLock::acquire(path)?;
        let (raw, fingerprint) = read_private_file(path, MAX_VAULT_BYTES, "vault", false)?;
        let (vault, key_material, is_legacy) = read_vault_bytes(&raw, master_password)?;
        Ok(Self {
            vault,
            key_material,
            path: path.to_path_buf(),
            is_legacy,
            fingerprint: Some(fingerprint),
        })
    }

    pub fn refresh_bounded(&mut self, timeout: Duration) -> Result<RefreshOutcome> {
        let probe = probe_vault_fingerprint(&self.path)?;
        if Some(probe) == self.fingerprint {
            return Ok(RefreshOutcome::Unchanged);
        }
        let Some(_lock) = FileLock::acquire_timeout(&self.path, timeout)? else {
            return Ok(RefreshOutcome::Locked);
        };
        let (vault, fingerprint) = self.read_current()?;
        if Some(fingerprint) == self.fingerprint {
            return Ok(RefreshOutcome::Unchanged);
        }
        self.vault = vault;
        self.fingerprint = Some(fingerprint);
        Ok(RefreshOutcome::Updated)
    }

    pub fn mutate<F>(&mut self, update: F) -> Result<()>
    where
        F: FnOnce(&mut Vault) -> Result<()>,
    {
        if self.is_legacy {
            return Err(anyhow!(
                "cannot modify a legacy vault in place; run 'possy migrate-legacy' first"
            ));
        }
        let _lock = FileLock::acquire(&self.path)?;
        let (mut vault, _) = self.read_current()?;
        update(&mut vault)?;
        vault.validate()?;
        let bytes = encrypt_vault(&vault, &self.key_material)?;
        let result = atomic_write(&self.path, &bytes, true)?;
        self.vault = vault;
        self.fingerprint = Some(result.fingerprint);
        if let Some(error) = result.sync_error {
            return Err(error);
        }
        Ok(())
    }

    fn read_current(&self) -> Result<(Vault, FileFingerprint)> {
        let (raw, fingerprint) = read_private_file(&self.path, MAX_VAULT_BYTES, "vault", false)?;
        let vault = decrypt_vault_with_key(&raw, &self.key_material)?;
        Ok((vault, fingerprint))
    }
}

fn read_vault_bytes(raw: &[u8], master_password: &str) -> Result<(Vault, VaultKey, bool)> {
    if raw.starts_with(MAGIC) {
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
    let (legacy, salt) = parse_legacy(raw)?;
    let key = crypto::derive_key(master_password, &salt, LEGACY_KDF)?;
    let vault = decrypt_legacy_vault(legacy, &key)?;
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
    let vault = decrypt_encrypted_payload(raw, &key_material, header)?;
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
    let max_plaintext = MAX_VAULT_BYTES
        .checked_sub(HEADER_LEN + GCM_TAG_LEN)
        .ok_or_else(|| anyhow!("invalid vault size limit"))?;
    if plaintext.len() > max_plaintext {
        return Err(anyhow!(
            "vault exceeds maximum size of {MAX_VAULT_BYTES} bytes"
        ));
    }
    let nonce = crypto::random_array::<NONCE_LEN>()?;
    let aad = header_bytes(Header {
        kdf: key_material.kdf,
        salt: key_material.salt,
        nonce,
    });
    let ciphertext = crypto::encrypt(&key_material.key, &nonce, &aad, plaintext.as_slice())?;
    let mut output = aad;
    output.extend_from_slice(&ciphertext);
    if output.len() > MAX_VAULT_BYTES {
        return Err(anyhow!(
            "vault exceeds maximum size of {MAX_VAULT_BYTES} bytes"
        ));
    }
    Ok(output)
}

fn decrypt_encrypted_payload(raw: &[u8], key_material: &VaultKey, header: Header) -> Result<Vault> {
    let aad = raw
        .get(..HEADER_LEN)
        .ok_or_else(|| anyhow!("truncated encrypted vault"))?;
    let ciphertext = raw
        .get(HEADER_LEN..)
        .ok_or_else(|| anyhow!("truncated encrypted vault"))?;
    if ciphertext.len() < GCM_TAG_LEN {
        return Err(anyhow!("truncated encrypted vault"));
    }
    let plaintext = crypto::decrypt(&key_material.key, &header.nonce, aad, ciphertext)
        .map_err(|_| incorrect_password_or_corrupted())?;
    let vault: Vault = serde_json::from_slice(plaintext.as_slice())
        .map_err(|_| incorrect_password_or_corrupted())?;
    vault
        .validate()
        .map_err(|_| incorrect_password_or_corrupted())?;
    Ok(vault)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyVault {
    master_key_hash: String,
    #[serde(default)]
    credentials: Vec<LegacyCredential>,
    #[serde(default)]
    totps: Vec<LegacyTotpEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCredential {
    service: String,
    username: String,
    encrypted_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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

fn legacy_salt_from_hash(hash: &str) -> Result<[u8; SALT_LEN]> {
    let decoded = general_purpose::STANDARD
        .decode(hash)
        .map_err(|_| anyhow!("invalid legacy vault salt"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("invalid legacy vault salt length"))
}

fn parse_legacy(raw: &[u8]) -> Result<(LegacyVault, [u8; SALT_LEN])> {
    let legacy = legacy_json(raw)?;
    let salt = legacy_salt_from_hash(&legacy.master_key_hash)?;
    Ok((legacy, salt))
}

fn decrypt_vault_with_key(raw: &[u8], key_material: &VaultKey) -> Result<Vault> {
    if raw.starts_with(MAGIC) {
        let header = read_header(raw)?;
        if raw.len() < HEADER_LEN + GCM_TAG_LEN {
            return Err(anyhow!("truncated encrypted vault"));
        }
        if header.salt != key_material.salt || header.kdf != key_material.kdf {
            return Err(incorrect_password_or_corrupted());
        }
        return decrypt_encrypted_payload(raw, key_material, header);
    }
    let first = raw
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .ok_or_else(|| anyhow!("empty vault"))?;
    if *first != b'{' {
        return Err(anyhow!("unrecognized vault format"));
    }
    let (legacy, salt) = parse_legacy(raw)?;
    if salt != key_material.salt {
        return Err(incorrect_password_or_corrupted());
    }
    decrypt_legacy_vault(legacy, &key_material.key)
}

fn decrypt_legacy_vault(legacy: LegacyVault, key: &[u8; KEY_LEN]) -> Result<Vault> {
    let mut authenticated = false;
    let mut credentials = Vec::with_capacity(legacy.credentials.len());
    for credential in legacy.credentials {
        let mut password = legacy_decrypt_string(key, &credential.encrypted_password)
            .map_err(|_| incorrect_password_or_corrupted())?;
        authenticated = true;
        let password_value = std::mem::take(&mut *password);
        credentials.push(Credential {
            service: credential.service,
            username: credential.username,
            password: password_value,
        });
    }
    let mut totps = Vec::with_capacity(legacy.totps.len());
    for entry in legacy.totps {
        let mut secret = legacy_decrypt(key, &entry.encrypted_secret)
            .map_err(|_| incorrect_password_or_corrupted())?;
        authenticated = true;
        let converted = TotpEntry {
            service: entry.service,
            digits: entry.digits,
            period: entry.period,
            algorithm: entry.algorithm,
            issuer: entry.issuer,
            account: entry.account,
            secret: std::mem::take(&mut *secret),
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
    let mut plaintext = legacy_decrypt(key, encoded)?;
    let bytes = std::mem::take(&mut *plaintext);
    match String::from_utf8(bytes) {
        Ok(value) => Ok(zeroize::Zeroizing::new(value)),
        Err(error) => {
            let mut invalid = error.into_bytes();
            invalid.zeroize();
            Err(anyhow!("invalid UTF-8"))
        }
    }
}

fn legacy_decrypt(key: &[u8; KEY_LEN], encoded: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let combined = zeroize::Zeroizing::new(
        general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| anyhow!("invalid legacy ciphertext"))?,
    );
    if combined.len() < NONCE_LEN + GCM_TAG_LEN {
        return Err(anyhow!("invalid legacy ciphertext length"));
    }
    let nonce: [u8; NONCE_LEN] = array_at::<NONCE_LEN>(&combined, 0)?;
    crypto::decrypt(key, &nonce, &[], &combined[NONCE_LEN..])
}

pub fn migrate_legacy(source: &Path, destination: &Path, master_password: &str) -> Result<()> {
    if source == destination || same_file(source, destination)? {
        return Err(anyhow!("source and destination must differ"));
    }
    let _lock = FileLock::acquire(destination)?;
    if let Some(metadata) = path_lstat(destination)? {
        return Err(existing_destination_error(destination, &metadata));
    }
    let (source_file, raw, source_metadata) = read_legacy_source_for_migration(source)?;
    if raw.starts_with(MAGIC) || raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(anyhow!("source is not a legacy vault"));
    }
    let (legacy, salt) = parse_legacy(&raw)?;
    let key = crypto::derive_key(master_password, &salt, LEGACY_KDF)?;
    let vault = decrypt_legacy_vault(legacy, &key)?;
    repair_legacy_source_permissions(&source_file, source, &source_metadata)?;
    let key_material = VaultKey::new_random(master_password)?;
    let bytes = encrypt_vault(&vault, &key_material)?;
    let result = atomic_write(destination, &bytes, false)?;
    if let Some(error) = result.sync_error {
        return Err(error);
    }
    Ok(())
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

fn data_home_dir() -> Result<PathBuf> {
    data_home_dir_from(std::env::var_os("XDG_DATA_HOME"))
}

fn data_home_dir_from(xdg_data_home: Option<OsString>) -> Result<PathBuf> {
    match xdg_data_home {
        Some(value) if !value.is_empty() => Ok(PathBuf::from(value)),
        _ => Ok(home_dir()?.join(".local").join("share")),
    }
}

pub fn default_vault_path() -> Result<PathBuf> {
    Ok(data_home_dir()?.join("possy").join("vault.enc"))
}

pub fn default_legacy_vault_path() -> Result<PathBuf> {
    Ok(data_home_dir()?.join("rust-pass").join("vault.enc"))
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

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        None => Path::new("."),
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
    }
}

fn path_lstat(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn existing_destination_error(path: &Path, metadata: &Metadata) -> anyhow::Error {
    if metadata.file_type().is_symlink() {
        return anyhow!("refusing symlink vault path: {}", path.display());
    }
    if !metadata.is_file() {
        return anyhow!("refusing non-regular vault path: {}", path.display());
    }
    anyhow!("Vault already exists at {}", path.display())
}

#[cfg(unix)]
fn check_owner(metadata: &Metadata, label: &str) -> Result<()> {
    let euid = unsafe {
        // SAFETY: `geteuid` takes no arguments, owns no memory, and cannot fail.
        libc::geteuid()
    };
    if metadata.uid() != euid {
        return Err(anyhow!("{label} is not owned by the current user"));
    }
    Ok(())
}

#[cfg(unix)]
fn check_private_mode(metadata: &Metadata, label: &str, path: &Path) -> Result<()> {
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(anyhow!(
            "{label} permissions are too broad; run chmod 600 {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_file_mode(file: &File) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn map_open_error(path: &Path, label: &str, error: io::Error) -> anyhow::Error {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return anyhow!("refusing symlink {label} path: {}", path.display());
    }
    if error.kind() == io::ErrorKind::NotFound {
        return anyhow!("{label} does not exist: {}", path.display());
    }
    anyhow!(error).context(format!("open {label} {}", path.display()))
}

fn open_existing_file(path: &Path, label: &str) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options
        .open(path)
        .map_err(|error| map_open_error(path, label, error))
}

fn validate_opened_private_file(
    file: &File,
    path: &Path,
    label: &str,
    repair_permissions: bool,
) -> Result<Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(anyhow!("{label} is not a regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        check_owner(&metadata, label)?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            if repair_permissions {
                set_owner_only_file_mode(file)?;
            } else {
                return Err(anyhow!(
                    "{label} permissions are too broad; run chmod 600 {}",
                    path.display()
                ));
            }
        }
    }
    Ok(metadata)
}

fn read_file_bounded(
    file: &File,
    path: &Path,
    label: &str,
    max_bytes: usize,
    metadata: &Metadata,
) -> Result<(Vec<u8>, FileFingerprint)> {
    let limit = u64::try_from(max_bytes).map_err(|_| anyhow!("invalid size limit"))?;
    if metadata.len() > limit {
        return Err(anyhow!(
            "{label} exceeds maximum size of {max_bytes} bytes: {}",
            path.display()
        ));
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| anyhow!("invalid file size"))?
        .min(max_bytes);
    let mut raw = Vec::with_capacity(capacity);
    file.take(limit + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("read {label} {}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(anyhow!(
            "{label} exceeds maximum size of {max_bytes} bytes: {}",
            path.display()
        ));
    }
    let fingerprint = FileFingerprint::from_metadata(&file.metadata()?);
    Ok((raw, fingerprint))
}

fn read_private_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
    repair_permissions: bool,
) -> Result<(Vec<u8>, FileFingerprint)> {
    let file = open_existing_file(path, label)?;
    let metadata = validate_opened_private_file(&file, path, label, repair_permissions)?;
    read_file_bounded(&file, path, label, max_bytes, &metadata)
}

fn validate_legacy_source_file(file: &File, path: &Path) -> Result<Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(anyhow!(
            "legacy vault is not a regular file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    check_owner(&metadata, "legacy vault")?;
    Ok(metadata)
}

fn read_legacy_source_for_migration(path: &Path) -> Result<(File, Vec<u8>, Metadata)> {
    let file = open_existing_file(path, "legacy vault")?;
    let metadata = validate_legacy_source_file(&file, path)?;
    let (raw, _) = read_file_bounded(&file, path, "legacy vault", MAX_VAULT_BYTES, &metadata)?;
    Ok((file, raw, metadata))
}

fn repair_legacy_source_permissions(file: &File, path: &Path, metadata: &Metadata) -> Result<()> {
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        set_owner_only_file_mode(file)
            .with_context(|| format!("repair legacy vault permissions {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (file, path, metadata);
    Ok(())
}

fn probe_vault_fingerprint(path: &Path) -> Result<FileFingerprint> {
    let file = open_existing_file(path, "vault")?;
    let metadata = validate_opened_private_file(&file, path, "vault", false)?;
    let limit = u64::try_from(MAX_VAULT_BYTES).map_err(|_| anyhow!("invalid size limit"))?;
    if metadata.len() > limit {
        return Err(anyhow!(
            "vault exceeds maximum size of {MAX_VAULT_BYTES} bytes: {}",
            path.display()
        ));
    }
    Ok(FileFingerprint::from_metadata(&metadata))
}

fn same_file(source: &Path, destination: &Path) -> Result<bool> {
    let (Some(source_meta), Some(destination_meta)) =
        (path_lstat(source)?, path_lstat(destination)?)
    else {
        return Ok(false);
    };
    #[cfg(unix)]
    {
        Ok(source_meta.dev() == destination_meta.dev()
            && source_meta.ino() == destination_meta.ino())
    }
    #[cfg(not(unix))]
    {
        let source_canonical = fs::canonicalize(source)?;
        let destination_canonical = fs::canonicalize(destination)?;
        Ok(source_canonical == destination_canonical)
    }
}

#[cfg(unix)]
fn open_private_directory(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY);
    options
        .open(path)
        .map_err(|error| map_open_error(path, "vault directory", error))
}

#[cfg(unix)]
fn validate_private_directory(file: &File, path: &Path) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(anyhow!("vault parent is not a regular directory"));
    }
    check_owner(&metadata, "vault directory")?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(anyhow!(
            "vault directory permissions are too broad; run chmod 700 {}",
            path.display()
        ));
    }
    Ok(())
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
                let file = open_private_directory(directory)?;
                validate_private_directory(&file, directory)?;
            }
            #[cfg(not(unix))]
            let _ = metadata;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(directory)?;
                let file = open_private_directory(directory)?;
                let metadata = file.metadata()?;
                if !metadata.is_dir() {
                    return Err(anyhow!("vault parent is not a regular directory"));
                }
                check_owner(&metadata, "vault directory")?;
                file.set_permissions(fs::Permissions::from_mode(0o700))?;
                validate_private_directory(&file, directory)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(directory)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn acquire(vault_path: &Path) -> Result<Self> {
        let file = open_lock_file(vault_path)?;
        #[cfg(unix)]
        flock_blocking(&file)?;
        Ok(Self { file })
    }

    pub fn acquire_timeout(vault_path: &Path, timeout: Duration) -> Result<Option<Self>> {
        let file = open_lock_file(vault_path)?;
        #[cfg(unix)]
        {
            if flock_timeout(&file, timeout)? {
                Ok(Some(Self { file }))
            } else {
                Ok(None)
            }
        }
        #[cfg(not(unix))]
        {
            let _ = timeout;
            Ok(Some(Self { file }))
        }
    }
}

fn open_lock_file(vault_path: &Path) -> Result<File> {
    let parent = parent_dir(vault_path);
    ensure_private_dir(parent)?;
    let file_name = vault_path
        .file_name()
        .ok_or_else(|| anyhow!("vault path has no file name"))?;
    let mut lock_name = OsString::from(file_name);
    lock_name.push(".lock");
    let lock_path = parent.join(lock_name);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options
        .open(&lock_path)
        .map_err(|error| map_open_error(&lock_path, "vault lockfile", error))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(anyhow!("invalid vault lockfile"));
    }
    #[cfg(unix)]
    {
        check_owner(&metadata, "vault lockfile")?;
        check_private_mode(&metadata, "vault lockfile", &lock_path)?;
        set_owner_only_file_mode(&file)?;
    }
    Ok(file)
}

#[cfg(unix)]
fn flock_blocking(file: &File) -> Result<()> {
    loop {
        let result = unsafe {
            // SAFETY: `file` owns a valid descriptor; `flock` retains no pointers.
            libc::flock(std::os::fd::AsRawFd::as_raw_fd(file), libc::LOCK_EX)
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error.into());
    }
}

#[cfg(unix)]
fn flock_timeout(file: &File, timeout: Duration) -> Result<bool> {
    let start = Instant::now();
    loop {
        let result = unsafe {
            // SAFETY: `file` owns a valid descriptor; `flock` retains no pointers.
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(file),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock
            || error.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Ok(false);
            }
            std::thread::sleep((timeout - elapsed).min(Duration::from_millis(10)));
            continue;
        }
        return Err(error.into());
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        loop {
            let result = unsafe {
                // SAFETY: `self.file` still owns its descriptor; `flock` retains no pointers.
                libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.file), libc::LOCK_UN)
            };
            if result == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
}

pub struct TempFile {
    path: PathBuf,
    file: File,
    published: bool,
}

impl TempFile {
    fn create(destination: &Path) -> Result<Self> {
        let parent = parent_dir(destination);
        let file_name = destination
            .file_name()
            .ok_or_else(|| anyhow!("destination has no file name"))?;
        let random = crypto::random_array::<8>()?;
        let suffix = random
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
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options
            .open(&path)
            .map_err(|error| map_open_error(&path, "temporary vault file", error))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(anyhow!("temporary vault file is not a regular file"));
        }
        #[cfg(unix)]
        {
            check_owner(&metadata, "temporary vault file")?;
            set_owner_only_file_mode(&file)?;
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

struct AtomicWriteResult {
    fingerprint: FileFingerprint,
    sync_error: Option<anyhow::Error>,
}

fn atomic_write(path: &Path, bytes: &[u8], replace: bool) -> Result<AtomicWriteResult> {
    let parent = parent_dir(path);
    ensure_private_dir(parent)?;
    if let Some(metadata) = path_lstat(path)? {
        if metadata.file_type().is_symlink() {
            return Err(anyhow!("refusing symlink vault path: {}", path.display()));
        }
        if !metadata.is_file() {
            return Err(anyhow!("refusing to replace non-regular vault"));
        }
        #[cfg(unix)]
        {
            check_owner(&metadata, "vault")?;
            check_private_mode(&metadata, "vault", path)?;
        }
        if !replace {
            return Err(anyhow!("Vault already exists at {}", path.display()));
        }
    }
    let mut temporary = TempFile::create(path)?;
    temporary.file.write_all(bytes)?;
    temporary.file.sync_all()?;
    let fingerprint = FileFingerprint::from_metadata(&temporary.file.metadata()?);
    if replace {
        fs::rename(&temporary.path, path)?;
    } else {
        fs::hard_link(&temporary.path, path)?;
        fs::remove_file(&temporary.path)?;
    }
    temporary.published = true;
    let sync_error = sync_directory(parent).err();
    Ok(AtomicWriteResult {
        fingerprint,
        sync_error,
    })
}

fn sync_directory(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let directory = open_private_directory(parent)?;
        directory.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = parent;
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

    #[cfg(unix)]
    fn private_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        directory
    }

    fn test_vault_guard(path: PathBuf, vault: Vault, key: [u8; KEY_LEN]) -> VaultGuard {
        let key_material = VaultKey {
            key: zeroize::Zeroizing::new(key),
            salt: [0_u8; SALT_LEN],
            kdf: KdfParams::default(),
        };
        let bytes = encrypt_vault(&vault, &key_material).expect("encrypt");
        let result = atomic_write(&path, &bytes, false).expect("write test vault");
        VaultGuard {
            vault,
            key_material,
            path,
            is_legacy: false,
            fingerprint: Some(result.fingerprint),
        }
    }

    #[test]
    fn parent_dir_maps_bare_and_empty_components() {
        assert_eq!(parent_dir(Path::new("vault.enc")), Path::new("."));
        assert_eq!(parent_dir(Path::new("")), Path::new("."));
        assert_eq!(parent_dir(Path::new("./vault.enc")), Path::new("."));
        assert_eq!(parent_dir(Path::new("dir/vault.enc")), Path::new("dir"));
    }

    #[test]
    fn data_home_and_default_paths_use_xdg_when_set() {
        let xdg = PathBuf::from("/tmp/custom-data-home");
        let resolved = data_home_dir_from(Some(xdg.as_os_str().to_os_string())).unwrap();
        assert_eq!(resolved, xdg);
        let defaults = data_home_dir_from(None).unwrap();
        assert!(defaults.ends_with(PathBuf::from(".local").join("share")));
        assert!(defaults
            .join("rust-pass")
            .join("vault.enc")
            .ends_with("vault.enc"));
        assert!(data_home_dir_from(Some(OsString::new())).is_ok());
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
        #[cfg(unix)]
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(unix)]
        {
            let alias = directory.path().join("legacy-alias.json");
            fs::hard_link(&source, &alias).unwrap();
            assert!(migrate_legacy(&source, &alias, master).is_err());
            assert_eq!(fs::read(&source).unwrap(), source_bytes);
        }

        let mut opened = VaultGuard::open(&source, master).expect("open legacy");
        assert!(opened.is_legacy);
        assert_eq!(opened.vault.credentials.len(), 1);
        assert!(opened.mutate(|_| Ok(())).is_err());
        drop(opened);
        assert_eq!(fs::read(&source).unwrap(), source_bytes);

        #[cfg(unix)]
        {
            fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(VaultGuard::open(&source, master).is_err());
            assert_eq!(
                fs::metadata(&source).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
        migrate_legacy(&source, &destination, master).expect("migrate");
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&source).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(destination.exists());
        let migrated = VaultGuard::open(&destination, master).expect("open migrated");
        assert!(!migrated.is_legacy);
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

    #[cfg(unix)]
    #[test]
    fn unix_vault_io_rejects_symlinks_broad_modes_fifos_and_oversized_files() {
        use std::os::unix::ffi::OsStrExt;
        let directory = private_tempdir();
        let path = directory.path().join("vault.bin");
        fs::write(&path, b"data").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = read_private_file(&path, MAX_VAULT_BYTES, "vault", false).unwrap_err();
        assert!(error.to_string().contains("too broad"), "{error}");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let repaired = directory.path().join("repair.bin");
        fs::write(&repaired, b"data").unwrap();
        fs::set_permissions(&repaired, fs::Permissions::from_mode(0o644)).unwrap();
        let (raw, _) = read_private_file(&repaired, MAX_VAULT_BYTES, "vault", true).unwrap();
        assert_eq!(raw, b"data");
        assert_eq!(
            fs::metadata(&repaired).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = directory.path().join("link.bin");
        std::os::unix::fs::symlink(&repaired, &link).unwrap();
        assert!(read_private_file(&link, MAX_VAULT_BYTES, "vault", false).is_err());
        assert_eq!(fs::read(&repaired).unwrap(), b"data");

        let fifo_lock = directory.path().join("lockvault.lock");
        let c_path = std::ffi::CString::new(fifo_lock.as_os_str().as_bytes()).unwrap();
        let result = unsafe {
            // SAFETY: `c_path` is a valid NUL-terminated path string for the call duration.
            libc::mkfifo(c_path.as_ptr(), 0o600)
        };
        assert_eq!(result, 0);
        let lock_vault = directory.path().join("lockvault");
        assert!(FileLock::acquire(&lock_vault).is_err());

        let oversized = directory.path().join("oversized");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&oversized)
            .unwrap();
        file.set_len((MAX_VAULT_BYTES + 1) as u64).unwrap();
        assert!(read_private_file(&oversized, MAX_VAULT_BYTES, "vault", false).is_err());
    }

    #[test]
    fn bounded_refresh_skips_unchanged_locks_deferred_and_reads_updates() {
        let directory = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("vault.enc");
        let key = [7_u8; KEY_LEN];
        let mut guard = test_vault_guard(path.clone(), Vault::default(), key);
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Unchanged
        );

        let held = FileLock::acquire(&path).unwrap();
        let mut externally_updated = Vault::default();
        externally_updated.credentials.push(Credential {
            service: "one".into(),
            username: "user".into(),
            password: "pass".into(),
        });
        let external_bytes = encrypt_vault(&externally_updated, &guard.key_material).unwrap();
        let write = atomic_write(&path, &external_bytes, true).unwrap();
        assert!(write.sync_error.is_none());
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Locked
        );
        assert_eq!(
            guard.refresh_bounded(Duration::from_millis(20)).unwrap(),
            RefreshOutcome::Locked
        );
        drop(held);
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Updated
        );
        assert_eq!(guard.vault.credentials.len(), 1);
        assert_eq!(guard.vault.credentials[0].service, "one");
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Unchanged
        );

        guard
            .mutate(|vault| {
                vault.credentials.push(Credential {
                    service: "two".into(),
                    username: "user".into(),
                    password: "pass".into(),
                });
                Ok(())
            })
            .unwrap();
        assert_eq!(guard.vault.credentials.len(), 2);
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Unchanged
        );

        let mut updated = Vault::default();
        updated.credentials.push(Credential {
            service: "three".into(),
            username: "user".into(),
            password: "pass".into(),
        });
        let bytes = encrypt_vault(&updated, &guard.key_material).unwrap();
        let result = atomic_write(&path, &bytes, true).unwrap();
        assert!(result.sync_error.is_none());
        assert_eq!(
            guard.refresh_bounded(Duration::ZERO).unwrap(),
            RefreshOutcome::Updated
        );
        assert_eq!(guard.vault.credentials.len(), 1);
        assert_eq!(guard.vault.credentials[0].service, "three");
    }

    #[cfg(unix)]
    #[test]
    fn flock_retries_eintr_and_acquires_after_signal() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        static INTERRUPTED: AtomicBool = AtomicBool::new(false);
        extern "C" fn on_usr1(_: libc::c_int) {
            INTERRUPTED.store(true, Ordering::SeqCst);
        }
        let directory = private_tempdir();
        let vault = directory.path().join("vault.enc");
        let mut action: libc::sigaction = unsafe {
            // SAFETY: zeroed sigaction is a valid initializer before fields are set.
            std::mem::zeroed()
        };
        action.sa_sigaction = on_usr1 as *const () as libc::sighandler_t;
        unsafe {
            // SAFETY: `action` is initialized and `old` receives the previous disposition.
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            let mut old: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(libc::SIGUSR1, &action, &mut old), 0);
            std::ptr::write(std::ptr::addr_of_mut!(action), old);
        }
        let previous = action;
        let signaler_done = Arc::new(AtomicBool::new(false));
        let main_thread = unsafe {
            // SAFETY: `pthread_self` returns the calling thread identifier.
            libc::pthread_self()
        };
        let done = Arc::clone(&signaler_done);
        let signaler = std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                unsafe {
                    // SAFETY: `main_thread` identifies the live main test thread.
                    libc::pthread_kill(main_thread, libc::SIGUSR1);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let holder = std::thread::spawn({
            let vault = vault.clone();
            move || {
                let lock = FileLock::acquire(&vault).expect("holder lock");
                std::thread::sleep(Duration::from_millis(80));
                drop(lock);
            }
        });
        std::thread::sleep(Duration::from_millis(10));
        let acquired = FileLock::acquire(&vault);
        signaler_done.store(true, Ordering::SeqCst);
        signaler.join().unwrap();
        holder.join().unwrap();
        assert!(acquired.is_ok());
        unsafe {
            // SAFETY: restores the saved previous SIGUSR1 disposition.
            libc::sigaction(libc::SIGUSR1, &previous, std::ptr::null_mut());
        }
    }
}
