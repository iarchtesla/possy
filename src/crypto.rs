// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
pub const MAX_PASSWORD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 4,
            p_cost: 4,
        }
    }
}

const MAX_KDF_M_COST: u32 = 262_144;
const MAX_KDF_T_COST: u32 = 8;
const MAX_KDF_P_COST: u32 = 8;
const MAX_KDF_WORK: u64 = 524_288;

impl KdfParams {
    pub fn validate(self) -> Result<()> {
        if self.p_cost == 0 || self.p_cost > MAX_KDF_P_COST {
            return Err(anyhow!("invalid Argon2 parallelism"));
        }
        if self.m_cost < self.p_cost.saturating_mul(8) || self.m_cost > MAX_KDF_M_COST {
            return Err(anyhow!("invalid Argon2 memory cost"));
        }
        if self.t_cost == 0 || self.t_cost > MAX_KDF_T_COST {
            return Err(anyhow!("invalid Argon2 iteration count"));
        }
        let work = u64::from(self.m_cost)
            .checked_mul(u64::from(self.t_cost))
            .ok_or_else(|| anyhow!("invalid Argon2 work factor"))?;
        if work > MAX_KDF_WORK {
            return Err(anyhow!("invalid Argon2 work factor"));
        }
        Ok(())
    }
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("randomness unavailable: {e}"))?;
    Ok(bytes)
}

pub fn derive_key(
    master_password: &str,
    salt: &[u8],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    kdf.validate()?;
    if master_password.len() > MAX_PASSWORD_BYTES {
        return Err(anyhow!("master password exceeds maximum length"));
    }
    if salt.len() != SALT_LEN {
        return Err(anyhow!("invalid key-derivation salt"));
    }
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| anyhow!("invalid key-derivation parameters: {e}"))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    hasher
        .hash_password_into(master_password.as_bytes(), salt, key.as_mut())
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))
}

pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("decryption failed"))?;
    Ok(Zeroizing::new(plaintext))
}
