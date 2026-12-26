// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn from_str_value(s: &str) -> Result<Self> {
        if s.eq_ignore_ascii_case("sha1") {
            Ok(Algorithm::Sha1)
        } else if s.eq_ignore_ascii_case("sha256") {
            Ok(Algorithm::Sha256)
        } else if s.eq_ignore_ascii_case("sha512") {
            Ok(Algorithm::Sha512)
        } else {
            Err(anyhow!(
                "invalid algorithm: {s}; expected SHA1, SHA256, or SHA512"
            ))
        }
    }

    fn hotp(&self, key: &[u8], counter: u64, digits: u32) -> Result<String> {
        validate_digits(digits)?;
        let counter_bytes = counter.to_be_bytes();
        match self {
            Algorithm::Sha1 => {
                let mut mac = HmacSha1::new_from_slice(key)?;
                mac.update(&counter_bytes);
                truncate_hmac(&mac.finalize().into_bytes(), digits)
            }
            Algorithm::Sha256 => {
                let mut mac = HmacSha256::new_from_slice(key)?;
                mac.update(&counter_bytes);
                truncate_hmac(&mac.finalize().into_bytes(), digits)
            }
            Algorithm::Sha512 => {
                let mut mac = HmacSha512::new_from_slice(key)?;
                mac.update(&counter_bytes);
                truncate_hmac(&mac.finalize().into_bytes(), digits)
            }
        }
    }
}

fn validate_digits(digits: u32) -> Result<()> {
    if digits == 6 || digits == 8 {
        Ok(())
    } else {
        Err(anyhow!("invalid digits: must be 6 or 8"))
    }
}

fn validate_period(period: u64) -> Result<()> {
    if period == 0 {
        Err(anyhow!("period must be non-zero"))
    } else {
        Ok(())
    }
}

fn validate_secret(secret: &[u8]) -> Result<()> {
    if secret.is_empty() {
        Err(anyhow!("TOTP secret must not be empty"))
    } else {
        Ok(())
    }
}

fn truncate_hmac(hmac_result: &[u8], digits: u32) -> Result<String> {
    let last = hmac_result
        .last()
        .ok_or_else(|| anyhow!("invalid HMAC output"))?;
    let offset = usize::from(last & 0x0f);
    let end = offset
        .checked_add(4)
        .ok_or_else(|| anyhow!("invalid HMAC offset"))?;
    let segment = hmac_result
        .get(offset..end)
        .ok_or_else(|| anyhow!("invalid HMAC output length"))?;
    let bytes: [u8; 4] = segment
        .try_into()
        .map_err(|_| anyhow!("invalid HMAC output length"))?;
    let binary = (u32::from(bytes[0] & 0x7f) << 24)
        | (u32::from(bytes[1]) << 16)
        | (u32::from(bytes[2]) << 8)
        | u32::from(bytes[3]);
    let modulus = 10_u32
        .checked_pow(digits)
        .ok_or_else(|| anyhow!("invalid digits"))?;
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = usize::try_from(digits).map_err(|_| anyhow!("invalid digits"))?
    ))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpConfig {
    pub secret: Vec<u8>,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub algorithm: Algorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

impl TotpConfig {
    pub fn new(secret: Vec<u8>) -> Self {
        TotpConfig {
            secret,
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
            issuer: None,
            account: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_secret(&self.secret)?;
        validate_digits(self.digits)?;
        validate_period(self.period)
    }
}

impl Drop for TotpConfig {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpEntry {
    pub service: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub algorithm: Algorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub secret: Vec<u8>,
}

impl TotpEntry {
    pub fn validate(&self) -> Result<()> {
        if self.service.trim().is_empty() {
            return Err(anyhow!("service name must not be empty"));
        }
        validate_secret(&self.secret)?;
        validate_digits(self.digits)?;
        validate_period(self.period)
    }

    pub fn totp_at(&self, timestamp: u64) -> Result<String> {
        self.validate()?;
        let counter = timestamp / self.period;
        self.algorithm.hotp(&self.secret, counter, self.digits)
    }
}

impl Drop for TotpEntry {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    if !input.is_ascii() {
        return Err(anyhow!("invalid base32: non-ASCII input"));
    }
    let mut cleaned = zeroize::Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.chars() {
        if !ch.is_whitespace() {
            cleaned.push(ch.to_ascii_uppercase());
        }
    }
    if cleaned.is_empty() {
        return Err(anyhow!("invalid base32: empty secret"));
    }

    let (unpadded, padding) = match cleaned.find('=') {
        Some(index) => (&cleaned[..index], &cleaned[index..]),
        None => (cleaned.as_str(), ""),
    };
    if unpadded.is_empty() {
        return Err(anyhow!("invalid base32: empty secret"));
    }
    if !padding.chars().all(|c| c == '=') {
        return Err(anyhow!("invalid base32: non-trailing padding"));
    }
    if unpadded.bytes().any(|b| !is_base32_byte(b)) {
        return Err(anyhow!("invalid base32 character"));
    }

    let remainder = unpadded.len() % 8;
    if !matches!(remainder, 0 | 2 | 4 | 5 | 7) {
        return Err(anyhow!("invalid base32 quantum length"));
    }
    let expected_padding = (8 - remainder) % 8;
    if !padding.is_empty() && padding.len() != expected_padding {
        return Err(anyhow!("invalid base32 padding length"));
    }

    let capacity = unpadded
        .len()
        .checked_mul(5)
        .ok_or_else(|| anyhow!("invalid base32: secret is too long"))?
        / 8;
    let mut output = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    for ch in unpadded.chars() {
        let value = base32_value(ch as u8).ok_or_else(|| anyhow!("invalid base32 character"))?;
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
            let mask = if bits == 0 { 0 } else { (1_u32 << bits) - 1 };
            buffer &= mask;
        }
    }
    if buffer != 0 {
        return Err(anyhow!("invalid base32 trailing bits"));
    }
    if output.is_empty() {
        return Err(anyhow!("invalid base32: empty secret"));
    }
    Ok(std::mem::take(&mut *output))
}

fn is_base32_byte(byte: u8) -> bool {
    base32_value(byte).is_some()
}

fn base32_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Result<Zeroizing<String>> {
    let bytes = input.as_bytes();
    let mut output = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut idx = 0;
    while idx < bytes.len() {
        let current = bytes
            .get(idx)
            .copied()
            .ok_or_else(|| anyhow!("malformed percent escape"))?;
        if current == b'%' {
            let high_byte = bytes
                .get(idx + 1)
                .copied()
                .ok_or_else(|| anyhow!("malformed percent escape"))?;
            let low_byte = bytes
                .get(idx + 2)
                .copied()
                .ok_or_else(|| anyhow!("malformed percent escape"))?;
            let high = hex_value(high_byte).ok_or_else(|| anyhow!("malformed percent escape"))?;
            let low = hex_value(low_byte).ok_or_else(|| anyhow!("malformed percent escape"))?;
            output.push((high << 4) | low);
            idx += 3;
        } else {
            output.push(current);
            idx += 1;
        }
    }
    match String::from_utf8(std::mem::take(&mut *output)) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(error) => {
            let mut invalid = error.into_bytes();
            invalid.zeroize();
            Err(anyhow!("percent-encoded value is not valid UTF-8"))
        }
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_query(query: &str) -> Result<std::collections::HashMap<String, Zeroizing<String>>> {
    let mut params = std::collections::HashMap::new();
    if query.is_empty() {
        return Ok(params);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(anyhow!("malformed empty query parameter"));
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = percent_decode(key)?;
        let value = if key.as_str() == "secret" {
            if value.contains('+') {
                return Err(anyhow!("invalid '+' in otpauth secret"));
            }
            percent_decode(value)?
        } else {
            let normalized = Zeroizing::new(value.replace('+', " "));
            percent_decode(&normalized)?
        };
        if params.insert(key.to_string(), value).is_some() {
            return Err(anyhow!("duplicate query parameter"));
        }
    }
    Ok(params)
}

pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let rest = uri
        .strip_prefix("otpauth://totp/")
        .ok_or_else(|| anyhow!("invalid otpauth URI: must start with otpauth://totp/"))?;
    let (label, query) = match rest.split_once('?') {
        Some((label, query)) => (label, query),
        None => (rest, ""),
    };
    let label = percent_decode(label)?;
    let mut params = parse_query(query)?;

    let secret = match params.remove("secret") {
        Some(secret) => decode_base32(secret.as_str())?,
        None => return Err(anyhow!("missing 'secret' parameter in otpauth URI")),
    };
    let mut config = TotpConfig::new(secret);

    if let Some(raw_digits) = params.remove("digits") {
        let digits = raw_digits
            .parse::<u32>()
            .map_err(|_| anyhow!("invalid digits"))?;
        config.digits = digits;
    }
    if let Some(raw_period) = params.remove("period") {
        let period = raw_period
            .parse::<u64>()
            .map_err(|_| anyhow!("invalid period"))?;
        config.period = period;
    }
    if let Some(algorithm) = params.remove("algorithm") {
        config.algorithm = Algorithm::from_str_value(algorithm.as_str())?;
    }

    let query_issuer = params.remove("issuer").map(|value| value.to_string());
    let label_issuer = if let Some((issuer, account)) = label.split_once(':') {
        config.account = Some(account.to_string());
        Some(issuer.to_string())
    } else {
        config.account = Some(label.to_string());
        None
    };
    config.issuer = query_issuer.or(label_issuer);

    config.validate()?;
    Ok(config)
}

pub fn parse_secret_or_uri(input: &str) -> Result<TotpConfig> {
    let trimmed = input.trim();
    if trimmed.starts_with("otpauth://") {
        parse_otpauth_uri(trimmed)
    } else {
        let secret = decode_base32(trimmed)?;
        let config = TotpConfig::new(secret);
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
pub fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: Algorithm) -> Result<String> {
    validate_secret(secret)?;
    algorithm.hotp(secret, counter, digits)
}

#[cfg(test)]
pub fn totp_at(config: &TotpConfig, timestamp: u64) -> Result<String> {
    config.validate()?;
    let counter = timestamp / config.period;
    config
        .algorithm
        .hotp(&config.secret, counter, config.digits)
}

pub fn current_timestamp() -> Result<u64> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| anyhow!("system time is before UNIX epoch"))?;
    Ok(duration.as_secs())
}

pub fn remaining_seconds(period: u64, now: u64) -> Result<u64> {
    validate_period(period)?;
    Ok(period - (now % period))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(secret: Vec<u8>) -> TotpConfig {
        TotpConfig::new(secret)
    }

    #[test]
    fn test_decode_base32() {
        let secret = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(secret.len(), 10);
    }

    #[test]
    fn test_decode_base32_with_spaces_and_lowercase() {
        let secret = decode_base32("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(secret.len(), 10);
    }

    #[test]
    fn test_rfc6238_sha1_vectors() {
        let secret = decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let mut config = config(secret);
        config.digits = 8;
        assert_eq!(totp_at(&config, 59).unwrap(), "94287082");
        assert_eq!(totp_at(&config, 1_111_111_109).unwrap(), "07081804");
        assert_eq!(totp_at(&config, 1_111_111_111).unwrap(), "14050471");
        assert_eq!(totp_at(&config, 1_234_567_890).unwrap(), "89005924");
        assert_eq!(totp_at(&config, 2_000_000_000).unwrap(), "69279037");
    }

    #[test]
    fn test_rfc6238_sha256_vectors() {
        let secret =
            decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====").unwrap();
        let mut config = config(secret);
        config.digits = 8;
        config.algorithm = Algorithm::Sha256;
        assert_eq!(totp_at(&config, 59).unwrap(), "46119246");
        assert_eq!(totp_at(&config, 1_111_111_109).unwrap(), "68084774");
        assert_eq!(totp_at(&config, 1_111_111_111).unwrap(), "67062674");
        assert_eq!(totp_at(&config, 1_234_567_890).unwrap(), "91819424");
        assert_eq!(totp_at(&config, 2_000_000_000).unwrap(), "90698825");
    }

    #[test]
    fn test_rfc6238_sha512_vectors() {
        let secret = decode_base32(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
        )
        .unwrap();
        let mut config = config(secret);
        config.digits = 8;
        config.algorithm = Algorithm::Sha512;
        assert_eq!(totp_at(&config, 59).unwrap(), "90693936");
        assert_eq!(totp_at(&config, 1_111_111_109).unwrap(), "25091201");
        assert_eq!(totp_at(&config, 1_111_111_111).unwrap(), "99943326");
        assert_eq!(totp_at(&config, 1_234_567_890).unwrap(), "93441116");
        assert_eq!(totp_at(&config, 2_000_000_000).unwrap(), "38618901");
    }

    #[test]
    fn test_hotp_leading_zeros() {
        let secret = decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let code = hotp(&secret, 0, 8, Algorithm::Sha1).unwrap();
        assert_eq!(code.len(), 8);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_parse_otpauth_uri() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30&algorithm=SHA1";
        let config = parse_otpauth_uri(uri).unwrap();
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert_eq!(config.algorithm, Algorithm::Sha1);
        assert_eq!(config.issuer, Some("GitHub".to_string()));
        assert_eq!(config.account, Some("alice".to_string()));
    }

    #[test]
    fn test_parse_otpauth_uri_no_issuer() {
        let uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP";
        let config = parse_otpauth_uri(uri).unwrap();
        assert_eq!(config.issuer, Some("Example".to_string()));
        assert_eq!(config.account, Some("alice".to_string()));
    }

    #[test]
    fn base32_rejects_non_ascii_and_invalid_characters() {
        for value in ["JBSWY3DPEHPK3PXPé", "JBSWY3DPEHPK3PXP ", ""] {
            if value == "JBSWY3DPEHPK3PXP " {
                assert!(decode_base32(value).is_ok());
            } else {
                assert!(decode_base32(value).is_err(), "{value:?}");
            }
        }
        for value in [
            "JBSWY3DP0HPK3PXP",
            "JBSWY3DP1HPK3PXP",
            "JBSWY3DP8HPK3PXP",
            "JBSWY3DP!HPK3PXP",
        ] {
            assert!(decode_base32(value).is_err(), "{value}");
        }
    }

    #[test]
    fn base32_rejects_bad_quantum_padding_and_trailing_bits() {
        for value in [
            "A",
            "AAA",
            "AAAAAA",
            "A=",
            "A===",
            "A=====",
            "A=======",
            "A========",
            "A======X",
            "A=X=====",
            "A======X",
            "MQ=",
            "MQ===",
            "MQ====",
            "MQ=====",
            "MQ=======",
            "MQ======X",
            "MQX=====",
            "AB",
            "AB======",
            "AA=",
            "AA======X",
        ] {
            assert!(decode_base32(value).is_err(), "{value}");
        }
        assert!(decode_base32("MQ======").is_ok());
        assert!(decode_base32("MQ").is_ok());
    }

    #[test]
    fn base32_accepts_lowercase_and_correct_padding() {
        assert_eq!(
            decode_base32("jbsw y3dp ehpk 3pxp").unwrap(),
            decode_base32("JBSWY3DPEHPK3PXP").unwrap()
        );
    }

    #[test]
    fn percent_decoding_is_utf8_and_strict() {
        let uri = "otpauth://totp/GitHub%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub%20Inc";
        let config = parse_otpauth_uri(uri).unwrap();
        assert_eq!(config.issuer, Some("GitHub Inc".to_string()));
        assert_eq!(config.account, Some("alice".to_string()));
        let unicode = "otpauth://totp/%E2%9C%93:%C3%A9?secret=JBSWY3DPEHPK3PXP";
        let config = parse_otpauth_uri(unicode).unwrap();
        assert_eq!(config.account, Some("é".to_string()));
        assert_eq!(config.issuer, Some("✓".to_string()));
    }

    #[test]
    fn percent_decoding_rejects_malformed_escapes() {
        for label in ["%", "%A", "%GG", "%C3", "%C3%28", "%FF", "%C3%A9X%"] {
            let uri = format!("otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP");
            assert!(parse_otpauth_uri(&uri).is_err(), "{label}");
        }
    }

    #[test]
    fn otpauth_rejects_invalid_digits_period_and_algorithm() {
        for query in [
            "digits=",
            "digits=abc",
            "digits=5",
            "digits=7",
            "digits=9",
            "digits=6x",
            "digits=999999999999999999999",
            "period=",
            "period=abc",
            "period=0",
            "period=-1",
            "period=999999999999999999999999",
            "algorithm=",
            "algorithm=SHA1X",
            "algorithm=sha-1",
            "algorithm=md5",
            "algorithm=SHA1%20",
        ] {
            let uri = format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&{query}");
            assert!(parse_otpauth_uri(&uri).is_err(), "{query}");
        }
        for query in [
            "digits=6",
            "digits=8",
            "period=1",
            "period=30",
            "algorithm=SHA1",
            "algorithm=sha256",
            "algorithm=SHA512",
        ] {
            let uri = format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&{query}");
            assert!(parse_otpauth_uri(&uri).is_ok(), "{query}");
        }
    }

    #[test]
    fn otpauth_validation_applies_to_loaded_entries_and_codes() {
        let mut config = TotpConfig::new(vec![1]);
        config.period = 0;
        assert!(totp_at(&config, 0).is_err());
        assert!(remaining_seconds(0, 0).is_err());
        config.period = 30;
        config.digits = 7;
        assert!(totp_at(&config, 0).is_err());
        config.digits = 6;
        assert!(totp_at(&config, 0).is_ok());
    }

    #[test]
    fn remaining_seconds_samples_a_single_now() {
        assert_eq!(remaining_seconds(30, 59).unwrap(), 1);
        assert_eq!(remaining_seconds(30, 60).unwrap(), 30);
        assert_eq!(remaining_seconds(30, 61).unwrap(), 29);
    }

    #[test]
    fn otpauth_rejects_plus_duplicate_and_empty_query_parameters() {
        for query in [
            "secret=JBSWY3DPEHPK3PXP+JBSWY3DPEHPK3PXP",
            "secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
            "secret=JBSWY3DPEHPK3PXP&&issuer=x",
            "secret=JBSWY3DPEHPK3PXP&",
            "secret=JBSWY3DPEHPK3PXP&issuer=a&issuer=b",
        ] {
            let uri = format!("otpauth://totp/x?{query}");
            assert!(parse_otpauth_uri(&uri).is_err(), "{query}");
        }
        let encoded = parse_otpauth_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=a+b")
            .expect("encoded space");
        assert_eq!(encoded.issuer.as_deref(), Some("a b"));
    }

    #[test]
    fn entries_reject_empty_service_and_invalid_secret() {
        let mut entry = TotpEntry {
            service: "   ".to_string(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
            issuer: None,
            account: None,
            secret: vec![1],
        };
        assert!(entry.validate().is_err());
        entry.service = "example".to_string();
        entry.secret.clear();
        assert!(entry.validate().is_err());
        entry.secret = vec![1];
        assert!(entry.totp_at(0).is_ok());
    }
}
