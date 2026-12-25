//! Exact BidStack/Polo PII envelope encryption & fail-closed key management.
//!
//! Wire-compatible with `packages/shared/src/crypto/pii-field-cipher.ts`:
//! - Per-org/company key derivation:
//!   `HKDF-SHA256(ikm = master_key_32_bytes, salt = org_id_utf8, info = b"pii-field-v1", len = 32)`
//! - Authenticated encryption: AES-256-GCM (12-byte CSPRNG IV, 16-byte tag, empty AAD)
//! - Envelope format: `enc:v1:<base64url-iv>:<base64url-tag>:<base64url-ciphertext>`
//!   (URL-safe base64 without padding, matching Node.js `Buffer.toString('base64url')`)
//! - Searchable equality hash:
//!   `HMAC-SHA256(key = derive_org_key(org_id), msg = plaintext.trim().to_lowercase())`
//!   encoded as 64-char lowercase hex.
//!
//! Security hardening (eliminating SEC-02):
//! - [`MasterKey::from_hex`] FAILS CLOSED on empty, whitespace-padded, wrong-length,
//!   non-hex, or all-zero (`0000...0000`) keys.
//! - Key material implements `ZeroizeOnDrop` and redacts `Debug` output.

use std::fmt;

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ENC_PREFIX: &str = "enc:v1:";
pub const ENC_V2_PREFIX: &str = "enc:v2:";
pub const DEK_WRAP_PREFIX: &str = "enc:dek:v2:";
pub const IV_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const KEY_BYTES: usize = 32;
pub const PII_HKDF_INFO: &[u8] = b"pii-field-v1";
pub const CRDT_HKDF_INFO: &[u8] = b"yjs-doc-v1";
pub const V2_ENC_HKDF_INFO: &[u8] = b"polo-enc-v2";
pub const V2_HMAC_HKDF_INFO: &[u8] = b"polo-hmac-v2";
pub const V2_YJS_HKDF_INFO: &[u8] = b"polo-yjs-v2";
pub const DEK_WRAP_HKDF_INFO: &[u8] = b"polo-dek-wrap-v2";

pub const EMAIL_MASK: &str = "***@***.***";
pub const PHONE_MASK: &str = "***-***-****";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PiiFieldType {
    Email,
    Phone,
}

impl PiiFieldType {
    pub const fn mask(self) -> &'static str {
        match self {
            PiiFieldType::Email => EMAIL_MASK,
            PiiFieldType::Phone => PHONE_MASK,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("master key is empty; expected a 64-character hex string (32 bytes)")]
    EmptyKey,
    #[error("master key must be exactly 64 hex characters (32 bytes); got {actual_len} chars{hint}")]
    InvalidKeyLength { actual_len: usize, hint: &'static str },
    #[error("master key contains invalid hexadecimal characters")]
    InvalidHex,
    #[error("master key rejected: all-zero key (0000...0000) is forbidden (SEC-02 fail-closed)")]
    WeakAllZeroKey,
    #[error("environment variable '{0}' is not set")]
    MissingEnvVar(String),
    #[error("org_id must not be empty")]
    EmptyOrgId,
    #[error("invalid key_id: must match ^[a-zA-Z0-9._-]{{1,64}}$")]
    InvalidKeyId,
    #[error("invalid AAD component (tenant_id, model, or field must be non-empty and contain no '|')")]
    InvalidAadComponent,
    #[error("HKDF key derivation failed")]
    HkdfExpansionFailed,
    #[error("malformed encrypted envelope: {0}")]
    MalformedEnvelope(&'static str),
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM decryption failed (wrong key, tenant/model/field AAD, or tampered ciphertext)")]
    DecryptionFailed,
    #[error("decrypted payload is not valid UTF-8")]
    InvalidUtf8,
    #[error("encrypted binary payload too short (expected at least 28 bytes for IV + tag)")]
    BinaryPayloadTooShort,
}

/// Validated 32-byte master key. Wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; KEY_BYTES],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Per-tenant 32-byte BYOK Data Encryption Key (DEK). Wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TenantDek {
    bytes: [u8; KEY_BYTES],
}

impl fmt::Debug for TenantDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TenantDek([REDACTED])")
    }
}

impl TenantDek {
    /// Generate a fresh 32-byte CSPRNG tenant DEK.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Construct from raw 32-byte key material (fails closed on all-zero).
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Result<Self, CryptoError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(CryptoError::WeakAllZeroKey);
        }
        Ok(Self { bytes })
    }

    /// Parse base64url (no-pad) 32-byte DEK.
    pub fn from_b64url(encoded: &str) -> Result<Self, CryptoError> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url DEK"))?;
        if raw.len() != KEY_BYTES {
            return Err(CryptoError::MalformedEnvelope("DEK must be 32 bytes"));
        }
        let mut bytes = [0u8; KEY_BYTES];
        bytes.copy_from_slice(&raw);
        Self::from_bytes(bytes)
    }

    /// Export base64url (no-pad) for transit inside S2S responses (caller must treat as secret).
    pub fn to_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }

    /// Non-secret SHA-256 fingerprint prefix (16 hex chars) for audit logs.
    pub fn fingerprint(&self) -> String {
        use sha2::Digest;
        let digest = Sha256::digest(self.bytes);
        hex::encode(&digest[..8])
    }

    /// Derive a domain-separated 32-byte subkey (`polo-enc-v2`, `polo-hmac-v2`, `polo-yjs-v2`)
    /// so AES-GCM and HMAC NEVER share raw key material.
    pub fn derive_subkey(&self, tenant_id: &str, info: &[u8]) -> Result<DerivedKey, CryptoError> {
        validate_aad_part(tenant_id)?;
        let hk = Hkdf::<Sha256>::new(Some(tenant_id.as_bytes()), &self.bytes);
        let mut okm = [0u8; KEY_BYTES];
        hk.expand(info, &mut okm)
            .map_err(|_| CryptoError::HkdfExpansionFailed)?;
        Ok(DerivedKey { bytes: okm })
    }

    /// Encrypt UTF-8 plaintext to `enc:v2:<kid>:<nonce_b64url>:<ct_tag_b64url>`
    /// with mandatory AAD `"{tenant_id}|{model}|{field}|{kid}"` (prevents cross-tenant,
    /// cross-model, cross-field, and version-downgrade swaps).
    pub fn encrypt_v2(
        &self,
        plaintext: &str,
        tenant_id: &str,
        model: &str,
        field: &str,
        kid: &str,
    ) -> Result<String, CryptoError> {
        validate_aad_part(tenant_id)?;
        validate_aad_part(model)?;
        validate_aad_part(field)?;
        validate_kid(kid)?;

        let enc_key = self.derive_subkey(tenant_id, V2_ENC_HKDF_INFO)?;
        let cipher = Aes256Gcm::new_from_slice(&enc_key.bytes)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut iv = [0u8; IV_BYTES];
        OsRng.fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);

        let aad = format!("{tenant_id}|{model}|{field}|{kid}");
        let mut buf = plaintext.as_bytes().to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, aad.as_bytes(), &mut buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        buf.extend_from_slice(tag.as_slice());

        let mut out = String::with_capacity(
            ENC_V2_PREFIX.len() + kid.len() + 1 + 16 + 1 + (buf.len() * 4 / 3) + 4,
        );
        out.push_str(ENC_V2_PREFIX);
        out.push_str(kid);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(iv, &mut out);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(&buf, &mut out);
        Ok(out)
    }

    /// Fail-closed decryption of `enc:v2:<kid>:<nonce_b64url>:<ct_tag_b64url>`.
    /// NEVER passes through plaintext; verifies AAD `{tenant_id}|{model}|{field}|{kid}`.
    pub fn decrypt_v2(
        &self,
        envelope: &str,
        tenant_id: &str,
        model: &str,
        field: &str,
    ) -> Result<(String, String), CryptoError> {
        validate_aad_part(tenant_id)?;
        validate_aad_part(model)?;
        validate_aad_part(field)?;

        let inner = envelope
            .strip_prefix(ENC_V2_PREFIX)
            .ok_or(CryptoError::MalformedEnvelope("expected enc:v2: prefix"))?;
        let mut parts = inner.split(':');
        let kid = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing kid"))?;
        let iv_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing nonce"))?;
        let ct_tag_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing ciphertext+tag"))?;
        if parts.next().is_some() {
            return Err(CryptoError::MalformedEnvelope("too many segments"));
        }
        validate_kid(kid)?;

        let iv_vec = URL_SAFE_NO_PAD
            .decode(iv_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url nonce"))?;
        let ct_and_tag = URL_SAFE_NO_PAD
            .decode(ct_tag_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url ct+tag"))?;
        if iv_vec.len() != IV_BYTES {
            return Err(CryptoError::MalformedEnvelope("nonce must be 12 bytes"));
        }
        if ct_and_tag.len() < TAG_BYTES {
            return Err(CryptoError::MalformedEnvelope("ciphertext shorter than 16-byte tag"));
        }

        let split_at = ct_and_tag.len() - TAG_BYTES;
        let mut ct = ct_and_tag[..split_at].to_vec();
        let tag = Tag::from_slice(&ct_and_tag[split_at..]);

        let enc_key = self.derive_subkey(tenant_id, V2_ENC_HKDF_INFO)?;
        let cipher = Aes256Gcm::new_from_slice(&enc_key.bytes)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&iv_vec);
        let aad = format!("{tenant_id}|{model}|{field}|{kid}");

        cipher
            .decrypt_in_place_detached(nonce, aad.as_bytes(), &mut ct, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let plaintext = String::from_utf8(ct).map_err(|_| CryptoError::InvalidUtf8)?;
        Ok((plaintext, kid.to_string()))
    }

    /// Compute searchable blind-index HMAC-SHA256 using the dedicated `polo-hmac-v2`
    /// subkey (never reusing the AES-GCM encryption subkey).
    pub fn hmac_blind_index_v2(
        &self,
        plaintext: &str,
        tenant_id: &str,
    ) -> Result<String, CryptoError> {
        let hmac_key = self.derive_subkey(tenant_id, V2_HMAC_HKDF_INFO)?;
        let canonical = plaintext.trim().to_lowercase();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&hmac_key.bytes)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        mac.update(canonical.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

fn validate_aad_part(part: &str) -> Result<(), CryptoError> {
    if part.is_empty()
        || part.len() > 128
        || part.contains('|')
        || part.chars().any(|c| c.is_control())
    {
        return Err(CryptoError::InvalidAadComponent);
    }
    Ok(())
}

fn validate_kid(kid: &str) -> Result<(), CryptoError> {
    if kid.is_empty()
        || kid.len() > 64
        || !kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CryptoError::InvalidKeyId);
    }
    Ok(())
}

/// Org-scoped 32-byte derived key. Wiped from memory on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKey {
    bytes: [u8; KEY_BYTES],
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
    }
}

impl MasterKey {
    /// Parse and strictly validate a 64-character hexadecimal master key.
    ///
    /// Rejects empty strings, whitespace-padded strings, wrong lengths, invalid hex,
    /// and all-zero keys (`"0".repeat(64)`).
    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
        if hex_str.is_empty() {
            return Err(CryptoError::EmptyKey);
        }
        if hex_str.len() != KEY_BYTES * 2 {
            let hint = if hex_str.trim().len() == KEY_BYTES * 2 {
                " (value has surrounding whitespace or a newline — remove padding)"
            } else {
                ""
            };
            return Err(CryptoError::InvalidKeyLength {
                actual_len: hex_str.len(),
                hint,
            });
        }

        let mut bytes = [0u8; KEY_BYTES];
        hex::decode_to_slice(hex_str, &mut bytes).map_err(|_| CryptoError::InvalidHex)?;

        if bytes.iter().all(|&b| b == 0) {
            return Err(CryptoError::WeakAllZeroKey);
        }

        Ok(Self { bytes })
    }

    /// Load and validate a [`MasterKey`] from the given environment variable.
    pub fn from_env(var_name: &str) -> Result<Self, CryptoError> {
        let raw = std::env::var(var_name)
            .map_err(|_| CryptoError::MissingEnvVar(var_name.to_string()))?;
        Self::from_hex(&raw)
    }

    /// Derive a 32-byte org-scoped key via HKDF-SHA256 matching `pii-field-cipher.ts`:
    /// `hkdfSync('sha256', master, Buffer.from(orgId, 'utf8'), 'pii-field-v1', 32)`.
    pub fn derive_org_key(&self, org_id: &str) -> Result<DerivedKey, CryptoError> {
        self.derive_scoped_key(org_id, PII_HKDF_INFO)
    }

    /// Derive a 32-byte domain-separated key via HKDF-SHA256.
    pub fn derive_scoped_key(&self, org_id: &str, info: &[u8]) -> Result<DerivedKey, CryptoError> {
        if org_id.is_empty() {
            return Err(CryptoError::EmptyOrgId);
        }
        let hk = Hkdf::<Sha256>::new(Some(org_id.as_bytes()), &self.bytes);
        let mut okm = [0u8; KEY_BYTES];
        hk.expand(info, &mut okm)
            .map_err(|_| CryptoError::HkdfExpansionFailed)?;
        Ok(DerivedKey { bytes: okm })
    }

    /// Encrypt a UTF-8 PII field into `enc:v1:<iv>:<tag>:<ciphertext>`.
    ///
    /// Idempotent: returns the input unchanged if it already starts with `enc:v1:`.
    pub fn encrypt_pii_field(&self, plaintext: &str, org_id: &str) -> Result<String, CryptoError> {
        if is_encrypted(plaintext) {
            return Ok(plaintext.to_string());
        }

        let derived = self.derive_org_key(org_id)?;
        let cipher = Aes256Gcm::new_from_slice(&derived.bytes)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut iv = [0u8; IV_BYTES];
        OsRng.fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);

        let mut buf = plaintext.as_bytes().to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out = String::with_capacity(
            ENC_PREFIX.len() + 16 + 1 + 22 + 1 + (buf.len() * 4 / 3) + 4,
        );
        out.push_str(ENC_PREFIX);
        URL_SAFE_NO_PAD.encode_string(iv, &mut out);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(tag.as_slice(), &mut out);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(&buf, &mut out);
        Ok(out)
    }

    /// Strictly decrypt an `enc:v1:<iv>:<tag>:<ciphertext>` envelope.
    ///
    /// Pre-migration compatibility: if `envelope` does not start with `enc:v1:`,
    /// returns it unchanged as plaintext.
    pub fn decrypt_pii_field(&self, envelope: &str, org_id: &str) -> Result<String, CryptoError> {
        if !is_encrypted(envelope) {
            return Ok(envelope.to_string());
        }

        let inner = &envelope[ENC_PREFIX.len()..];
        let mut parts = inner.split(':');
        let iv_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing iv"))?;
        let tag_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing auth tag"))?;
        let ct_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing ciphertext"))?;
        if parts.next().is_some() {
            return Err(CryptoError::MalformedEnvelope("too many segments"));
        }

        let iv_vec = URL_SAFE_NO_PAD
            .decode(iv_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url iv"))?;
        let tag_vec = URL_SAFE_NO_PAD
            .decode(tag_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url tag"))?;
        let mut ct = URL_SAFE_NO_PAD
            .decode(ct_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url ciphertext"))?;

        if iv_vec.len() != IV_BYTES {
            return Err(CryptoError::MalformedEnvelope("iv must be 12 bytes"));
        }
        if tag_vec.len() != TAG_BYTES {
            return Err(CryptoError::MalformedEnvelope("tag must be 16 bytes"));
        }

        let derived = self.derive_org_key(org_id)?;
        let cipher = Aes256Gcm::new_from_slice(&derived.bytes)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&iv_vec);
        let tag = Tag::from_slice(&tag_vec);

        cipher
            .decrypt_in_place_detached(nonce, b"", &mut ct, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        String::from_utf8(ct).map_err(|_| CryptoError::InvalidUtf8)
    }

    /// Decrypt an `enc:v1:` envelope, returning the field mask (`***@***.***` or
    /// `***-***-****`) on any error — matching `pii-field-cipher.ts:decryptPiiField`.
    pub fn decrypt_pii_field_masked(
        &self,
        envelope: &str,
        org_id: &str,
        field_type: PiiFieldType,
    ) -> String {
        self.decrypt_pii_field(envelope, org_id)
            .unwrap_or_else(|_| field_type.mask().to_string())
    }

    /// Compute keyed HMAC-SHA256 of normalized email (`trim().to_lowercase()`)
    /// using the org-derived key, encoded as 64-char lowercase hex.
    pub fn email_hash(&self, plaintext: &str, org_id: &str) -> Result<String, CryptoError> {
        let derived = self.derive_org_key(org_id)?;
        let canonical = plaintext.trim().to_lowercase();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&derived.bytes)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        mac.update(canonical.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Encrypt arbitrary binary bytes (e.g. Yjs CRDT snapshots) into the layout
    /// `[12-byte IV][16-byte auth tag][ciphertext]`.
    ///
    /// When `org_id` is `Some`, derives a per-org key using `HKDF-SHA256(..., info="yjs-doc-v1")`.
    /// When `org_id` is `None`, encrypts directly with the validated non-zero `MasterKey`
    /// (legacy compatibility with `yjs-compaction.ts`, minus the SEC-02 zero-key bug).
    pub fn encrypt_bytes(
        &self,
        plaintext: &[u8],
        org_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        let derived = match org_id {
            Some(org) => Some(self.derive_scoped_key(org, CRDT_HKDF_INFO)?),
            None => None,
        };
        let key_slice = match &derived {
            Some(dk) => &dk.bytes,
            None => &self.bytes,
        };

        let cipher =
            Aes256Gcm::new_from_slice(key_slice).map_err(|_| CryptoError::EncryptionFailed)?;

        let mut iv = [0u8; IV_BYTES];
        OsRng.fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);

        let mut buf = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(IV_BYTES + TAG_BYTES + buf.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(tag.as_slice());
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Decrypt `[12-byte IV][16-byte auth tag][ciphertext]` binary payload.
    pub fn decrypt_bytes(
        &self,
        payload: &[u8],
        org_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        if payload.len() < IV_BYTES + TAG_BYTES {
            return Err(CryptoError::BinaryPayloadTooShort);
        }

        let derived = match org_id {
            Some(org) => Some(self.derive_scoped_key(org, CRDT_HKDF_INFO)?),
            None => None,
        };
        let key_slice = match &derived {
            Some(dk) => &dk.bytes,
            None => &self.bytes,
        };

        let cipher =
            Aes256Gcm::new_from_slice(key_slice).map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&payload[..IV_BYTES]);
        let tag = Tag::from_slice(&payload[IV_BYTES..IV_BYTES + TAG_BYTES]);
        let mut buf = payload[IV_BYTES + TAG_BYTES..].to_vec();

        cipher
            .decrypt_in_place_detached(nonce, b"", &mut buf, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(buf)
    }

    /// Wrap a per-tenant BYOK DEK under the KEK (`MasterKey`) into
    /// `enc:dek:v2:<kid>:<nonce_b64url>:<ct_tag_b64url>`, binding AAD
    /// `dek-wrap|{tenant_id}|{kid}` so a wrapped DEK cannot be replayed across tenants.
    pub fn wrap_dek(
        &self,
        dek: &TenantDek,
        tenant_id: &str,
        kid: &str,
    ) -> Result<String, CryptoError> {
        validate_aad_part(tenant_id)?;
        validate_kid(kid)?;

        let kek = self.derive_scoped_key(tenant_id, DEK_WRAP_HKDF_INFO)?;
        let cipher =
            Aes256Gcm::new_from_slice(&kek.bytes).map_err(|_| CryptoError::EncryptionFailed)?;

        let mut iv = [0u8; IV_BYTES];
        OsRng.fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);
        let aad = format!("dek-wrap|{tenant_id}|{kid}");

        let mut buf = dek.bytes.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, aad.as_bytes(), &mut buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        buf.extend_from_slice(tag.as_slice());

        let mut out = String::with_capacity(
            DEK_WRAP_PREFIX.len() + kid.len() + 1 + 16 + 1 + (buf.len() * 4 / 3) + 4,
        );
        out.push_str(DEK_WRAP_PREFIX);
        out.push_str(kid);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(iv, &mut out);
        out.push(':');
        URL_SAFE_NO_PAD.encode_string(&buf, &mut out);
        Ok(out)
    }

    /// Unwrap a per-tenant BYOK DEK verifying `dek-wrap|{tenant_id}|{kid}` AAD.
    pub fn unwrap_dek(
        &self,
        wrapped: &str,
        tenant_id: &str,
    ) -> Result<(TenantDek, String), CryptoError> {
        validate_aad_part(tenant_id)?;

        let inner = wrapped
            .strip_prefix(DEK_WRAP_PREFIX)
            .ok_or(CryptoError::MalformedEnvelope("expected enc:dek:v2: prefix"))?;
        let mut parts = inner.split(':');
        let kid = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing kid"))?;
        let iv_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing nonce"))?;
        let ct_tag_b64 = parts
            .next()
            .ok_or(CryptoError::MalformedEnvelope("missing wrapped key"))?;
        if parts.next().is_some() {
            return Err(CryptoError::MalformedEnvelope("too many segments"));
        }
        validate_kid(kid)?;

        let iv_vec = URL_SAFE_NO_PAD
            .decode(iv_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url nonce"))?;
        let ct_and_tag = URL_SAFE_NO_PAD
            .decode(ct_tag_b64)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid base64url wrapped DEK"))?;
        if iv_vec.len() != IV_BYTES {
            return Err(CryptoError::MalformedEnvelope("nonce must be 12 bytes"));
        }
        if ct_and_tag.len() != KEY_BYTES + TAG_BYTES {
            return Err(CryptoError::MalformedEnvelope("wrapped DEK must be 48 bytes"));
        }

        let mut ct = ct_and_tag[..KEY_BYTES].to_vec();
        let tag = Tag::from_slice(&ct_and_tag[KEY_BYTES..]);

        let kek = self.derive_scoped_key(tenant_id, DEK_WRAP_HKDF_INFO)?;
        let cipher =
            Aes256Gcm::new_from_slice(&kek.bytes).map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&iv_vec);
        let aad = format!("dek-wrap|{tenant_id}|{kid}");

        cipher
            .decrypt_in_place_detached(nonce, aad.as_bytes(), &mut ct, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let mut key_bytes = [0u8; KEY_BYTES];
        key_bytes.copy_from_slice(&ct);
        ct.zeroize();
        let dek = TenantDek::from_bytes(key_bytes)?;
        key_bytes.zeroize();
        Ok((dek, kid.to_string()))
    }
}

/// Returns `true` if `value` is an `enc:v1:` or `enc:v2:` envelope.
pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(ENC_PREFIX) || value.starts_with(ENC_V2_PREFIX)
}

// ─── Service-to-Service (S2S) Authentication ────────────────────────────────

pub const MIN_S2S_SECRET_LEN: usize = 32;
pub const S2S_MAX_CLOCK_SKEW_SECS: i64 = 300;
pub const S2S_SIGNATURE_PREFIX: &str = "sha256=";

pub const FORBIDDEN_WEAK_S2S_SECRETS: &[&str] = &[
    "change-me-in-production",
    "changeme",
    "secret",
    "default",
    "development",
    "polo-dev-secret",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum S2sSecretError {
    #[error("environment variable '{0}' is not set")]
    MissingEnvVar(String),
    #[error("POLO_S2S_SECRET is empty; expected a high-entropy secret of at least 32 characters")]
    EmptySecret,
    #[error("POLO_S2S_SECRET rejected: known weak placeholder secret is forbidden (fail-closed)")]
    WeakPlaceholder,
    #[error("POLO_S2S_SECRET rejected: all-zero secret is forbidden (fail-closed)")]
    AllZeroSecret,
    #[error("POLO_S2S_SECRET must be at least 32 characters; got {actual_len} chars")]
    TooShort { actual_len: usize },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum S2sAuthError {
    #[error("missing S2S authentication credentials")]
    MissingCredentials,
    #[error("invalid X-Polo-S2S-Timestamp header")]
    InvalidTimestamp,
    #[error("S2S request timestamp outside allowed +/-300s replay window")]
    TimestampOutOfWindow,
    #[error("invalid X-Polo-S2S-Signature header")]
    InvalidSignature,
    #[error("invalid Bearer token")]
    InvalidBearerToken,
}

/// Constant-time byte-slice equality using `hmac`'s `subtle`-backed `verify_slice`
/// over keyed SHA-256 digests so neither byte content nor secret length leaks via timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    const DOMAIN_KEY: &[u8] = b"polo-engine-constant-time-eq-v1";
    let mut mac_a =
        <HmacSha256 as Mac>::new_from_slice(DOMAIN_KEY).expect("HMAC accepts any key length");
    mac_a.update(a);
    let tag_a = mac_a.finalize().into_bytes();

    let mut mac_b =
        <HmacSha256 as Mac>::new_from_slice(DOMAIN_KEY).expect("HMAC accepts any key length");
    mac_b.update(b);
    let digest_match = mac_b.verify_slice(&tag_a).is_ok();
    digest_match && a.len() == b.len()
}

/// Validated Service-to-Service shared secret (`POLO_S2S_SECRET`). Wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct S2sSecret {
    secret: String,
}

impl fmt::Debug for S2sSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S2sSecret([REDACTED])")
    }
}

impl S2sSecret {
    /// Parse and strictly validate `POLO_S2S_SECRET` (fail-closed).
    ///
    /// Rejects empty strings, known weak placeholder secrets, all-zero strings,
    /// and secrets shorter than [`MIN_S2S_SECRET_LEN`] (32 chars).
    pub fn from_raw(raw: &str) -> Result<Self, S2sSecretError> {
        let cleaned = raw.trim();
        if cleaned.is_empty() {
            return Err(S2sSecretError::EmptySecret);
        }
        let lower = cleaned.to_ascii_lowercase();
        if FORBIDDEN_WEAK_S2S_SECRETS
            .iter()
            .any(|&weak| lower == weak)
            || lower.contains("change-me-in-production")
            || lower.contains("changeme")
            || lower.contains("polo-dev-secret")
        {
            return Err(S2sSecretError::WeakPlaceholder);
        }
        if cleaned.bytes().all(|b| b == b'0') {
            return Err(S2sSecretError::AllZeroSecret);
        }
        if cleaned.len() < MIN_S2S_SECRET_LEN {
            return Err(S2sSecretError::TooShort {
                actual_len: cleaned.len(),
            });
        }
        Ok(Self {
            secret: cleaned.to_string(),
        })
    }

    /// Load and strictly validate [`S2sSecret`] from the given environment variable.
    pub fn from_env(var_name: &str) -> Result<Self, S2sSecretError> {
        let raw = std::env::var(var_name)
            .map_err(|_| S2sSecretError::MissingEnvVar(var_name.to_string()))?;
        Self::from_raw(&raw)
    }

    /// Parse `X-Polo-S2S-Timestamp` (unix seconds) and enforce the `+/-300s` replay window.
    pub fn validate_timestamp(timestamp_header: &str, now_ts: i64) -> Result<i64, S2sAuthError> {
        let ts: i64 = timestamp_header
            .trim()
            .parse()
            .map_err(|_| S2sAuthError::InvalidTimestamp)?;
        if now_ts.abs_diff(ts) > S2S_MAX_CLOCK_SKEW_SECS as u64 {
            return Err(S2sAuthError::TimestampOutOfWindow);
        }
        Ok(ts)
    }

    /// Compute canonical S2S signature matching Odoo `internal_api.py` and Go `polo-gateway`:
    /// `sha256=<hex>` where `<hex> = HMAC-SHA256(secret, "<ts>.<METHOD>.<path>.<raw_body>")`.
    pub fn sign_request(&self, timestamp: i64, method: &str, path: &str, raw_body: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts any key length");
        let prefix = format!("{timestamp}.{}.{path}.", method.to_ascii_uppercase());
        mac.update(prefix.as_bytes());
        mac.update(raw_body);
        format!("{S2S_SIGNATURE_PREFIX}{}", hex::encode(mac.finalize().into_bytes()))
    }

    /// Verify canonical `X-Polo-S2S-Timestamp` + `X-Polo-S2S-Signature: sha256=<hex>`
    /// in constant time with `+/-300s` replay protection.
    pub fn verify_hmac(
        &self,
        timestamp_header: &str,
        signature_header: &str,
        method: &str,
        path: &str,
        raw_body: &[u8],
        now_ts: i64,
    ) -> Result<(), S2sAuthError> {
        let ts = Self::validate_timestamp(timestamp_header, now_ts)?;
        let sig = signature_header.trim();
        let Some(sig_hex) = sig.strip_prefix(S2S_SIGNATURE_PREFIX) else {
            return Err(S2sAuthError::InvalidSignature);
        };
        if sig_hex.len() != 64
            || !sig_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(S2sAuthError::InvalidSignature);
        }

        let mut provided_mac = [0u8; 32];
        hex::decode_to_slice(sig_hex, &mut provided_mac)
            .map_err(|_| S2sAuthError::InvalidSignature)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts any key length");
        let prefix = format!("{ts}.{}.{path}.", method.to_ascii_uppercase());
        mac.update(prefix.as_bytes());
        mac.update(raw_body);
        mac.verify_slice(&provided_mac)
            .map_err(|_| S2sAuthError::InvalidSignature)
    }

    /// Verify `Authorization: Bearer <token>` against `POLO_S2S_SECRET` in constant time.
    pub fn verify_bearer(&self, provided_token: &str) -> bool {
        constant_time_eq(provided_token.as_bytes(), self.secret.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_S2S_SECRET: &str =
        "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";

    #[test]
    fn master_key_rejects_empty_malformed_and_all_zero_keys() {
        assert_eq!(MasterKey::from_hex("").unwrap_err(), CryptoError::EmptyKey);
        assert!(matches!(
            MasterKey::from_hex("abcd"),
            Err(CryptoError::InvalidKeyLength { actual_len: 4, .. })
        ));
        // Trailing newline hint
        let padded = format!("{TEST_KEY_HEX}\n");
        assert!(matches!(
            MasterKey::from_hex(&padded),
            Err(CryptoError::InvalidKeyLength {
                actual_len: 65,
                hint
            }) if !hint.is_empty()
        ));
        // Non-hex
        let bad_hex = "z".repeat(64);
        assert_eq!(
            MasterKey::from_hex(&bad_hex).unwrap_err(),
            CryptoError::InvalidHex
        );
        // SEC-02: all-zero key MUST be rejected!
        let all_zero = "0".repeat(64);
        assert_eq!(
            MasterKey::from_hex(&all_zero).unwrap_err(),
            CryptoError::WeakAllZeroKey
        );
    }

    #[test]
    fn master_key_debug_never_leaks_secret() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("0123"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn s2s_secret_rejects_empty_short_all_zero_and_weak_placeholders() {
        assert_eq!(S2sSecret::from_raw("").unwrap_err(), S2sSecretError::EmptySecret);
        assert_eq!(
            S2sSecret::from_raw("   \n\t ").unwrap_err(),
            S2sSecretError::EmptySecret
        );
        assert_eq!(
            S2sSecret::from_raw(&"0".repeat(32)).unwrap_err(),
            S2sSecretError::AllZeroSecret
        );
        assert_eq!(
            S2sSecret::from_raw(&"0".repeat(64)).unwrap_err(),
            S2sSecretError::AllZeroSecret
        );
        assert_eq!(
            S2sSecret::from_raw(&"a".repeat(31)).unwrap_err(),
            S2sSecretError::TooShort { actual_len: 31 }
        );

        for weak in [
            "change-me-in-production",
            "CHANGE-ME-IN-PRODUCTION",
            "change-me-in-production-extra-padding-123456",
            "changeme",
            "changeme-extra-padding-1234567890123456",
            "secret",
            "SECRET",
            "default",
            "development",
            "polo-dev-secret",
            "polo-dev-secret-padded-to-more-than-32-chars",
        ] {
            assert_eq!(
                S2sSecret::from_raw(weak).unwrap_err(),
                S2sSecretError::WeakPlaceholder,
                "expected WeakPlaceholder for {weak:?}"
            );
        }

        let valid = S2sSecret::from_raw(TEST_S2S_SECRET).unwrap();
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains("9988"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn s2s_hmac_sign_verify_replay_window_and_tamper_rejection() {
        let secret = S2sSecret::from_raw(TEST_S2S_SECRET).unwrap();
        let now_ts = 1_760_000_000i64;
        let method = "POST";
        let path = "/v1/crypto/encrypt";
        let body = br#"{"plaintext":"ciso@client.eu","org_id":"company-7"}"#;

        let sig = secret.sign_request(now_ts, method, path, body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);

        // Valid request at exact timestamp and at +/-300s boundaries
        assert!(secret
            .verify_hmac(&now_ts.to_string(), &sig, method, path, body, now_ts)
            .is_ok());
        assert!(secret
            .verify_hmac(&now_ts.to_string(), &sig, "post", path, body, now_ts + 300)
            .is_ok());
        assert!(secret
            .verify_hmac(&now_ts.to_string(), &sig, method, path, body, now_ts - 300)
            .is_ok());

        // Outside +/-300s replay window MUST fail
        assert_eq!(
            secret.verify_hmac(&now_ts.to_string(), &sig, method, path, body, now_ts + 301),
            Err(S2sAuthError::TimestampOutOfWindow)
        );
        assert_eq!(
            secret.verify_hmac(&now_ts.to_string(), &sig, method, path, body, now_ts - 301),
            Err(S2sAuthError::TimestampOutOfWindow)
        );

        // Tampered body, path, method, or signature MUST fail
        assert_eq!(
            secret.verify_hmac(&now_ts.to_string(), &sig, method, path, b"{}", now_ts),
            Err(S2sAuthError::InvalidSignature)
        );
        assert_eq!(
            secret.verify_hmac(
                &now_ts.to_string(),
                &sig,
                method,
                "/v1/crypto/decrypt",
                body,
                now_ts
            ),
            Err(S2sAuthError::InvalidSignature)
        );
        assert_eq!(
            secret.verify_hmac(&now_ts.to_string(), &sig, "GET", path, body, now_ts),
            Err(S2sAuthError::InvalidSignature)
        );
        // Missing sha256= prefix MUST fail
        assert_eq!(
            secret.verify_hmac(&now_ts.to_string(), &sig[7..], method, path, body, now_ts),
            Err(S2sAuthError::InvalidSignature)
        );
        // Non-numeric timestamp MUST fail
        assert_eq!(
            secret.verify_hmac("not-a-timestamp", &sig, method, path, body, now_ts),
            Err(S2sAuthError::InvalidTimestamp)
        );

        // Bearer verification
        assert!(secret.verify_bearer(TEST_S2S_SECRET));
        assert!(!secret.verify_bearer("wrong-secret"));
        assert!(!secret.verify_bearer(""));
    }

    #[test]
    fn constant_time_eq_handles_equal_and_different_slices() {
        assert!(constant_time_eq(b"hello-world", b"hello-world"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"hello-world", b"hello-worle"));
        assert!(!constant_time_eq(b"hello-world", b"hello-world!"));
        assert!(!constant_time_eq(b"short", b"much-longer-slice"));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_idempotency() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let org = "org-eu-001";
        let email = "tony.walteur@polo-presales.eu";

        let ct = key.encrypt_pii_field(email, org).unwrap();
        assert!(is_encrypted(&ct));
        assert!(ct.starts_with("enc:v1:"));
        assert_eq!(ct.split(':').count(), 5);

        // Idempotent re-encryption
        let ct2 = key.encrypt_pii_field(&ct, org).unwrap();
        assert_eq!(ct2, ct);

        // Fresh IV on separate encryptions
        let ct_other = key.encrypt_pii_field(email, org).unwrap();
        assert_ne!(ct_other, ct);

        // Roundtrip decrypt
        assert_eq!(key.decrypt_pii_field(&ct, org).unwrap(), email);
        assert_eq!(key.decrypt_pii_field(&ct_other, org).unwrap(), email);

        // Wrong org MUST fail
        assert_eq!(
            key.decrypt_pii_field(&ct, "org-other"),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(
            key.decrypt_pii_field_masked(&ct, "org-other", PiiFieldType::Email),
            EMAIL_MASK
        );
        assert_eq!(
            key.decrypt_pii_field_masked(&ct, "org-other", PiiFieldType::Phone),
            PHONE_MASK
        );

        // Plaintext passthrough (pre-migration compatibility)
        assert_eq!(key.decrypt_pii_field(email, org).unwrap(), email);
    }

    #[test]
    fn tampered_ciphertext_and_tag_rejected() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let ct = key
            .encrypt_pii_field("+33 6 12 34 56 78", "org-1")
            .unwrap();
        let mut parts: Vec<String> = ct.split(':').map(str::to_string).collect();
        let last_idx = parts.len() - 1;
        let mut raw = URL_SAFE_NO_PAD.decode(&parts[last_idx]).unwrap();
        raw[0] ^= 0x01;
        parts[last_idx] = URL_SAFE_NO_PAD.encode(&raw);
        let tampered = parts.join(":");
        assert_eq!(
            key.decrypt_pii_field(&tampered, "org-1"),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn email_hash_normalizes_and_scopes_by_org() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let h1 = key.email_hash("  Alice.Smith@Example.COM \n", "org-1").unwrap();
        let h2 = key.email_hash("alice.smith@example.com", "org-1").unwrap();
        let h_other_org = key.email_hash("alice.smith@example.com", "org-2").unwrap();

        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, h_other_org);
    }

    #[test]
    fn binary_encrypt_decrypt_roundtrip_legacy_and_org_scoped() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let payload = b"binary-yjs-update-payload-12345";

        let enc_raw = key.encrypt_bytes(payload, None).unwrap();
        assert_eq!(enc_raw.len(), IV_BYTES + TAG_BYTES + payload.len());
        assert_eq!(key.decrypt_bytes(&enc_raw, None).unwrap(), payload);

        let enc_org = key.encrypt_bytes(payload, Some("company-42")).unwrap();
        assert_eq!(
            key.decrypt_bytes(&enc_org, Some("company-42")).unwrap(),
            payload
        );
        assert_eq!(
            key.decrypt_bytes(&enc_org, Some("company-99")),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(
            key.decrypt_bytes(&[1, 2, 3], None),
            Err(CryptoError::BinaryPayloadTooShort)
        );
    }
}
