"""Cryptographic migration primitives — 100% wire-compatible with Rust `polo-engine/src/crypto.rs`
and Odoo `polo_core/controllers/internal_api.py`.

Zero-secret-logging discipline: NEVER log plaintext PII, tokens, or raw keys —
only 12-char truncated SHA-256 fingerprints.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENC_PREFIX = "enc:v1:"
IV_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
PII_HKDF_INFO = b"pii-field-v1"
CRDT_HKDF_INFO = b"yjs-doc-v1"
WEBHOOK_HASH_DOMAIN = b"webhook-signing-secret-lookup-v1\x00"

LEGACY_ALL_ZERO_KEY_BYTES = bytes(KEY_BYTES)
FORBIDDEN_WEAK_SECRETS = frozenset(
    {
        "change-me-in-production",
        "changeme",
        "secret",
        "default",
        "development",
        "polo-dev-secret",
    }
)
GDPR_TOMBSTONE_EMAIL_RE = re.compile(r"^erased\+[^@]+@erased\.invalid$", re.IGNORECASE)


class CryptoValidationError(ValueError):
    """Fail-closed error raised on invalid/weak keys, corrupt ciphertext, or disallowed fallbacks."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def secret_fingerprint(raw: str | bytes) -> str:
    """Return non-sensitive 12-hex-char SHA-256 fingerprint for safe audit logging."""
    raw_bytes = raw if isinstance(raw, bytes) else raw.encode("utf-8")
    return hashlib.sha256(raw_bytes).hexdigest()[:12]


@dataclass(frozen=True)
class MasterKey:
    """Validated 32-byte master key rejecting empty, short, whitespace, placeholder, and all-zero keys."""

    _raw: bytes

    def __repr__(self) -> str:
        return f"MasterKey(fp={secret_fingerprint(self._raw)})"

    @classmethod
    def from_hex(cls, hex_str: str, *, var_name: str = "MASTER_KEY") -> "MasterKey":
        if not hex_str or not isinstance(hex_str, str):
            raise CryptoValidationError(f"{var_name} is empty; expected a 64-character hex string.")
        if hex_str.strip().lower() in FORBIDDEN_WEAK_SECRETS:
            raise CryptoValidationError(f"{var_name} rejected: weak placeholder secret is forbidden.")
        if len(hex_str) != KEY_BYTES * 2:
            hint = " (remove surrounding whitespace/newline)" if len(hex_str.strip()) == KEY_BYTES * 2 else ""
            raise CryptoValidationError(
                f"{var_name} must be exactly 64 hex characters (32 bytes); got {len(hex_str)}{hint}."
            )
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError as exc:
            raise CryptoValidationError(f"{var_name} contains invalid hexadecimal characters.") from exc
        if raw == LEGACY_ALL_ZERO_KEY_BYTES:
            raise CryptoValidationError(
                f"{var_name} rejected: all-zero key ('0'*64) is strictly forbidden (SEC-02 fail-closed)."
            )
        return cls(_raw=raw)

    def derive_scoped_key(self, org_uuid: str, info: bytes) -> bytes:
        if not org_uuid:
            raise CryptoValidationError("org_uuid must not be empty for HKDF key derivation.")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_BYTES,
            salt=org_uuid.encode("utf-8"),
            info=info,
        )
        return hkdf.derive(self._raw)

    def derive_org_pii_key(self, org_uuid: str) -> bytes:
        return self.derive_scoped_key(org_uuid, PII_HKDF_INFO)

    def encrypt_pii_field(self, plaintext: str, org_uuid: str) -> str:
        if is_pii_encrypted(plaintext):
            return plaintext
        derived = self.derive_org_pii_key(org_uuid)
        iv = os.urandom(IV_BYTES)
        ct_and_tag = AESGCM(derived).encrypt(iv, plaintext.encode("utf-8"), b"")
        ct, tag = ct_and_tag[:-TAG_BYTES], ct_and_tag[-TAG_BYTES:]
        return f"{ENC_PREFIX}{_b64url_encode(iv)}:{_b64url_encode(tag)}:{_b64url_encode(ct)}"

    def decrypt_pii_field(self, envelope: str, org_uuid: str) -> str:
        if not is_pii_encrypted(envelope):
            return envelope
        inner = envelope[len(ENC_PREFIX) :]
        parts = inner.split(":")
        if len(parts) != 3:
            raise CryptoValidationError("Malformed enc:v1 envelope: expected 3 segments.")
        try:
            iv = _b64url_decode(parts[0])
            tag = _b64url_decode(parts[1])
            ct = _b64url_decode(parts[2])
        except Exception as exc:
            raise CryptoValidationError("Malformed base64url segment in enc:v1 envelope.") from exc
        if len(iv) != IV_BYTES or len(tag) != TAG_BYTES:
            raise CryptoValidationError("Invalid IV or authentication tag length in enc:v1 envelope.")
        derived = self.derive_org_pii_key(org_uuid)
        try:
            pt = AESGCM(derived).decrypt(iv, ct + tag, b"")
        except InvalidTag as exc:
            raise CryptoValidationError(
                "AES-256-GCM decryption failed (wrong master key, org_uuid, or tampered ciphertext)."
            ) from exc
        return pt.decode("utf-8")

    def email_hash(self, plaintext_email: str, org_uuid: str) -> str:
        derived = self.derive_org_pii_key(org_uuid)
        canonical = plaintext_email.strip().lower().encode("utf-8")
        return hmac.new(derived, canonical, hashlib.sha256).hexdigest()

    def encrypt_yjs_blob(self, plaintext_blob: bytes, org_uuid: str) -> bytes:
        """Encrypt Yjs CRDT binary matching `polo-engine/src/crypto.rs`: [12B IV][16B tag][ct]."""
        derived = self.derive_scoped_key(org_uuid, CRDT_HKDF_INFO)
        iv = os.urandom(IV_BYTES)
        ct_and_tag = AESGCM(derived).encrypt(iv, plaintext_blob, b"")
        ct, tag = ct_and_tag[:-TAG_BYTES], ct_and_tag[-TAG_BYTES:]
        return iv + tag + ct

    def decrypt_yjs_blob(self, payload: bytes, org_uuid: str | None = None) -> bytes:
        if len(payload) < IV_BYTES + TAG_BYTES:
            raise CryptoValidationError("Encrypted Yjs payload shorter than 28 bytes (IV + tag).")
        key = self.derive_scoped_key(org_uuid, CRDT_HKDF_INFO) if org_uuid else self._raw
        iv = payload[:IV_BYTES]
        tag = payload[IV_BYTES : IV_BYTES + TAG_BYTES]
        ct = payload[IV_BYTES + TAG_BYTES :]
        try:
            return AESGCM(key).decrypt(iv, ct + tag, b"")
        except InvalidTag as exc:
            raise CryptoValidationError("Failed to decrypt Yjs binary payload.") from exc


def is_pii_encrypted(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def is_gdpr_tombstone(email: str | None, notes: str | None = None) -> bool:
    if email and GDPR_TOMBSTONE_EMAIL_RE.match(email.strip()):
        return True
    if notes and notes.strip().lower() == "[erased]":
        return True
    return False


def encrypt_legacy_zero_key_yjs_blob(plaintext_blob: bytes) -> bytes:
    """Helper used ONLY by test fixtures to simulate legacy SEC-02 all-zero APP_SECRET blobs."""
    iv = os.urandom(IV_BYTES)
    ct_and_tag = AESGCM(LEGACY_ALL_ZERO_KEY_BYTES).encrypt(iv, plaintext_blob, b"")
    ct, tag = ct_and_tag[:-TAG_BYTES], ct_and_tag[-TAG_BYTES:]
    return iv + tag + ct


def detect_legacy_zero_key_yjs_blob(payload: bytes) -> bool:
    """Return True if a legacy Yjs binary blob decrypts under the insecure SEC-02 all-zero key."""
    if not payload or len(payload) < IV_BYTES + TAG_BYTES:
        return False
    iv = payload[:IV_BYTES]
    tag = payload[IV_BYTES : IV_BYTES + TAG_BYTES]
    ct = payload[IV_BYTES + TAG_BYTES :]
    try:
        AESGCM(LEGACY_ALL_ZERO_KEY_BYTES).decrypt(iv, ct + tag, b"")
        return True
    except InvalidTag:
        return False


def recover_and_reencrypt_yjs_blob(
    payload: bytes,
    *,
    org_uuid: str,
    source_app_secret: MasterKey | None,
    target_app_secret: MasterKey,
    recover_zero_key: bool = False,
) -> tuple[bytes, bool]:
    """Decrypt legacy Yjs blob (from source APP_SECRET or optional SEC-02 zero-key recovery)
    and re-encrypt with mandatory validated TARGET_APP_SECRET + per-company HKDF.

    Returns (reencrypted_blob, recovered_from_zero_key).
    """
    if len(payload) < IV_BYTES + TAG_BYTES:
        raise CryptoValidationError("Legacy Yjs blob too short to contain IV + GCM tag.")

    plaintext: bytes | None = None
    recovered_zero = False

    if source_app_secret is not None:
        # Try legacy raw key first, then scoped key
        for scoped_org in (None, org_uuid):
            try:
                plaintext = source_app_secret.decrypt_yjs_blob(payload, org_uuid=scoped_org)
                break
            except CryptoValidationError:
                continue

    if plaintext is None:
        if detect_legacy_zero_key_yjs_blob(payload):
            if not recover_zero_key:
                raise CryptoValidationError(
                    "Detected Yjs blob encrypted with legacy all-zero APP_SECRET (SEC-02). "
                    "Pass --recover-legacy-zero-app-secret explicitly to recover and re-encrypt."
                )
            iv = payload[:IV_BYTES]
            tag = payload[IV_BYTES : IV_BYTES + TAG_BYTES]
            ct = payload[IV_BYTES + TAG_BYTES :]
            plaintext = AESGCM(LEGACY_ALL_ZERO_KEY_BYTES).decrypt(iv, ct + tag, b"")
            recovered_zero = True
        else:
            raise CryptoValidationError(
                "Unable to decrypt Yjs blob with SOURCE_APP_SECRET (tampered or mismatched key)."
            )

    reencrypted = target_app_secret.encrypt_yjs_blob(plaintext, org_uuid)
    return reencrypted, recovered_zero


def reencrypt_pii_record(
    *,
    org_uuid: str,
    email: str | None,
    phone: str | None,
    notes: str | None,
    source_pii_key: MasterKey | None,
    target_pii_key: MasterKey,
) -> dict[str, str | bool | None]:
    """Decrypt legacy PII (or detect un-backfilled plaintext / GDPR Art. 17 tombstones)
    and re-encrypt with target per-company HKDF key + fresh email_hash."""
    if is_gdpr_tombstone(email, notes):
        return {
            "email_enc": None,
            "phone_enc": None,
            "email_hash": None,
            "gdpr_erased": True,
            "was_encrypted": False,
        }

    was_encrypted = False
    plain_email: str | None = None
    plain_phone: str | None = None

    if email:
        if is_pii_encrypted(email):
            was_encrypted = True
            if source_pii_key is None:
                raise CryptoValidationError(
                    "Encountered enc:v1: email ciphertext but SOURCE_PII_ENCRYPTION_MASTER_KEY is unset."
                )
            plain_email = source_pii_key.decrypt_pii_field(email, org_uuid)
            if is_gdpr_tombstone(plain_email, notes):
                return {
                    "email_enc": None,
                    "phone_enc": None,
                    "email_hash": None,
                    "gdpr_erased": True,
                    "was_encrypted": True,
                }
        else:
            plain_email = email

    if phone:
        if is_pii_encrypted(phone):
            was_encrypted = True
            if source_pii_key is None:
                raise CryptoValidationError(
                    "Encountered enc:v1: phone ciphertext but SOURCE_PII_ENCRYPTION_MASTER_KEY is unset."
                )
            plain_phone = source_pii_key.decrypt_pii_field(phone, org_uuid)
        else:
            plain_phone = phone

    return {
        "email_enc": target_pii_key.encrypt_pii_field(plain_email, org_uuid) if plain_email else None,
        "phone_enc": target_pii_key.encrypt_pii_field(plain_phone, org_uuid) if plain_phone else None,
        "email_hash": target_pii_key.email_hash(plain_email, org_uuid) if plain_email else None,
        "gdpr_erased": False,
        "was_encrypted": was_encrypted,
    }


def compute_webhook_secret_hash(target_key: MasterKey, raw_secret: str) -> str:
    return hmac.new(
        target_key._raw,
        WEBHOOK_HASH_DOMAIN + raw_secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_s2s_request(
    secret: str,
    method: str,
    path: str,
    raw_body: bytes = b"",
    timestamp: int | None = None,
) -> dict[str, str]:
    """Sign an HTTP request to Odoo `/polo/internal/v1/*` matching `polo_core/controllers/internal_api.py`."""
    cleaned = (secret or "").strip()
    if len(cleaned) < 32 or cleaned.lower() in FORBIDDEN_WEAK_SECRETS or set(cleaned) == {"0"}:
        raise CryptoValidationError(
            "POLO_S2S_SECRET must be at least 32 non-zero characters and not a weak placeholder."
        )
    ts = int(time.time()) if timestamp is None else int(timestamp)
    payload = f"{ts}.{method.upper()}.{path}.".encode("utf-8") + raw_body
    digest = hmac.new(cleaned.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return {
        "X-Polo-S2S-Timestamp": str(ts),
        "X-Polo-S2S-Signature": f"sha256={digest}",
    }
