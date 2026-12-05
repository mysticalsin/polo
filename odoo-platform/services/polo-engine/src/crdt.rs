//! Real `yrs` (Yjs Rust CRDT) multi-peer update merge & compaction engine.
//!
//! Merges an ordered or concurrent set of Yjs V1 binary updates into a single
//! compacted state update plus state vector, with optional authenticated
//! AES-256-GCM encryption via [`crate::crypto::MasterKey`].
//!
//! Security: encrypted compaction REQUIRES a validated non-zero [`MasterKey`],
//! permanently eliminating the SEC-02 `'0'.repeat(64)` fallback present in the
//! legacy Node.js compaction worker.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use yrs::updates::decoder::Decode;
use yrs::updates::encoder::Encode;
use yrs::{Doc, ReadTxn, StateVector, Transact, Update};

use crate::crypto::{CryptoError, MasterKey};

#[derive(Debug, Error)]
pub enum CrdtError {
    #[error("invalid Yjs binary update at index {index}: {message}")]
    InvalidUpdate { index: usize, message: String },
    #[error("failed to apply Yjs update at index {index}: {message}")]
    ApplyFailed { index: usize, message: String },
    #[error("crypto error during CRDT compaction: {0}")]
    Crypto(#[from] CryptoError),
}

/// Output of merging and compacting a batch of Yjs V1 binary updates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompactedCrdt {
    /// Compacted Yjs V1 binary state update (encrypted if `encrypted == true`).
    pub compacted_update: Vec<u8>,
    /// Encoded Yjs V1 state vector of the merged document.
    pub state_vector: Vec<u8>,
    /// Number of updates processed.
    pub updates_merged: usize,
    /// Total raw input bytes across all updates.
    pub input_bytes: usize,
    /// Size of `compacted_update` in bytes.
    pub compacted_bytes: usize,
    /// Whether `compacted_update` is AES-256-GCM encrypted.
    pub encrypted: bool,
}

/// Merge multiple Yjs V1 binary updates into a single compacted state update
/// and state vector using a real `yrs::Doc`.
pub fn merge_and_compact(updates: Vec<Vec<u8>>) -> Result<CompactedCrdt, CrdtError> {
    merge_and_compact_slice(&updates)
}

/// Borrowed-slice variant of [`merge_and_compact`].
pub fn merge_and_compact_slice(updates: &[Vec<u8>]) -> Result<CompactedCrdt, CrdtError> {
    let input_bytes: usize = updates.iter().map(Vec::len).sum();
    let doc = Doc::new();

    {
        let mut txn = doc.transact_mut();
        for (index, raw) in updates.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            let decoded = Update::decode_v1(raw).map_err(|err| CrdtError::InvalidUpdate {
                index,
                message: err.to_string(),
            })?;
            txn.apply_update(decoded)
                .map_err(|err| CrdtError::ApplyFailed {
                    index,
                    message: err.to_string(),
                })?;
        }
    }

    let txn = doc.transact();
    let compacted_update = txn.encode_state_as_update_v1(&StateVector::default());
    let state_vector = txn.state_vector().encode_v1();
    let compacted_bytes = compacted_update.len();

    Ok(CompactedCrdt {
        compacted_update,
        state_vector,
        updates_merged: updates.len(),
        input_bytes,
        compacted_bytes,
        encrypted: false,
    })
}

/// Decrypt AES-256-GCM encrypted Yjs V1 updates, merge and compact them via
/// `yrs`, and re-encrypt the compacted state snapshot with a fresh CSPRNG IV.
///
/// Requires a validated non-zero [`MasterKey`] (eliminating SEC-02).
pub fn merge_and_compact_encrypted(
    encrypted_updates: Vec<Vec<u8>>,
    master_key: &MasterKey,
    org_id: Option<&str>,
) -> Result<CompactedCrdt, CrdtError> {
    let input_bytes: usize = encrypted_updates.iter().map(Vec::len).sum();
    let mut plaintext_updates = Vec::with_capacity(encrypted_updates.len());

    for raw in &encrypted_updates {
        if raw.is_empty() {
            continue;
        }
        let plain = master_key.decrypt_bytes(raw, org_id)?;
        plaintext_updates.push(plain);
    }

    let mut compacted = merge_and_compact(plaintext_updates)?;
    let encrypted_snapshot = master_key.encrypt_bytes(&compacted.compacted_update, org_id)?;

    compacted.input_bytes = input_bytes;
    compacted.updates_merged = encrypted_updates.len();
    compacted.compacted_bytes = encrypted_snapshot.len();
    compacted.compacted_update = encrypted_snapshot;
    compacted.encrypted = true;
    Ok(compacted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use yrs::{GetString, Map, Options, Text};

    const TEST_KEY_HEX: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn doc_with_client_id(client_id: u64) -> Doc {
        Doc::with_options(Options {
            client_id,
            ..Options::default()
        })
    }

    #[test]
    fn merges_and_compacts_concurrent_multi_peer_edits() {
        // Base doc authored by Peer 1
        let doc_a = doc_with_client_id(101);
        let text_a = doc_a.get_or_insert_text("proposal");
        let meta_a = doc_a.get_or_insert_map("metadata");

        let u0 = {
            let mut txn = doc_a.transact_mut();
            text_a.insert(&mut txn, 0, "Executive Summary: ");
            meta_a.insert(&mut txn, "owner", "Alice");
            txn.encode_update_v1()
        };

        // Peer 2 syncs u0 and edits concurrently offline
        let doc_b = doc_with_client_id(202);
        {
            let mut txn = doc_b.transact_mut();
            txn.apply_update(Update::decode_v1(&u0).unwrap()).unwrap();
        }
        let text_b = doc_b.get_or_insert_text("proposal");
        let meta_b = doc_b.get_or_insert_map("metadata");

        // Peer 1 produces multiple granular updates
        let u1 = {
            let mut txn = doc_a.transact_mut();
            text_a.push(&mut txn, "EU data residency ");
            txn.encode_update_v1()
        };
        let u2 = {
            let mut txn = doc_a.transact_mut();
            text_a.push(&mut txn, "guaranteed under GDPR.");
            meta_a.insert(&mut txn, "status", "REVIEW");
            txn.encode_update_v1()
        };

        // Peer 2 produces concurrent edits
        let u3 = {
            let mut txn = doc_b.transact_mut();
            text_b.push(&mut txn, "[ISO 27001 certified] ");
            meta_b.insert(&mut txn, "reviewer", "Bob");
            txn.encode_update_v1()
        };

        let compacted = merge_and_compact(vec![u0, u1, u2, u3]).unwrap();
        assert_eq!(compacted.updates_merged, 4);
        assert!(!compacted.encrypted);
        assert!(!compacted.compacted_update.is_empty());
        assert!(!compacted.state_vector.is_empty());

        // Hydrate into a fresh Peer 3 doc and verify convergence
        let doc_c = doc_with_client_id(303);
        {
            let mut txn = doc_c.transact_mut();
            txn.apply_update(Update::decode_v1(&compacted.compacted_update).unwrap())
                .unwrap();
        }
        let text_c = doc_c.get_or_insert_text("proposal");
        let meta_c = doc_c.get_or_insert_map("metadata");
        let txn_c = doc_c.transact();
        let merged_text = text_c.get_string(&txn_c);

        assert!(merged_text.starts_with("Executive Summary: "));
        assert!(merged_text.contains("EU data residency guaranteed under GDPR."));
        assert!(merged_text.contains("[ISO 27001 certified]"));
        assert_eq!(
            meta_c.get(&txn_c, "owner").map(|v| v.to_string(&txn_c)),
            Some("Alice".to_string())
        );
        assert_eq!(
            meta_c.get(&txn_c, "reviewer").map(|v| v.to_string(&txn_c)),
            Some("Bob".to_string())
        );
        assert_eq!(
            meta_c.get(&txn_c, "status").map(|v| v.to_string(&txn_c)),
            Some("REVIEW".to_string())
        );

        // State vector decodes cleanly
        let sv = StateVector::decode_v1(&compacted.state_vector).unwrap();
        assert!(sv.get(&101) > 0);
        assert!(sv.get(&202) > 0);
    }

    #[test]
    fn encrypted_compaction_roundtrip_and_wrong_org_rejection() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let doc = doc_with_client_id(1);
        let text = doc.get_or_insert_text("draft");

        let mut enc_updates = Vec::new();
        for piece in ["Part 1. ", "Part 2. ", "Part 3."] {
            let raw = {
                let mut txn = doc.transact_mut();
                text.push(&mut txn, piece);
                txn.encode_update_v1()
            };
            enc_updates.push(key.encrypt_bytes(&raw, Some("org-42")).unwrap());
        }

        let compacted =
            merge_and_compact_encrypted(enc_updates.clone(), &key, Some("org-42")).unwrap();
        assert!(compacted.encrypted);
        assert_eq!(compacted.updates_merged, 3);

        // Decrypt compacted snapshot and verify content
        let plain_snapshot = key
            .decrypt_bytes(&compacted.compacted_update, Some("org-42"))
            .unwrap();
        let restored = Doc::new();
        {
            let mut txn = restored.transact_mut();
            txn.apply_update(Update::decode_v1(&plain_snapshot).unwrap())
                .unwrap();
        }
        let restored_text = restored.get_or_insert_text("draft");
        assert_eq!(
            restored_text.get_string(&restored.transact()),
            "Part 1. Part 2. Part 3."
        );

        // Wrong org must fail decryption
        let wrong_org = merge_and_compact_encrypted(enc_updates, &key, Some("org-99"));
        assert!(matches!(
            wrong_org,
            Err(CrdtError::Crypto(CryptoError::DecryptionFailed))
        ));
    }

    #[test]
    fn rejects_corrupt_yjs_update() {
        let err = merge_and_compact(vec![vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF]]).unwrap_err();
        assert!(matches!(err, CrdtError::InvalidUpdate { index: 0, .. }));
    }
}
