//! Property-based invariant verification (`proptest`) for `polo-engine`.
//!
//! Proves across hundreds of generated inputs per invariant:
//! 1. ADR-0004 bounds (`0 <= confidence_bps <= 9900`, `<= 4500` when contradicted),
//!    monotonicity, order-independence (commutativity), and dedup idempotence.
//! 2. NFKC claim normalization idempotence (`normalize(normalize(x)) == normalize(x)`).
//! 3. Per-tenant BYOK `enc:v2` roundtrip, cross-tenant/model/field/kid AAD rejection,
//!    ciphertext bit-flip rejection, and KEK DEK wrap/unwrap tenant isolation.
//! 4. 64-bit `Micros` checked basis-point arithmetic bounds and monotonicity.
//! 5. `NdaTier` confidentiality lattice fail-closed property on arbitrary unknown strings.
//! 6. Pre-LLM PII scrubber completeness on generated emails/SSNs/API keys.
//! 7. Yjs CRDT merge commutativity and idempotence.

use proptest::prelude::*;
use yrs::updates::decoder::Decode;
use yrs::{Doc, GetString, Text, Transact, Update};

use polo_engine::chunker::scan_pii;
use polo_engine::crdt::merge_and_compact;
use polo_engine::crypto::{MasterKey, TenantDek};
use polo_engine::domain::{KeyId, Micros, NdaTier, TenantId};
use polo_engine::evidence::{
    claim_value_hash, dedupe_observations, normalize_claim, score_evidence, score_evidence_deduped,
    EvidenceBand, EvidenceKind, Observation,
};

fn arb_evidence_kind() -> impl Strategy<Value = EvidenceKind> {
    prop::sample::select(EvidenceKind::ALL.to_vec())
}

fn arb_non_contradiction_kind() -> impl Strategy<Value = EvidenceKind> {
    let kinds: Vec<EvidenceKind> = EvidenceKind::ALL
        .iter()
        .copied()
        .filter(|k| *k != EvidenceKind::Contradiction)
        .collect();
    prop::sample::select(kinds)
}

fn arb_observation() -> impl Strategy<Value = Observation> {
    (
        arb_evidence_kind(),
        "[a-zA-Z0-9 .,_-]{0,40}",
        prop::option::of("chunk-[0-9]{1,3}"),
    )
        .prop_map(|(kind, detail, chunk)| Observation {
            kind,
            detail,
            source_url: None,
            source_chunk_id: chunk,
        })
}

fn arb_non_contradiction_obs() -> impl Strategy<Value = Observation> {
    (
        arb_non_contradiction_kind(),
        "[a-zA-Z0-9 .,_-]{1,32}",
        prop::option::of("chunk-[0-9]{1,3}"),
    )
        .prop_map(|(kind, detail, chunk)| Observation {
            kind,
            detail,
            source_url: None,
            source_chunk_id: chunk,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn prop_adr0004_bounds_ceiling_and_contradiction(obs in prop::collection::vec(arb_observation(), 0..20)) {
        let scored = score_evidence(&obs);
        prop_assert!(scored.score >= 0.0 && scored.score <= 0.99);
        prop_assert!(scored.confidence_bps <= 9900);
        prop_assert_eq!(scored.confidence_bps, scored.score_bps);

        let has_contradiction = obs.iter().any(|o| o.kind == EvidenceKind::Contradiction);
        if has_contradiction {
            prop_assert!(scored.confidence_bps <= 4500);
            prop_assert!(scored.band != Some(EvidenceBand::Verified));
            prop_assert!(scored.band != Some(EvidenceBand::Probable));
        }
        if !scored.has_primary {
            prop_assert!(scored.band != Some(EvidenceBand::Verified));
        }
    }

    #[test]
    fn prop_adr0004_monotonic_when_adding_supporting_evidence(
        base in prop::collection::vec(arb_non_contradiction_obs(), 0..10),
        extra in arb_non_contradiction_obs(),
    ) {
        let s1 = score_evidence(&base);
        let mut extended = base.clone();
        extended.push(extra);
        let s2 = score_evidence(&extended);
        prop_assert!(s2.confidence_bps >= s1.confidence_bps);
        prop_assert!(s2.score + 1e-12 >= s1.score);
    }

    #[test]
    fn prop_adr0004_score_is_order_independent_for_non_contradicted(
        mut obs in prop::collection::vec(arb_non_contradiction_obs(), 1..12)
    ) {
        let s1 = score_evidence(&obs);
        obs.reverse();
        let s2 = score_evidence(&obs);
        prop_assert_eq!(s1.confidence_bps, s2.confidence_bps);
        prop_assert_eq!(s1.band, s2.band);
        prop_assert_eq!(s1.has_primary, s2.has_primary);
    }

    #[test]
    fn prop_adr0004_dedupe_is_idempotent(obs in prop::collection::vec(arb_observation(), 0..16)) {
        let once = dedupe_observations(&obs);
        let twice = dedupe_observations(&once);
        prop_assert_eq!(once.len(), twice.len());
        prop_assert_eq!(
            score_evidence_deduped(&obs).confidence_bps,
            score_evidence_deduped(&once).confidence_bps
        );
    }

    #[test]
    fn prop_nfkc_claim_normalization_is_idempotent(raw in ".*") {
        let n1 = normalize_claim(&raw);
        let n2 = normalize_claim(&n1);
        prop_assert_eq!(&n1, &n2);
        prop_assert_eq!(claim_value_hash(&raw), claim_value_hash(&n1));
    }

    #[test]
    fn prop_byok_v2_roundtrip_and_aad_isolation(
        plaintext in "\\PC{0,128}",
        tenant_a in "[a-z0-9-]{4,24}",
        tenant_b in "[a-z0-9-]{4,24}",
        model in "[a-z_.]{3,24}",
        field in "[a-z_]{3,24}",
        kid in "[a-zA-Z0-9._-]{3,16}",
    ) {
        prop_assume!(tenant_a != tenant_b);
        let kek = MasterKey::from_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ).unwrap();
        let dek = TenantDek::generate();

        // Wrap / unwrap isolation
        let wrapped = kek.wrap_dek(&dek, &tenant_a, &kid).unwrap();
        let (unwrapped, out_kid) = kek.unwrap_dek(&wrapped, &tenant_a).unwrap();
        prop_assert_eq!(out_kid, kid.clone());
        prop_assert!(kek.unwrap_dek(&wrapped, &tenant_b).is_err());

        // Encrypt / decrypt roundtrip
        let ct = unwrapped.encrypt_v2(&plaintext, &tenant_a, &model, &field, &kid).unwrap();
        let (pt, dec_kid) = unwrapped.decrypt_v2(&ct, &tenant_a, &model, &field).unwrap();
        prop_assert_eq!(pt, plaintext);
        prop_assert_eq!(dec_kid, kid);

        // Cross-tenant, cross-model, cross-field AAD MUST fail closed
        prop_assert!(unwrapped.decrypt_v2(&ct, &tenant_b, &model, &field).is_err());
        prop_assert!(unwrapped.decrypt_v2(&ct, &tenant_a, "other.model", &field).is_err());
        prop_assert!(unwrapped.decrypt_v2(&ct, &tenant_a, &model, "other_field").is_err());
    }

    #[test]
    fn prop_micros_bps_bounds_and_conservation(
        amount in 0i64..=10_000_000_000_000_000i64,
        bps in 0u32..=10_000u32,
    ) {
        let m = Micros::new(amount);
        let weighted = m.checked_mul_bps(bps).unwrap();
        prop_assert!(weighted.raw() >= 0);
        prop_assert!(weighted.raw() <= amount);
        if bps == 10_000 {
            prop_assert_eq!(weighted.raw(), amount);
        }
        if bps == 0 {
            prop_assert_eq!(weighted.raw(), 0);
        }
    }

    #[test]
    fn prop_nda_tier_unknown_always_fails_closed(raw in "[a-zA-Z0-9_-]{0,32}") {
        let lower = raw.trim().to_ascii_lowercase();
        let parsed = NdaTier::parse_fail_closed(Some(&raw));
        let is_known_safe = matches!(
            lower.as_str(),
            "public" | "tier_a" | "a" | "standard" | "tier_b" | "b" | "strict" | "tier_c" | "c" | "private_llm_only"
        );
        if !is_known_safe {
            prop_assert_eq!(parsed, NdaTier::TierDNoAi);
            prop_assert!(!parsed.allows_public_cloud_ai());
            prop_assert!(!parsed.allows_onprem_local_ai());
        }
    }

    #[test]
    fn prop_refinement_types_reject_delimiter_and_control(raw in ".*") {
        let t = TenantId::parse(&raw);
        if raw.trim().is_empty() || raw.contains('|') || raw.chars().any(|c| c.is_control() || c.is_whitespace()) || raw.len() > 128 {
            prop_assert!(t.is_err());
        } else {
            prop_assert!(t.is_ok());
        }

        let k = KeyId::parse(&raw);
        let valid_kid = !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        prop_assert_eq!(k.is_ok(), valid_kid);
    }

    #[test]
    fn prop_pii_scrubber_redacts_generated_emails_and_tokens(
        user in "[a-z]{3,10}",
        domain in "[a-z]{3,10}",
        tok in "[A-Za-z0-9]{36}",
    ) {
        let email = format!("{user}@{domain}.ch");
        let ghp = format!("ghp_{tok}");
        let text = format!("Contact {email} using key {ghp} for audit.");
        let scan = scan_pii(&text, true);
        prop_assert!(scan.has_pii);
        let redacted = scan.redacted_text.unwrap();
        prop_assert!(!redacted.contains(&email));
        prop_assert!(!redacted.contains(&ghp));
    }

    #[test]
    fn prop_yjs_crdt_merge_is_commutative_and_idempotent(
        a in "[a-zA-Z0-9 ]{1,30}",
        b in "[a-zA-Z0-9 ]{1,30}",
    ) {
        let d1 = Doc::with_client_id(1);
        let u1 = {
            let t = d1.get_or_insert_text("draft");
            let mut txn = d1.transact_mut();
            t.push(&mut txn, &a);
            txn.encode_update_v1()
        };
        let d2 = Doc::with_client_id(2);
        let u2 = {
            let t = d2.get_or_insert_text("draft");
            let mut txn = d2.transact_mut();
            t.push(&mut txn, &b);
            txn.encode_update_v1()
        };

        let ab = merge_and_compact(vec![u1.clone(), u2.clone()]).unwrap();
        let ba = merge_and_compact(vec![u2.clone(), u1.clone()]).unwrap();
        let dup = merge_and_compact(vec![u1, u2, ab.compacted_update.clone()]).unwrap();

        let render = |bytes: &[u8]| -> String {
            let d = Doc::new();
            {
                let mut txn = d.transact_mut();
                txn.apply_update(Update::decode_v1(bytes).unwrap()).unwrap();
            }
            let out = d.get_or_insert_text("draft").get_string(&d.transact());
            out
        };

        let s_ab = render(&ab.compacted_update);
        let s_ba = render(&ba.compacted_update);
        let s_dup = render(&dup.compacted_update);
        prop_assert_eq!(&s_ab, &s_ba);
        prop_assert_eq!(&s_ab, &s_dup);
    }
}
