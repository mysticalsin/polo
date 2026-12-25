//! Exact ADR-0004 Noisy-OR `BidFact` evidence scorer & claim normalization.
//!
//! Ported verbatim from `apps/worker/src/agent/evidence.ts` and
//! `apps/worker/src/agent/facts.ts`.
//!
//! Laws enforced (ADR-0004):
//! 1. Constants (`CEILING = 0.99`, `CONTRADICTED = 0.45`, `BAND_FLOOR = {0.85, 0.55, 0.30}`)
//!    are pinned verbatim and covered by unit tests.
//! 2. The 9 bid evidence kinds, their weights, `primary` flags, and rationale labels
//!    match `apps/worker/src/agent/evidence.ts` verbatim.
//! 3. `Observation` carries NO numeric confidence/score/weight field at the type level
//!    (ADR-0004 Decision 5: tools report what they OBSERVED; the ledger prices it).
//! 4. Claim normalization follows ADR-0004 Decision 3 in exact order:
//!    Unicode NFKC -> lowercase ('en') -> replace `\p{P}` & `\p{S}` with space ->
//!    collapse whitespace to U+0020 & trim -> SHA-256 lowercase hex (64 chars).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_general_category::{get_general_category, GeneralCategory};
use unicode_normalization::UnicodeNormalization;

/// Nothing is ever certain. `min(0.99, ...)` means no stack of evidence reaches
/// 1.0 — deliberate epistemics, not a rounding guard.
pub const CEILING: f64 = 0.99;

/// Contradiction HOLDS, it never averages. 0.45 sits below PROBABLE's 0.55
/// floor, so an RFP base document disagreeing with its amendment surfaces as a
/// held answer rather than a confident middle number that is wrong under both.
pub const CONTRADICTED: f64 = 0.45;

/// Band threshold floors pinned verbatim by ADR-0004.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BandFloor {
    pub verified: f64,
    pub probable: f64,
    pub possible: f64,
}

pub const BAND_FLOOR: BandFloor = BandFloor {
    verified: 0.85,
    probable: 0.55,
    possible: 0.30,
};

/// Minimum quote length for citation re-verification (`facts.ts:MIN_QUOTE_CHARS`).
pub const MIN_QUOTE_CHARS: usize = 12;

/// The nine ADR-0004 Decision 2 bid evidence kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceKind {
    #[serde(rename = "rfp.stated-in-document")]
    RfpStatedInDocument,
    #[serde(rename = "library.delivered-project")]
    LibraryDeliveredProject,
    #[serde(rename = "crm.client-correspondence")]
    CrmClientCorrespondence,
    #[serde(rename = "proposal.prior-submission")]
    ProposalPriorSubmission,
    #[serde(rename = "compliance.certificate-on-file")]
    ComplianceCertificateOnFile,
    #[serde(rename = "web.cited-claim")]
    WebCitedClaim,
    #[serde(rename = "competitor.insight")]
    CompetitorInsight,
    #[serde(rename = "similar-requirement-only")]
    SimilarRequirementOnly,
    #[serde(rename = "contradiction")]
    Contradiction,
}

/// Static pricing table entry for an [`EvidenceKind`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Weighting {
    pub weight: f64,
    /// Primary sources can carry a claim alone; VERIFIED requires at least one.
    pub primary: bool,
    /// Clause fragment used to build the rationale a bid manager reads.
    pub label: &'static str,
}

impl EvidenceKind {
    /// All nine ADR-0004 evidence kinds in canonical declaration order.
    pub const ALL: [EvidenceKind; 9] = [
        EvidenceKind::RfpStatedInDocument,
        EvidenceKind::LibraryDeliveredProject,
        EvidenceKind::CrmClientCorrespondence,
        EvidenceKind::ProposalPriorSubmission,
        EvidenceKind::ComplianceCertificateOnFile,
        EvidenceKind::WebCitedClaim,
        EvidenceKind::CompetitorInsight,
        EvidenceKind::SimilarRequirementOnly,
        EvidenceKind::Contradiction,
    ];

    /// Exact wire string key for this kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceKind::RfpStatedInDocument => "rfp.stated-in-document",
            EvidenceKind::LibraryDeliveredProject => "library.delivered-project",
            EvidenceKind::CrmClientCorrespondence => "crm.client-correspondence",
            EvidenceKind::ProposalPriorSubmission => "proposal.prior-submission",
            EvidenceKind::ComplianceCertificateOnFile => "compliance.certificate-on-file",
            EvidenceKind::WebCitedClaim => "web.cited-claim",
            EvidenceKind::CompetitorInsight => "competitor.insight",
            EvidenceKind::SimilarRequirementOnly => "similar-requirement-only",
            EvidenceKind::Contradiction => "contradiction",
        }
    }

    /// Exact ADR-0004 Decision 2 weighting, `primary` flag, and rationale label.
    pub const fn weighting(self) -> Weighting {
        match self {
            EvidenceKind::RfpStatedInDocument => Weighting {
                weight: 0.95,
                primary: true,
                label: "the RFP itself states it at a citable page",
            },
            EvidenceKind::LibraryDeliveredProject => Weighting {
                weight: 0.85,
                primary: true,
                label: "a delivered project in our reference library satisfies it",
            },
            EvidenceKind::CrmClientCorrespondence => Weighting {
                weight: 0.85,
                primary: true,
                label: "correspondence with this client on file states it",
            },
            EvidenceKind::ProposalPriorSubmission => Weighting {
                weight: 0.8,
                primary: true,
                label: "we answered this requirement in a prior submitted proposal",
            },
            EvidenceKind::ComplianceCertificateOnFile => Weighting {
                weight: 0.8,
                primary: true,
                label: "a certificate or attestation on file covers it",
            },
            EvidenceKind::WebCitedClaim => Weighting {
                weight: 0.4,
                primary: false,
                label: "a cited public source states it",
            },
            EvidenceKind::CompetitorInsight => Weighting {
                weight: 0.35,
                primary: false,
                label: "competitor and market intelligence implies it",
            },
            EvidenceKind::SimilarRequirementOnly => Weighting {
                weight: 0.2,
                primary: false,
                label: "a similar requirement was answered, but the obligation differs",
            },
            EvidenceKind::Contradiction => Weighting {
                weight: 0.0,
                primary: false,
                label: "another source disagrees",
            },
        }
    }
}

/// What a tool hands the ledger (ADR-0004 Decision 5).
///
/// Deliberately carries NO `score`, `confidence`, `confidence_bps`, `weight`,
/// `band`, or `certainty` field. Any caller-supplied extra field in JSON is
/// strictly rejected at deserialization (`deny_unknown_fields`) so illegal
/// confidence-smuggling states are unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Observation {
    pub kind: EvidenceKind,
    pub detail: String,
    #[serde(default, alias = "source_url", skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(
        default,
        alias = "source_chunk_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_chunk_id: Option<String>,
}

/// Mirrors `BidFact.band`: below POSSIBLE (`None`) the fact is refused, not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum EvidenceBand {
    Verified,
    Probable,
    Possible,
}

impl EvidenceBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceBand::Verified => "VERIFIED",
            EvidenceBand::Probable => "PROBABLE",
            EvidenceBand::Possible => "POSSIBLE",
        }
    }
}

/// Result of scoring an evidence observation list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scored {
    pub score: f64,
    pub confidence_bps: u32,
    pub score_bps: u32,
    pub band: Option<EvidenceBand>,
    pub has_primary: bool,
    pub evidence_kinds: Vec<EvidenceKind>,
    pub rationale: String,
}

/// Score a list of observations using ADR-0004 noisy-OR combination.
pub fn score_evidence(evidence: &[Observation]) -> Scored {
    if evidence.is_empty() {
        return Scored {
            score: 0.0,
            confidence_bps: 0,
            score_bps: 0,
            band: None,
            has_primary: false,
            evidence_kinds: Vec::new(),
            rationale: "No evidence.".to_string(),
        };
    }

    let contradicted = evidence
        .iter()
        .any(|item| item.kind == EvidenceKind::Contradiction);
    let has_primary = evidence.iter().any(|item| item.kind.weighting().primary);

    // Noisy-OR: independent sources each remove a share of the remaining doubt.
    let combined = evidence
        .iter()
        .fold(1.0_f64, |remaining, item| remaining * (1.0 - item.kind.weighting().weight));

    let mut score = (1.0 - combined).min(CEILING);
    if contradicted {
        score = score.min(CONTRADICTED);
    }

    let bps = to_confidence_bps(score);
    let mut evidence_kinds = Vec::with_capacity(evidence.len());
    for item in evidence {
        if !evidence_kinds.contains(&item.kind) {
            evidence_kinds.push(item.kind);
        }
    }

    Scored {
        score,
        confidence_bps: bps,
        score_bps: bps,
        band: band_for(score, has_primary),
        has_primary,
        evidence_kinds,
        rationale: rationale_for(evidence, contradicted, has_primary),
    }
}

/// Canonical ADR-0004 scorer with observation deduplication matching `adr0004_scorer.py`.
pub fn score_evidence_deduped(evidence: &[Observation]) -> Scored {
    let deduped = dedupe_observations(evidence);
    score_evidence(&deduped)
}

/// Map `(score, has_primary)` to an [`EvidenceBand`].
///
/// VERIFIED requires BOTH `score >= 0.85` AND `has_primary == true`.
/// A pile of public pages clearing 0.85 arithmetically is still not a primary source.
pub fn band_for(score: f64, has_primary: bool) -> Option<EvidenceBand> {
    if score >= BAND_FLOOR.verified && has_primary {
        return Some(EvidenceBand::Verified);
    }
    if score >= BAND_FLOOR.probable {
        return Some(EvidenceBand::Probable);
    }
    if score >= BAND_FLOOR.possible {
        return Some(EvidenceBand::Possible);
    }
    None
}

/// Convert a `[0.0, 0.99]` score to integer basis points (`0..=9900`) using exact
/// half-up rounding (`floor(x + 0.5)`) matching JS `Math.round` and Python `math.floor`.
pub fn to_confidence_bps(score: f64) -> u32 {
    if !score.is_finite() || score <= 0.0 {
        return 0;
    }
    ((score * 10_000.0) + 0.5).floor() as u32
}

/// Deduplicate observations by `(kind, source_chunk_id ?? source_url ?? "")`
/// matching `apps/worker/src/agent/facts.ts:dedupeObservations`.
pub fn dedupe_observations(evidence: &[Observation]) -> Vec<Observation> {
    let mut seen: HashSet<(&'static str, &str)> = HashSet::with_capacity(evidence.len());
    let mut kept = Vec::with_capacity(evidence.len());
    for item in evidence {
        let anchor = item
            .source_chunk_id
            .as_deref()
            .or(item.source_url.as_deref())
            .unwrap_or("");
        if seen.insert((item.kind.as_str(), anchor)) {
            kept.push(item.clone());
        }
    }
    kept
}

fn rationale_for(evidence: &[Observation], contradicted: bool, has_primary: bool) -> String {
    if contradicted {
        let detail = evidence
            .iter()
            .find(|item| item.kind == EvidenceKind::Contradiction)
            .map(|item| item.detail.as_str())
            .unwrap_or("sources disagree");
        return format!("Held: {detail}.");
    }

    let reasons: Vec<&'static str> = evidence
        .iter()
        .filter(|item| item.kind != EvidenceKind::Contradiction)
        .map(|item| item.kind.weighting().label)
        .collect();

    if reasons.is_empty() {
        return "No supporting evidence.".to_string();
    }

    let list = join_words(&reasons);
    let cap = capitalise(&list);
    if has_primary {
        cap
    } else {
        format!("{cap} \u{2014} but nothing on file states this requirement directly.")
    }
}

fn join_words(words: &[&str]) -> String {
    match words.len() {
        0 => String::new(),
        1 => words[0].to_string(),
        n => format!("{} and {}", words[..n - 1].join(", "), words[n - 1]),
    }
}

fn capitalise(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(value.len());
            for upper in first.to_uppercase() {
                out.push(upper);
            }
            out.push_str(chars.as_str());
            out
        }
    }
}

#[inline]
fn is_js_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

#[inline]
fn is_punct_or_symbol(ch: char) -> bool {
    matches!(
        get_general_category(ch),
        GeneralCategory::ConnectorPunctuation
            | GeneralCategory::DashPunctuation
            | GeneralCategory::ClosePunctuation
            | GeneralCategory::FinalPunctuation
            | GeneralCategory::InitialPunctuation
            | GeneralCategory::OtherPunctuation
            | GeneralCategory::OpenPunctuation
            | GeneralCategory::CurrencySymbol
            | GeneralCategory::ModifierSymbol
            | GeneralCategory::MathSymbol
            | GeneralCategory::OtherSymbol
    )
}

/// Normalize a claim string per ADR-0004 Decision 3 in exact order:
/// 1. Unicode NFKC
/// 2. Lowercase (locale-fixed `'en'` / unconditional Unicode default lowercase)
/// 3. Replace Unicode Punctuation (`\p{P}`) and Symbol (`\p{S}`) with a single space
/// 4. Collapse all whitespace runs to a single U+0020 and trim.
pub fn normalize_claim(value: &str) -> String {
    if value.is_ascii() {
        return normalize_claim_ascii(value);
    }
    normalize_claim_unicode(value)
}

#[inline]
fn normalize_claim_ascii(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut pending_space = false;

    for &b in value.as_bytes() {
        if b.is_ascii_punctuation() || b.is_ascii_whitespace() || b == 0x0B {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(b' ');
                pending_space = false;
            }
            out.push(b.to_ascii_lowercase());
        }
    }

    // SAFETY: input is pure ASCII and we only push ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

fn normalize_claim_unicode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;

    for ch in value.nfkc() {
        for lower in ch.to_lowercase() {
            if is_punct_or_symbol(lower) || is_js_whitespace(lower) {
                if !out.is_empty() {
                    pending_space = true;
                }
            } else {
                if pending_space {
                    out.push(' ');
                    pending_space = false;
                }
                out.push(lower);
            }
        }
    }

    out
}

/// Compute `BidFact.valueHash`: lowercase 64-char hex SHA-256 of `normalize_claim(value)`.
pub fn claim_value_hash(value: &str) -> String {
    let normalized = normalize_claim(value);
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(digest)
}

/// Normalize quote text for citation verification matching `facts.ts:normalizeQuoteText`.
pub fn normalize_quote_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;

    for ch in value.nfkc() {
        let mapped = match ch {
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{2032}' => '\'',
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' | '\u{2033}' => '"',
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            other => other,
        };
        if is_js_whitespace(mapped) {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            for lower in mapped.to_lowercase() {
                out.push(lower);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(kind: EvidenceKind) -> Observation {
        Observation {
            kind,
            detail: format!("observed {}", kind.as_str()),
            source_url: None,
            source_chunk_id: None,
        }
    }

    fn obs_detail(kind: EvidenceKind, detail: &str) -> Observation {
        Observation {
            kind,
            detail: detail.to_string(),
            source_url: None,
            source_chunk_id: None,
        }
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-10,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn pins_adr_0004_constants_verbatim() {
        assert_eq!(CEILING, 0.99);
        assert_eq!(CONTRADICTED, 0.45);
        assert_eq!(BAND_FLOOR.verified, 0.85);
        assert_eq!(BAND_FLOOR.probable, 0.55);
        assert_eq!(BAND_FLOOR.possible, 0.30);
    }

    #[test]
    fn pins_all_nine_evidence_kinds_weights_and_primary_flags() {
        let expected: [(&str, f64, bool); 9] = [
            ("rfp.stated-in-document", 0.95, true),
            ("library.delivered-project", 0.85, true),
            ("crm.client-correspondence", 0.85, true),
            ("proposal.prior-submission", 0.80, true),
            ("compliance.certificate-on-file", 0.80, true),
            ("web.cited-claim", 0.40, false),
            ("competitor.insight", 0.35, false),
            ("similar-requirement-only", 0.20, false),
            ("contradiction", 0.0, false),
        ];

        assert_eq!(EvidenceKind::ALL.len(), 9);
        for (kind, (key, weight, primary)) in EvidenceKind::ALL.iter().zip(expected.iter()) {
            assert_eq!(kind.as_str(), *key);
            let w = kind.weighting();
            assert_eq!(w.weight, *weight);
            assert_eq!(w.primary, *primary);
            let serialized = serde_json::to_string(kind).unwrap();
            assert_eq!(serialized, format!("\"{key}\""));
            let parsed: EvidenceKind = serde_json::from_str(&serialized).unwrap();
            assert_eq!(parsed, *kind);
        }
    }

    #[test]
    fn pins_every_row_of_adr_0004_computed_table() {
        struct Row {
            kinds: &'static [EvidenceKind],
            score: f64,
            primary: bool,
            band: Option<EvidenceBand>,
        }

        let rows = [
            Row {
                kinds: &[EvidenceKind::RfpStatedInDocument],
                score: 0.95,
                primary: true,
                band: Some(EvidenceBand::Verified),
            },
            Row {
                kinds: &[EvidenceKind::LibraryDeliveredProject],
                score: 0.85,
                primary: true,
                band: Some(EvidenceBand::Verified),
            },
            Row {
                kinds: &[EvidenceKind::ProposalPriorSubmission],
                score: 0.80,
                primary: true,
                band: Some(EvidenceBand::Probable),
            },
            Row {
                kinds: &[
                    EvidenceKind::ProposalPriorSubmission,
                    EvidenceKind::ComplianceCertificateOnFile,
                ],
                score: 0.96,
                primary: true,
                band: Some(EvidenceBand::Verified),
            },
            Row {
                kinds: &[
                    EvidenceKind::RfpStatedInDocument,
                    EvidenceKind::LibraryDeliveredProject,
                    EvidenceKind::CrmClientCorrespondence,
                ],
                score: 0.99,
                primary: true,
                band: Some(EvidenceBand::Verified),
            },
            Row {
                kinds: &[
                    EvidenceKind::WebCitedClaim,
                    EvidenceKind::WebCitedClaim,
                    EvidenceKind::WebCitedClaim,
                ],
                score: 0.784,
                primary: false,
                band: Some(EvidenceBand::Probable),
            },
            Row {
                kinds: &[EvidenceKind::WebCitedClaim, EvidenceKind::CompetitorInsight],
                score: 0.61,
                primary: false,
                band: Some(EvidenceBand::Probable),
            },
            Row {
                kinds: &[
                    EvidenceKind::SimilarRequirementOnly,
                    EvidenceKind::SimilarRequirementOnly,
                ],
                score: 0.36,
                primary: false,
                band: Some(EvidenceBand::Possible),
            },
            Row {
                kinds: &[EvidenceKind::SimilarRequirementOnly],
                score: 0.20,
                primary: false,
                band: None,
            },
            Row {
                kinds: &[EvidenceKind::RfpStatedInDocument, EvidenceKind::Contradiction],
                score: 0.45,
                primary: true,
                band: Some(EvidenceBand::Possible),
            },
        ];

        for row in rows {
            let input: Vec<Observation> = row.kinds.iter().map(|&k| obs(k)).collect();
            let scored = score_evidence(&input);
            assert_close(scored.score, row.score);
            assert_eq!(scored.has_primary, row.primary);
            assert_eq!(scored.band, row.band);
        }
    }

    #[test]
    fn empty_evidence_short_circuits() {
        let scored = score_evidence(&[]);
        assert_eq!(scored.score, 0.0);
        assert_eq!(scored.confidence_bps, 0);
        assert_eq!(scored.band, None);
        assert!(!scored.has_primary);
        assert_eq!(scored.rationale, "No evidence.");
    }

    #[test]
    fn ceiling_caps_all_primaries_at_0_99() {
        let all_primaries: Vec<Observation> = EvidenceKind::ALL
            .iter()
            .filter(|k| k.weighting().primary)
            .map(|&k| obs(k))
            .collect();
        let scored = score_evidence(&all_primaries);
        assert_eq!(scored.score, CEILING);
        assert_eq!(scored.confidence_bps, 9_900);
        assert_eq!(scored.band, Some(EvidenceBand::Verified));
    }

    #[test]
    fn has_primary_gate_blocks_verified_without_primary() {
        let four_web = vec![obs(EvidenceKind::WebCitedClaim); 4];
        let scored = score_evidence(&four_web);
        assert_close(scored.score, 0.8704);
        assert!(scored.score >= BAND_FLOOR.verified);
        assert!(!scored.has_primary);
        assert_eq!(scored.band, Some(EvidenceBand::Probable));
        assert_eq!(band_for(0.99, false), Some(EvidenceBand::Probable));
        assert_eq!(band_for(0.99, true), Some(EvidenceBand::Verified));
    }

    #[test]
    fn contradiction_clamps_never_raises_and_explains_clash() {
        let held = score_evidence(&[
            obs_detail(
                EvidenceKind::RfpStatedInDocument,
                "RFP §4.2 requires EU-only hosting",
            ),
            obs_detail(
                EvidenceKind::Contradiction,
                "amendment 2 permits US processing",
            ),
        ]);
        assert_eq!(held.score, 0.45);
        assert_eq!(held.confidence_bps, 4_500);
        assert_eq!(held.band, Some(EvidenceBand::Possible));
        assert!(held.has_primary);
        assert_eq!(held.rationale, "Held: amendment 2 permits US processing.");

        // Minimum, not assignment: weak 0.20 + contradiction stays 0.20 -> None.
        let weak = score_evidence(&[
            obs(EvidenceKind::SimilarRequirementOnly),
            obs(EvidenceKind::Contradiction),
        ]);
        assert_close(weak.score, 0.20);
        assert_eq!(weak.band, None);

        // Empty detail passed through verbatim like JS `??`.
        let empty_detail = score_evidence(&[obs_detail(EvidenceKind::Contradiction, "")]);
        assert_eq!(empty_detail.rationale, "Held: .");
    }

    #[test]
    fn rationale_matches_evidence_ts_verbatim() {
        let two = score_evidence(&[
            obs(EvidenceKind::RfpStatedInDocument),
            obs(EvidenceKind::ComplianceCertificateOnFile),
        ]);
        assert_eq!(
            two.rationale,
            "The RFP itself states it at a citable page and a certificate or attestation on file covers it"
        );

        let three = score_evidence(&[
            obs(EvidenceKind::RfpStatedInDocument),
            obs(EvidenceKind::LibraryDeliveredProject),
            obs(EvidenceKind::CrmClientCorrespondence),
        ]);
        assert_eq!(
            three.rationale,
            "The RFP itself states it at a citable page, a delivered project in our reference library satisfies it and correspondence with this client on file states it"
        );

        let non_primary = score_evidence(&[
            obs(EvidenceKind::WebCitedClaim),
            obs(EvidenceKind::CompetitorInsight),
        ]);
        assert_eq!(
            non_primary.rationale,
            "A cited public source states it and competitor and market intelligence implies it \u{2014} but nothing on file states this requirement directly."
        );
    }

    #[test]
    fn smuggled_confidence_in_json_is_rejected() {
        let payload = r#"{
            "kind": "similar-requirement-only",
            "detail": "we are extremely confident",
            "score": 0.99,
            "confidence": 0.99,
            "confidenceBps": 9900
        }"#;
        let parsed: Result<Observation, _> = serde_json::from_str(payload);
        assert!(
            parsed.is_err(),
            "ADR-0004 Decision 5: smuggled confidence/score fields MUST be rejected"
        );
    }

    #[test]
    fn band_floors_exact_boundaries() {
        assert_eq!(band_for(0.85, true), Some(EvidenceBand::Verified));
        assert_eq!(band_for(0.8499999, true), Some(EvidenceBand::Probable));
        assert_eq!(band_for(0.55, false), Some(EvidenceBand::Probable));
        assert_eq!(band_for(0.5499999, false), Some(EvidenceBand::Possible));
        assert_eq!(band_for(0.30, false), Some(EvidenceBand::Possible));
        assert_eq!(band_for(0.2999999, false), None);
        assert_eq!(band_for(0.0, false), None);
    }

    #[test]
    fn claim_normalization_and_value_hash_match_adr_0004() {
        let canonical = "We process data in the EU.";
        let canonical_hash = claim_value_hash(canonical);
        assert_eq!(canonical_hash.len(), 64);
        assert!(canonical_hash
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f')));

        let variants = [
            "we process data in the eu.",
            "We  process\ndata   in the EU.",
            "We\u{00A0}process\u{00A0}data\u{00A0}in the EU.",
            "We process data in the \u{FF25}\u{FF35}.", // fullwidth EU
            "We \u{201C}process\u{201D} data in the EU!",
        ];
        for variant in variants {
            assert_eq!(
                claim_value_hash(variant),
                canonical_hash,
                "variant failed: {variant:?}"
            );
        }

        assert_eq!(normalize_claim("EU/EEA"), "eu eea");
        assert_eq!(claim_value_hash("EU/EEA"), claim_value_hash("EU EEA"));
        assert_eq!(normalize_claim("co-operate"), "co operate");
        assert_ne!(
            claim_value_hash("co-operate"),
            claim_value_hash("cooperate")
        );
        // Symbols replaced with spaces: ≥ 99.5% == 99.5%
        assert_eq!(normalize_claim("≥ 99.5%"), "99 5");
        assert_eq!(claim_value_hash("≥ 99.5%"), claim_value_hash("99.5%"));
    }

    #[test]
    fn dedupe_observations_matches_facts_ts() {
        let list = vec![
            Observation {
                kind: EvidenceKind::RfpStatedInDocument,
                detail: "first".into(),
                source_url: None,
                source_chunk_id: Some("chunk-1".into()),
            },
            Observation {
                kind: EvidenceKind::RfpStatedInDocument,
                detail: "duplicate".into(),
                source_url: None,
                source_chunk_id: Some("chunk-1".into()),
            },
            Observation {
                kind: EvidenceKind::RfpStatedInDocument,
                detail: "second chunk".into(),
                source_url: None,
                source_chunk_id: Some("chunk-2".into()),
            },
        ];
        let deduped = dedupe_observations(&list);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].detail, "first");
        assert_eq!(deduped[1].detail, "second chunk");
    }

    #[test]
    fn ascii_fast_path_matches_full_unicode_normalizer_for_all_128_ascii_chars() {
        for b in 0u8..=127u8 {
            let s = format!("a{}b", b as char);
            assert_eq!(
                normalize_claim_ascii(&s),
                normalize_claim_unicode(&s),
                "mismatch for ASCII byte 0x{b:02X}"
            );
        }
    }
}
