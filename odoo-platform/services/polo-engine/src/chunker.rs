//! High-throughput sliding-window RFP text chunker and pre-LLM PII/secret scanner.
//!
//! 1. **Chunker**: Splits large RFP documents into overlapping paragraph/sentence
//!    chunks (`max_chars`, `overlap_chars`) with SHA-256 content hashes and
//!    exact page-range (`page_start`, `page_end`) metadata preservation.
//! 2. **Pre-LLM PII Scanner**: Single-pass `RegexSet` prefilter + compiled rule
//!    scanners detecting emails, international phones, IBANs, JWTs, API keys
//!    (`sk-*`, `AKIA*`, `ghp_*`/`gh*_*`, `xox*`), Luhn-valid payment cards, and
//!    French NIR numbers, returning redaction output + finding counts without
//!    ever echoing raw PII in finding metadata.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DEFAULT_MAX_CHARS: usize = 1_800;
pub const DEFAULT_OVERLAP_CHARS: usize = 200;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChunkerError {
    #[error("max_chars must be greater than 0")]
    InvalidMaxChars,
    #[error("overlap_chars ({overlap}) must be strictly less than max_chars ({max})")]
    OverlapTooLarge { overlap: usize, max: usize },
}

/// Configuration for sliding-window chunking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkConfig {
    pub max_chars: usize,
    pub overlap_chars: usize,
}

impl Default for ChunkConfig {
    fn default() -> Self {
        Self {
            max_chars: DEFAULT_MAX_CHARS,
            overlap_chars: DEFAULT_OVERLAP_CHARS,
        }
    }
}

/// A single extracted PDF/document page with its 1-based page number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInput {
    pub page_number: u32,
    pub text: String,
}

/// An emitted chunk with SHA-256 content hash and page-range metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextChunk {
    pub chunk_index: usize,
    pub text: String,
    pub content_hash: String,
    pub char_count: usize,
    pub char_start: usize,
    pub char_end: usize,
    pub page_start: Option<u32>,
    pub page_end: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct PageSpan {
    page_number: u32,
    char_start: usize,
    char_end: usize,
}

#[derive(Debug, Clone, Copy)]
struct Segment {
    byte_start: usize,
    byte_end: usize,
    char_start: usize,
    char_end: usize,
}

fn validate_config(config: ChunkConfig) -> Result<(), ChunkerError> {
    if config.max_chars == 0 {
        return Err(ChunkerError::InvalidMaxChars);
    }
    if config.overlap_chars >= config.max_chars {
        return Err(ChunkerError::OverlapTooLarge {
            overlap: config.overlap_chars,
            max: config.max_chars,
        });
    }
    Ok(())
}

/// Chunk plain text. If the text contains form-feed (`\x0c`) page delimiters,
/// 1-based page numbers are tracked automatically across chunks.
pub fn chunk_text(text: &str, config: ChunkConfig) -> Result<Vec<TextChunk>, ChunkerError> {
    validate_config(config)?;
    if text.contains('\x0c') {
        let pages: Vec<PageInput> = text
            .split('\x0c')
            .enumerate()
            .map(|(idx, body)| PageInput {
                page_number: (idx + 1) as u32,
                text: body.to_string(),
            })
            .collect();
        return chunk_pages(&pages, config);
    }

    let normalized = normalize_newlines(text);
    if normalized.trim().is_empty() {
        return Ok(Vec::new());
    }
    Ok(chunk_normalized(&normalized, &[], config))
}

/// Chunk multi-page extracted document text while preserving exact `page_start`
/// and `page_end` metadata for every sliding-window chunk.
pub fn chunk_pages(pages: &[PageInput], config: ChunkConfig) -> Result<Vec<TextChunk>, ChunkerError> {
    validate_config(config)?;
    if pages.is_empty() {
        return Ok(Vec::new());
    }

    let mut combined = String::new();
    let mut page_spans = Vec::with_capacity(pages.len());
    let mut total_chars = 0usize;

    for page in pages {
        let norm = normalize_newlines(&page.text);
        let trimmed = norm.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !combined.is_empty() {
            combined.push_str("\n\n");
            total_chars += 2;
        }
        let start = total_chars;
        let len = trimmed.chars().count();
        combined.push_str(trimmed);
        total_chars += len;
        page_spans.push(PageSpan {
            page_number: page.page_number,
            char_start: start,
            char_end: total_chars,
        });
    }

    if combined.is_empty() {
        return Ok(Vec::new());
    }

    Ok(chunk_normalized(&combined, &page_spans, config))
}

fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_string();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Split `text` into sentence/paragraph segments respecting `max_chars`.
/// Every segment is guaranteed to have `1 <= char_len <= max_chars` and lie on
/// valid UTF-8 boundaries.
fn build_segments(text: &str, max_chars: usize) -> Vec<Segment> {
    if text.is_ascii() {
        return build_segments_ascii(text.as_bytes(), max_chars);
    }
    build_segments_unicode(text, max_chars)
}

fn build_segments_ascii(bytes: &[u8], max_chars: usize) -> Vec<Segment> {
    let n = bytes.len();
    if n == 0 {
        return Vec::new();
    }

    let mut raw_spans: Vec<(usize, usize)> = Vec::with_capacity((n / 80).max(8));
    let mut start = 0usize;
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if b == b'\n' && i + 1 < n && bytes[i + 1] == b'\n' {
            if i > start {
                raw_spans.push((start, i));
            }
            while i < n && bytes[i] == b'\n' {
                i += 1;
            }
            start = i;
            continue;
        }
        if (b == b'.' || b == b'!' || b == b'?')
            && i + 1 < n
            && bytes[i + 1].is_ascii_whitespace()
        {
            raw_spans.push((start, i + 1));
            i += 1;
            while i < n && bytes[i].is_ascii_whitespace() && bytes[i] != b'\n' {
                i += 1;
            }
            while i < n && bytes[i] == b'\n' {
                i += 1;
            }
            start = i;
            continue;
        }
        i += 1;
    }
    if start < n {
        raw_spans.push((start, n));
    }

    let mut segments = Vec::with_capacity(raw_spans.len());
    for (mut s, mut e) in raw_spans {
        while s < e && bytes[s].is_ascii_whitespace() {
            s += 1;
        }
        while e > s && bytes[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        if s >= e {
            continue;
        }

        while e - s > max_chars {
            let limit = s + max_chars;
            let half = s + (max_chars / 2);
            let mut split_at = limit;
            for idx in (half..limit).rev() {
                if bytes[idx].is_ascii_whitespace() {
                    split_at = idx;
                    break;
                }
            }
            let mut seg_end = split_at;
            while seg_end > s && bytes[seg_end - 1].is_ascii_whitespace() {
                seg_end -= 1;
            }
            if seg_end == s {
                seg_end = limit;
            }
            segments.push(Segment {
                byte_start: s,
                byte_end: seg_end,
                char_start: s,
                char_end: seg_end,
            });
            s = split_at;
            while s < e && bytes[s].is_ascii_whitespace() {
                s += 1;
            }
        }

        if s < e {
            segments.push(Segment {
                byte_start: s,
                byte_end: e,
                char_start: s,
                char_end: e,
            });
        }
    }
    segments
}

fn build_segments_unicode(text: &str, max_chars: usize) -> Vec<Segment> {
    let mut char_offsets: Vec<(usize, char)> = text.char_indices().collect();
    if char_offsets.is_empty() {
        return Vec::new();
    }
    let total_bytes = text.len();
    let total_chars = char_offsets.len();
    // Sentinel entry for easy end-byte lookup.
    char_offsets.push((total_bytes, '\0'));

    let mut raw_spans: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;

    let mut i = 0usize;
    while i < total_chars {
        let ch = char_offsets[i].1;
        let is_para_break = ch == '\n' && i + 1 < total_chars && char_offsets[i + 1].1 == '\n';
        let is_sentence_end = (ch == '.' || ch == '!' || ch == '?')
            && i + 1 < total_chars
            && char_offsets[i + 1].1.is_whitespace();

        if is_para_break {
            if i > start {
                raw_spans.push((start, i));
            }
            while i < total_chars && char_offsets[i].1 == '\n' {
                i += 1;
            }
            start = i;
            continue;
        }

        if is_sentence_end {
            raw_spans.push((start, i + 1));
            i += 1;
            while i < total_chars && char_offsets[i].1.is_whitespace() && char_offsets[i].1 != '\n'
            {
                i += 1;
            }
            if i < total_chars && char_offsets[i].1 == '\n' {
                while i < total_chars && char_offsets[i].1 == '\n' {
                    i += 1;
                }
            }
            start = i;
            continue;
        }

        i += 1;
    }
    if start < total_chars {
        raw_spans.push((start, total_chars));
    }

    // Trim whitespace on each span and split any oversized span on word/char boundaries.
    let mut segments = Vec::with_capacity(raw_spans.len());
    for (mut s, mut e) in raw_spans {
        while s < e && char_offsets[s].1.is_whitespace() {
            s += 1;
        }
        while e > s && char_offsets[e - 1].1.is_whitespace() {
            e -= 1;
        }
        if s >= e {
            continue;
        }

        while e - s > max_chars {
            let limit = s + max_chars;
            // Try to snap backward to a whitespace boundary inside the latter half.
            let half = s + (max_chars / 2);
            let mut split_at = limit;
            for idx in (half..limit).rev() {
                if char_offsets[idx].1.is_whitespace() {
                    split_at = idx;
                    break;
                }
            }
            let mut seg_end = split_at;
            while seg_end > s && char_offsets[seg_end - 1].1.is_whitespace() {
                seg_end -= 1;
            }
            if seg_end == s {
                seg_end = limit;
            }
            segments.push(Segment {
                byte_start: char_offsets[s].0,
                byte_end: char_offsets[seg_end].0,
                char_start: s,
                char_end: seg_end,
            });
            s = split_at;
            while s < e && char_offsets[s].1.is_whitespace() {
                s += 1;
            }
        }

        if s < e {
            segments.push(Segment {
                byte_start: char_offsets[s].0,
                byte_end: char_offsets[e].0,
                char_start: s,
                char_end: e,
            });
        }
    }

    segments
}

fn page_range_for(
    page_spans: &[PageSpan],
    char_start: usize,
    char_end: usize,
) -> (Option<u32>, Option<u32>) {
    if page_spans.is_empty() {
        return (None, None);
    }
    let mut page_start: Option<u32> = None;
    let mut page_end: Option<u32> = None;
    for span in page_spans {
        if span.char_end > char_start && span.char_start < char_end {
            if page_start.is_none() {
                page_start = Some(span.page_number);
            }
            page_end = Some(span.page_number);
        }
    }
    (page_start, page_end)
}

fn chunk_normalized(text: &str, page_spans: &[PageSpan], config: ChunkConfig) -> Vec<TextChunk> {
    let segments = build_segments(text, config.max_chars);
    if segments.is_empty() {
        return Vec::new();
    }

    let mut chunks = Vec::new();
    let mut start_idx = 0usize;

    while start_idx < segments.len() {
        let window_char_start = segments[start_idx].char_start;
        let mut end_idx = start_idx;

        while end_idx + 1 < segments.len() {
            let candidate_end = segments[end_idx + 1].char_end;
            if candidate_end - window_char_start <= config.max_chars {
                end_idx += 1;
            } else {
                break;
            }
        }

        let byte_start = segments[start_idx].byte_start;
        let byte_end = segments[end_idx].byte_end;
        let char_start = segments[start_idx].char_start;
        let char_end = segments[end_idx].char_end;

        let slice = text[byte_start..byte_end].trim();
        let digest = Sha256::digest(slice.as_bytes());
        let (page_start, page_end) = page_range_for(page_spans, char_start, char_end);

        chunks.push(TextChunk {
            chunk_index: chunks.len(),
            text: slice.to_string(),
            content_hash: hex::encode(digest),
            char_count: slice.chars().count(),
            char_start,
            char_end,
            page_start,
            page_end,
        });

        if end_idx + 1 >= segments.len() {
            break;
        }

        // Slide window back by up to `overlap_chars` while guaranteeing strict forward progress.
        let mut next_start = end_idx + 1;
        if config.overlap_chars > 0 {
            let target_overlap_start = char_end.saturating_sub(config.overlap_chars);
            let mut candidate = end_idx;
            while candidate > start_idx && segments[candidate].char_start >= target_overlap_start {
                next_start = candidate;
                if candidate == 0 {
                    break;
                }
                candidate -= 1;
            }
            if next_start <= start_idx {
                next_start = end_idx + 1;
            }
        }
        start_idx = next_start;
    }

    chunks
}

// ─── Pre-LLM PII & Secret Scanner ──────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PiiRuleMeta {
    kind: &'static str,
    tag: &'static str,
    priority: u8,
}

const RULE_METAS: [PiiRuleMeta; 7] = [
    PiiRuleMeta {
        kind: "jwt",
        tag: "[REDACTED:JWT]",
        priority: 100,
    },
    PiiRuleMeta {
        kind: "api_key",
        tag: "[REDACTED:API_KEY]",
        priority: 95,
    },
    PiiRuleMeta {
        kind: "email",
        tag: "[REDACTED:EMAIL]",
        priority: 90,
    },
    PiiRuleMeta {
        kind: "iban",
        tag: "[REDACTED:IBAN]",
        priority: 85,
    },
    PiiRuleMeta {
        kind: "credit_card",
        tag: "[REDACTED:CREDIT_CARD]",
        priority: 80,
    },
    PiiRuleMeta {
        kind: "french_nir",
        tag: "[REDACTED:FRENCH_NIR]",
        priority: 75,
    },
    PiiRuleMeta {
        kind: "phone",
        tag: "[REDACTED:PHONE]",
        priority: 70,
    },
];

const RULE_PATTERNS: [&str; 7] = [
    // 0: JWT (header.payload.signature) — ASCII tokens, use (?-u) for fast ASCII DFA
    r"(?-u)\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    // 1: API Keys (OpenAI/Stripe sk-*, AWS AKIA*, GitHub ghp_*/gh*_, Slack xox*)
    r"(?-u)(?:\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b)",
    // 2: Email addresses
    r"(?-u)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    // 3: IBAN (compact or space-grouped)
    r"(?-u)\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b",
    // 4: Payment card candidates (filtered via Luhn check)
    r"(?-u)\b(?:\d[ -]?){13,19}\b",
    // 5: French social security number (NIR, 13 or 15 digits with valid month)
    r"(?-u)\b[12]\d{2}(?:0[1-9]|1[0-2]|20)\d{8}(?:\d{2})?\b",
    // 6: International E.164 & formatted phone numbers
    r"(?-u)(?:\+[1-9]\d{0,2}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?(?:\d[\s.\-]?){7,13}\d|\b(?:\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}|\d{3}[\s.\-]\d{3}[\s.\-]\d{4})\b)",
];

struct CompiledPiiScanner {
    prefilter: RegexSet,
    rules: Vec<Regex>,
}

static PII_SCANNER: LazyLock<CompiledPiiScanner> = LazyLock::new(|| {
    let prefilter = RegexSet::new(RULE_PATTERNS).expect("valid PII RegexSet");
    let rules = RULE_PATTERNS
        .iter()
        .map(|pat| Regex::new(pat).expect("valid PII Regex"))
        .collect();
    CompiledPiiScanner { prefilter, rules }
});

/// A single redacted PII finding (never exposes the matched raw secret/PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiFinding {
    pub kind: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub snippet: String,
}

/// Output of pre-LLM PII scanning and optional redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiScanResult {
    pub has_pii: bool,
    pub total_findings: usize,
    pub counts_by_type: BTreeMap<String, usize>,
    pub findings: Vec<PiiFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_text: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct MatchedSpan {
    start: usize,
    end: usize,
    rule_idx: usize,
}

fn is_plausible_iban(candidate: &str) -> bool {
    let mut compact_len = 0usize;
    let mut digit_count = 0usize;
    for b in candidate.bytes() {
        if b == b' ' {
            continue;
        }
        compact_len += 1;
        if b.is_ascii_digit() {
            digit_count += 1;
        }
    }
    (15..=34).contains(&compact_len) && digit_count >= 6
}

fn passes_luhn(candidate: &str) -> bool {
    let mut digits = [0u8; 24];
    let mut count = 0usize;
    for b in candidate.bytes() {
        if b.is_ascii_digit() {
            if count >= 19 {
                return false;
            }
            digits[count] = b - b'0';
            count += 1;
        }
    }
    if !(13..=19).contains(&count) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for i in (0..count).rev() {
        let mut d = digits[i] as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Scan `text` for PII and leaked credentials prior to LLM submission.
pub fn scan_pii(text: &str, include_redacted: bool) -> PiiScanResult {
    let scanner = &*PII_SCANNER;
    let matched_rules = scanner.prefilter.matches(text);

    if !matched_rules.matched_any() {
        return PiiScanResult {
            has_pii: false,
            total_findings: 0,
            counts_by_type: BTreeMap::new(),
            findings: Vec::new(),
            redacted_text: if include_redacted {
                Some(text.to_string())
            } else {
                None
            },
        };
    }

    let mut candidates: Vec<MatchedSpan> = Vec::new();
    for rule_idx in matched_rules.iter() {
        for m in scanner.rules[rule_idx].find_iter(text) {
            let matched = m.as_str();
            let valid = match rule_idx {
                3 => is_plausible_iban(matched),
                4 => passes_luhn(matched),
                _ => true,
            };
            if valid {
                candidates.push(MatchedSpan {
                    start: m.start(),
                    end: m.end(),
                    rule_idx,
                });
            }
        }
    }

    if candidates.is_empty() {
        return PiiScanResult {
            has_pii: false,
            total_findings: 0,
            counts_by_type: BTreeMap::new(),
            findings: Vec::new(),
            redacted_text: if include_redacted {
                Some(text.to_string())
            } else {
                None
            },
        };
    }

    // Resolve overlapping spans: highest priority first, then longest match, then earliest start.
    candidates.sort_by(|a, b| {
        RULE_METAS[b.rule_idx]
            .priority
            .cmp(&RULE_METAS[a.rule_idx].priority)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<MatchedSpan> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let overlaps = accepted
            .iter()
            .any(|existing| cand.start < existing.end && cand.end > existing.start);
        if !overlaps {
            accepted.push(cand);
        }
    }

    // Order accepted spans left-to-right for linear redaction.
    accepted.sort_by_key(|span| span.start);

    let mut counts_by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings: Vec<PiiFinding> = Vec::with_capacity(accepted.len());

    for span in &accepted {
        let meta = RULE_METAS[span.rule_idx];
        if let Some(count) = counts_by_type.get_mut(meta.kind) {
            *count += 1;
        } else {
            counts_by_type.insert(meta.kind.to_string(), 1);
        }

        let ctx_start = floor_char_boundary(text, span.start.saturating_sub(20));
        let ctx_end = ceil_char_boundary(text, (span.end + 20).min(text.len()));
        let mut snippet = String::with_capacity(6 + (span.start - ctx_start) + meta.tag.len() + (ctx_end - span.end));
        snippet.push_str("...");
        snippet.push_str(&text[ctx_start..span.start]);
        snippet.push_str(meta.tag);
        snippet.push_str(&text[span.end..ctx_end]);
        snippet.push_str("...");
        findings.push(PiiFinding {
            kind: meta.kind.to_string(),
            byte_start: span.start,
            byte_end: span.end,
            snippet,
        });
    }

    let redacted_text = if include_redacted {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in &accepted {
            out.push_str(&text[cursor..span.start]);
            out.push_str(RULE_METAS[span.rule_idx].tag);
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        Some(out)
    } else {
        None
    };

    PiiScanResult {
        has_pii: !accepted.is_empty(),
        total_findings: accepted.len(),
        counts_by_type,
        findings,
        redacted_text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunker_validates_config() {
        assert_eq!(
            chunk_text(
                "hello",
                ChunkConfig {
                    max_chars: 0,
                    overlap_chars: 0
                }
            ),
            Err(ChunkerError::InvalidMaxChars)
        );
        assert_eq!(
            chunk_text(
                "hello",
                ChunkConfig {
                    max_chars: 100,
                    overlap_chars: 100
                }
            ),
            Err(ChunkerError::OverlapTooLarge {
                overlap: 100,
                max: 100
            })
        );
    }

    #[test]
    fn chunker_preserves_page_ranges_overlap_and_sha256_hashes() {
        let pages = vec![
            PageInput {
                page_number: 1,
                text: "Section 1. The supplier must host all EU customer data inside ISO 27001 certified facilities. Data retention must not exceed 36 months.".into(),
            },
            PageInput {
                page_number: 2,
                text: "Section 2. Incident notifications shall be delivered within 24 hours of confirmation. Quarterly penetration testing reports must be shared.".into(),
            },
            PageInput {
                page_number: 3,
                text: "Section 3. Sub-processors require thirty days prior written approval from the contracting authority.".into(),
            },
        ];

        let chunks = chunk_pages(
            &pages,
            ChunkConfig {
                max_chars: 160,
                overlap_chars: 40,
            },
        )
        .unwrap();

        assert!(chunks.len() >= 3);
        assert_eq!(chunks[0].page_start, Some(1));
        assert_eq!(chunks.last().unwrap().page_end, Some(3));

        for (i, ch) in chunks.iter().enumerate() {
            assert_eq!(ch.chunk_index, i);
            assert_eq!(ch.content_hash.len(), 64);
            assert!(ch.char_count <= 160);
            let recomputed = hex::encode(Sha256::digest(ch.text.as_bytes()));
            assert_eq!(ch.content_hash, recomputed);
        }

        // Verify sliding overlap between consecutive chunks
        let has_overlap = chunks
            .windows(2)
            .any(|w| w[1].char_start < w[0].char_end);
        assert!(has_overlap, "expected overlapping sliding windows");
    }

    #[test]
    fn chunker_handles_form_feed_pages_and_multibyte_utf8() {
        let doc = "Chapitre 1 — Sécurité des données €€€.\x0cChapitre 2 — Résidence UE/EEE.";
        let chunks = chunk_text(
            doc,
            ChunkConfig {
                max_chars: 45,
                overlap_chars: 10,
            },
        )
        .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].page_start, Some(1));
        assert_eq!(chunks[0].page_end, Some(1));
        assert_eq!(chunks[1].page_start, Some(2));
        assert_eq!(chunks[1].page_end, Some(2));
    }

    #[test]
    fn pii_scanner_detects_and_redacts_all_required_categories() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlBvbG8ifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let sample = format!(
            "Contact jane.doe@acme-corp.eu or call +33 6 12 34 56 78.\n\
             Wire payment to IBAN FR7630006000011234567890189.\n\
             Bearer {jwt}\n\
             Keys: sk-proj-abcd1234efgh5678ijkl9012, AKIAIOSFODNN7EXAMPLE, \
             ghp_1234567890abcdefghijklmnopQRSTUV, xoxb-1234567890-abcdef123456."
        );

        let res = scan_pii(&sample, true);
        assert!(res.has_pii);
        assert_eq!(res.counts_by_type.get("email"), Some(&1));
        assert_eq!(res.counts_by_type.get("phone"), Some(&1));
        assert_eq!(res.counts_by_type.get("iban"), Some(&1));
        assert_eq!(res.counts_by_type.get("jwt"), Some(&1));
        assert_eq!(res.counts_by_type.get("api_key"), Some(&4));
        assert_eq!(res.total_findings, 8);

        let redacted = res.redacted_text.unwrap();
        assert!(!redacted.contains("jane.doe@acme-corp.eu"));
        assert!(!redacted.contains("+33 6 12 34 56 78"));
        assert!(!redacted.contains("FR7630006000011234567890189"));
        assert!(!redacted.contains(jwt));
        assert!(!redacted.contains("sk-proj-abcd1234efgh5678ijkl9012"));
        assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!redacted.contains("ghp_1234567890abcdefghijklmnopQRSTUV"));
        assert!(!redacted.contains("xoxb-1234567890-abcdef123456"));
        assert!(redacted.contains("[REDACTED:EMAIL]"));
        assert!(redacted.contains("[REDACTED:PHONE]"));
        assert!(redacted.contains("[REDACTED:IBAN]"));
        assert!(redacted.contains("[REDACTED:JWT]"));
        assert!(redacted.contains("[REDACTED:API_KEY]"));

        // Findings snippets must NEVER leak raw secrets
        for finding in &res.findings {
            assert!(!finding.snippet.contains("jane.doe@acme-corp.eu"));
            assert!(!finding.snippet.contains("AKIAIOSFODNN7EXAMPLE"));
        }
    }

    #[test]
    fn pii_scanner_avoids_false_positives_on_clean_rfp_clauses() {
        let clean = "RFP Reference 2026-12-04: The platform shall maintain 99.95% SLA under ISO 27001:2022 and SOC 2 Type II controls across EU/EEA regions.";
        let res = scan_pii(clean, true);
        assert!(!res.has_pii, "unexpected findings: {:?}", res.findings);
        assert_eq!(res.total_findings, 0);
        assert_eq!(res.redacted_text.as_deref(), Some(clean));
    }

    #[test]
    fn pii_scanner_luhn_filters_fake_card_numbers_and_catches_french_nir() {
        // 4532015112830366 is Luhn-valid; 4532015112830367 fails Luhn.
        let text = "Valid card 4532-0151-1283-0366, invalid ref 4532-0151-1283-0367, NIR 185057800608436.";
        let res = scan_pii(text, true);
        assert!(res.has_pii);
        assert_eq!(res.counts_by_type.get("credit_card"), Some(&1));
        assert_eq!(res.counts_by_type.get("french_nir"), Some(&1));
        let redacted = res.redacted_text.unwrap();
        assert!(redacted.contains("[REDACTED:CREDIT_CARD]"));
        assert!(redacted.contains("4532-0151-1283-0367"));
        assert!(redacted.contains("[REDACTED:FRENCH_NIR]"));
    }
}
