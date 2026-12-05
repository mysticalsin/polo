//! Phase Three apples-to-apples benchmark binary for `polo-engine` (--release).
//!
//! Measures:
//! 1. 50,000 ADR-0004 Noisy-OR evidence scorings + Unicode NFKC/punct-strip/SHA-256 claim normalizations
//! 2. 25,000 HKDF-SHA256 + AES-256-GCM PII encrypt/decrypt cycles
//! 3. 5,000 large RFP document chunking + PII scans (~10 KB document each)
//! 4. Process memory footprint (Startup RSS + Peak RSS / VmHWM via `/proc/self/status`)

use std::fs;
use std::hint::black_box;
use std::time::Instant;

use serde::Serialize;

use polo_engine::chunker::{chunk_text, scan_pii, ChunkConfig};
use polo_engine::crypto::MasterKey;
use polo_engine::evidence::{claim_value_hash, score_evidence, EvidenceKind, Observation};

const EVIDENCE_ITERS: usize = 50_000;
const CRYPTO_ITERS: usize = 25_000;
const CHUNK_PII_ITERS: usize = 5_000;
const BENCH_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Serialize)]
struct WorkloadResult {
    iterations: usize,
    elapsed_ms: f64,
    ops_per_sec: f64,
    us_per_op: f64,
    checksum: u64,
    extra: serde_json::Value,
}

#[derive(Serialize)]
struct BenchOutput {
    runtime: &'static str,
    evidence_scoring_and_claim_hash: WorkloadResult,
    pii_hkdf_aes_gcm_roundtrip: WorkloadResult,
    rfp_chunking_and_pii_scan_10kb: WorkloadResult,
    memory: MemoryMetrics,
}

#[derive(Serialize)]
struct MemoryMetrics {
    startup_rss_kb: u64,
    peak_rss_kb: u64,
    current_rss_kb: u64,
    startup_rss_mb: f64,
    peak_rss_mb: f64,
}

fn read_proc_status_kb(field: &str) -> u64 {
    let Ok(content) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn build_10kb_rfp_document() -> String {
    let base_block = concat!(
        "Section 4.2 Data Protection & Hosting Obligations. ",
        "The Supplier shall process all personal data exclusively within EU/EEA sovereign data centers certified under ISO/IEC 27001:2022 and SOC 2 Type II. ",
        "Sub-processors require thirty (30) days prior written consent from the Contracting Authority. ",
        "Security incidents must be reported to security.desk@enterprise-client.eu or by telephone at +33 1 42 68 53 00 within 24 hours of confirmation.\n\n",
        "Section 4.3 Billing & Compliance Attestations. ",
        "Invoices shall reference contract Polo-2026-EU-09 and settle via SEPA transfer to IBAN FR7630006000011234567890189 within 30 calendar days. ",
        "Do not embed live bearer tokens such as eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImJpZC1tYW5hZ2VyIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk ",
        "or API credentials like sk-proj-abcd1234efgh5678ijkl9012, AKIAIOSFODNN7EXAMPLE, ghp_1234567890abcdefghijklmnopQRSTUV, or xoxb-1234567890-abcdef123456 in appendices.\n\n",
        "Section 4.4 Service Level Agreement & Audit Trail. ",
        "Availability must remain at or above 99.95% measured monthly with RPO <= 15 minutes and RTO <= 2 hours. ",
        "All AI-assisted compliance proposals must maintain immutable audit trails, verifiable page citations, and explicit human acceptance before submission.\n\n"
    );

    let mut doc = String::with_capacity(11_000);
    let mut section = 1usize;
    while doc.len() < 10_240 {
        doc.push_str(&format!("--- Appendix Batch {section} ---\n"));
        doc.push_str(base_block);
        section += 1;
    }
    doc
}

fn obs(kind: EvidenceKind, detail: &str) -> Observation {
    Observation {
        kind,
        detail: detail.to_string(),
        source_url: None,
        source_chunk_id: None,
    }
}

fn main() {
    let startup_rss_kb = read_proc_status_kb("VmRSS:");

    // ─── Workload 1: 50,000 ADR-0004 Noisy-OR scorings + claim normalizations ──
    let evidence_fixtures: Vec<(Vec<Observation>, &str)> = vec![
        (
            vec![obs(EvidenceKind::RfpStatedInDocument, "RFP §4.2 page 12")],
            "Yes. We process all personal data within the EU/EEA.",
        ),
        (
            vec![obs(EvidenceKind::LibraryDeliveredProject, "Project Helios 2025")],
            "We “process” data in the ＥＵ/EEA — ISO 27001 certified!",
        ),
        (
            vec![
                obs(EvidenceKind::ProposalPriorSubmission, "Prior bid Q3"),
                obs(EvidenceKind::ComplianceCertificateOnFile, "SOC2 Type II"),
            ],
            "≥ 99.95% SLA guaranteed under AWS eu-west-1 multi-AZ.",
        ),
        (
            vec![
                obs(EvidenceKind::RfpStatedInDocument, "RFP base clause"),
                obs(EvidenceKind::LibraryDeliveredProject, "Bank Alpha"),
                obs(EvidenceKind::CrmClientCorrespondence, "CISO email confirmation"),
            ],
            "Co-operate with regulatory audits within 5 business days.",
        ),
        (
            vec![
                obs(EvidenceKind::WebCitedClaim, "Public docs 1"),
                obs(EvidenceKind::WebCitedClaim, "Public docs 2"),
                obs(EvidenceKind::WebCitedClaim, "Public docs 3"),
            ],
            "Encryption at rest uses AES-256-GCM with per-tenant HKDF keys.",
        ),
        (
            vec![
                obs(EvidenceKind::WebCitedClaim, "Vendor blog"),
                obs(EvidenceKind::CompetitorInsight, "Gartner report"),
            ],
            "Zero-downtime rolling upgrades across EU regions.",
        ),
        (
            vec![
                obs(EvidenceKind::SimilarRequirementOnly, "UK residency answer"),
                obs(EvidenceKind::SimilarRequirementOnly, "CH residency answer"),
            ],
            "Sub-processor list updated with 30 days advance notice.",
        ),
        (
            vec![obs(EvidenceKind::SimilarRequirementOnly, "Adjacent scope")],
            "Dedicated single-tenant VPC deployment option available.",
        ),
        (
            vec![
                obs(EvidenceKind::RfpStatedInDocument, "RFP §4.2 EU-only"),
                obs(EvidenceKind::Contradiction, "Amendment 2 permits US support"),
            ],
            "Support staff operate strictly from Paris & Frankfurt offices.",
        ),
        (
            vec![],
            "Empty evidence baseline claim with NFKC café naïve 100€.",
        ),
    ];

    // Warmup
    for (ev, claim) in &evidence_fixtures {
        let _ = black_box(score_evidence(ev));
        let _ = black_box(claim_value_hash(claim));
    }

    let t1 = Instant::now();
    let mut ev_checksum: u64 = 0;
    for i in 0..EVIDENCE_ITERS {
        let (ev, claim) = &evidence_fixtures[i % evidence_fixtures.len()];
        let scored = score_evidence(ev);
        let hash = claim_value_hash(claim);
        let h_prefix = u64::from_str_radix(&hash[..8], 16).unwrap_or(0);
        ev_checksum = ev_checksum
            .wrapping_add(scored.confidence_bps as u64)
            .wrapping_add(h_prefix);
    }
    let elapsed_1 = t1.elapsed().as_secs_f64() * 1000.0;
    black_box(ev_checksum);

    // ─── Workload 2: 25,000 HKDF-SHA256 + AES-256-GCM PII encrypt/decrypt ─────
    let master_key = MasterKey::from_hex(BENCH_KEY_HEX).expect("valid bench key");
    let org_ids = [
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        "33333333-3333-3333-3333-333333333333",
        "44444444-4444-4444-4444-444444444444",
    ];
    let pii_samples = [
        "tony.walteur@polo-presales.eu",
        "+33 6 12 34 56 78",
        "procurement.lead@global-bank.co.uk",
        "+49 30 901820-441",
    ];

    // Warmup
    for idx in 0..16 {
        let ct = master_key
            .encrypt_pii_field(pii_samples[idx % 4], org_ids[idx % 4])
            .unwrap();
        let pt = master_key.decrypt_pii_field(&ct, org_ids[idx % 4]).unwrap();
        assert_eq!(pt, pii_samples[idx % 4]);
    }

    let t2 = Instant::now();
    let mut crypto_checksum: u64 = 0;
    for i in 0..CRYPTO_ITERS {
        let org = org_ids[i % org_ids.len()];
        let sample = pii_samples[i % pii_samples.len()];
        let ct = master_key.encrypt_pii_field(sample, org).unwrap();
        let pt = master_key.decrypt_pii_field(&ct, org).unwrap();
        debug_assert_eq!(pt, sample);
        crypto_checksum = crypto_checksum.wrapping_add(pt.len() as u64 + ct.len() as u64);
    }
    let elapsed_2 = t2.elapsed().as_secs_f64() * 1000.0;
    black_box(crypto_checksum);

    // ─── Workload 3: 5,000 × 10 KB RFP document chunking + PII scans ─────────
    let rfp_doc = build_10kb_rfp_document();
    let cfg = ChunkConfig {
        max_chars: 1800,
        overlap_chars: 200,
    };

    // Warmup
    let warmup_chunks = chunk_text(&rfp_doc, cfg).unwrap();
    let warmup_scan = scan_pii(&rfp_doc, true);

    let t3 = Instant::now();
    let mut chunk_checksum: u64 = 0;
    let mut total_chunks_emitted: u64 = 0;
    let mut total_pii_findings: u64 = 0;
    for _ in 0..CHUNK_PII_ITERS {
        let chunks = chunk_text(&rfp_doc, cfg).unwrap();
        let scan = scan_pii(&rfp_doc, true);
        total_chunks_emitted += chunks.len() as u64;
        total_pii_findings += scan.total_findings as u64;
        let first_hash_byte = chunks
            .first()
            .map(|c| c.content_hash.as_bytes()[0] as u64)
            .unwrap_or(0);
        let redacted_len = scan.redacted_text.as_ref().map(String::len).unwrap_or(0) as u64;
        chunk_checksum = chunk_checksum
            .wrapping_add(chunks.len() as u64)
            .wrapping_add(scan.total_findings as u64)
            .wrapping_add(first_hash_byte)
            .wrapping_add(redacted_len);
    }
    let elapsed_3 = t3.elapsed().as_secs_f64() * 1000.0;
    black_box(chunk_checksum);

    let peak_rss_kb = read_proc_status_kb("VmHWM:");
    let current_rss_kb = read_proc_status_kb("VmRSS:");

    let out = BenchOutput {
        runtime: "rust-release",
        evidence_scoring_and_claim_hash: WorkloadResult {
            iterations: EVIDENCE_ITERS,
            elapsed_ms: elapsed_1,
            ops_per_sec: (EVIDENCE_ITERS as f64) / (elapsed_1 / 1000.0),
            us_per_op: (elapsed_1 * 1000.0) / (EVIDENCE_ITERS as f64),
            checksum: ev_checksum,
            extra: serde_json::json!({}),
        },
        pii_hkdf_aes_gcm_roundtrip: WorkloadResult {
            iterations: CRYPTO_ITERS,
            elapsed_ms: elapsed_2,
            ops_per_sec: (CRYPTO_ITERS as f64) / (elapsed_2 / 1000.0),
            us_per_op: (elapsed_2 * 1000.0) / (CRYPTO_ITERS as f64),
            checksum: crypto_checksum,
            extra: serde_json::json!({}),
        },
        rfp_chunking_and_pii_scan_10kb: WorkloadResult {
            iterations: CHUNK_PII_ITERS,
            elapsed_ms: elapsed_3,
            ops_per_sec: (CHUNK_PII_ITERS as f64) / (elapsed_3 / 1000.0),
            us_per_op: (elapsed_3 * 1000.0) / (CHUNK_PII_ITERS as f64),
            checksum: chunk_checksum,
            extra: serde_json::json!({
                "doc_bytes": rfp_doc.len(),
                "chunks_per_doc": warmup_chunks.len(),
                "pii_findings_per_doc": warmup_scan.total_findings,
                "total_chunks_emitted": total_chunks_emitted,
                "total_pii_findings": total_pii_findings
            }),
        },
        memory: MemoryMetrics {
            startup_rss_kb,
            peak_rss_kb,
            current_rss_kb,
            startup_rss_mb: (startup_rss_kb as f64) / 1024.0,
            peak_rss_mb: (peak_rss_kb as f64) / 1024.0,
        },
    };

    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
