//! Lock-free Prometheus text exposition metrics for `polo-engine`.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub struct EngineMetrics {
    started_at: Instant,
    pub requests_total: AtomicU64,
    pub evidence_scored_total: AtomicU64,
    pub claims_normalized_total: AtomicU64,
    pub crypto_encrypt_total: AtomicU64,
    pub crypto_decrypt_total: AtomicU64,
    pub crypto_email_hash_total: AtomicU64,
    pub crdt_compactions_total: AtomicU64,
    pub chunks_emitted_total: AtomicU64,
    pub pii_scans_total: AtomicU64,
    pub pii_findings_total: AtomicU64,
}

impl Default for EngineMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            evidence_scored_total: AtomicU64::new(0),
            claims_normalized_total: AtomicU64::new(0),
            crypto_encrypt_total: AtomicU64::new(0),
            crypto_decrypt_total: AtomicU64::new(0),
            crypto_email_hash_total: AtomicU64::new(0),
            crdt_compactions_total: AtomicU64::new(0),
            chunks_emitted_total: AtomicU64::new(0),
            pii_scans_total: AtomicU64::new(0),
            pii_findings_total: AtomicU64::new(0),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn render_prometheus(&self) -> String {
        let mut buf = String::with_capacity(1024);
        let write_counter = |out: &mut String, name: &str, help: &str, val: u64| {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {val}");
        };

        write_counter(
            &mut buf,
            "polo_engine_requests_total",
            "Total HTTP API requests handled by polo-engine.",
            self.requests_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_evidence_scored_total",
            "Total ADR-0004 evidence observations sets scored.",
            self.evidence_scored_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_claims_normalized_total",
            "Total BidFact claims normalized and hashed.",
            self.claims_normalized_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_crypto_encrypt_total",
            "Total PII fields encrypted with enc:v1 AES-256-GCM.",
            self.crypto_encrypt_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_crypto_decrypt_total",
            "Total PII fields decrypted.",
            self.crypto_decrypt_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_crypto_email_hash_total",
            "Total HMAC-SHA256 email equality hashes computed.",
            self.crypto_email_hash_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_crdt_compactions_total",
            "Total Yjs CRDT compaction operations completed.",
            self.crdt_compactions_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_chunks_emitted_total",
            "Total RFP document chunks emitted.",
            self.chunks_emitted_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_pii_scans_total",
            "Total pre-LLM PII scan operations executed.",
            self.pii_scans_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut buf,
            "polo_engine_pii_findings_total",
            "Total individual PII or secret findings detected.",
            self.pii_findings_total.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            buf,
            "# HELP polo_engine_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(buf, "# TYPE polo_engine_uptime_seconds gauge");
        let _ = writeln!(buf, "polo_engine_uptime_seconds {}", self.uptime_secs());

        buf
    }
}
