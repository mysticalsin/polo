//! `polo-engine` — High-performance Rust security & computation core for Polo PreSales.
//!
//! Modules:
//! - [`evidence`]: Exact ADR-0004 Noisy-OR `BidFact` scorer and Unicode NFKC claim hashing.
//! - [`crypto`]: BidStack/Polo-compatible `enc:v1` AES-256-GCM + HKDF-SHA256 PII envelope & HMAC email hash with fail-closed key validation.
//! - [`crdt`]: Real `yrs` (Yjs Rust CRDT) multi-update merge and compaction with optional authenticated encryption.
//! - [`chunker`]: Sliding-window sentence/paragraph RFP chunker with SHA-256 hashes & page-range tracking + pre-LLM PII/secret scanner & redactor.
//! - [`metrics`]: Lock-free Prometheus text exposition counters.

pub mod chunker;
pub mod crdt;
pub mod crypto;
pub mod domain;
pub mod evidence;
pub mod metrics;
