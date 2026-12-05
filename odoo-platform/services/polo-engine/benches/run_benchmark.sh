#!/usr/bin/env bash
# Phase Three reproducible apples-to-apples benchmark:
#   Compiled Rust (--release) `polo-bench` vs Node.js executing actual repo TypeScript/JS modules.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEFAULT_OUT="/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/600d35af-cc23-4cb8-a08a-bdb0a8f486d2/scratch/rust_bench_results.json"
OUT_PATH="${1:-$DEFAULT_OUT}"

mkdir -p "$(dirname "$OUT_PATH")"

echo "[1/4] Building polo-engine & polo-bench (--release)..." >&2
cargo build --release --manifest-path "${ENGINE_DIR}/Cargo.toml" --bin polo-engine --bin polo-bench

RUST_BIN="${ENGINE_DIR}/target/release/polo-bench"
NODE_BENCH="${SCRIPT_DIR}/node_bench.mjs"

TMP_RUST="$(mktemp)"
TMP_NODE="$(mktemp)"
trap 'rm -f "$TMP_RUST" "$TMP_NODE"' EXIT

echo "[2/4] Running Rust (--release) benchmark..." >&2
"$RUST_BIN" > "$TMP_RUST"

echo "[3/4] Running Node.js ($(node --version)) reference benchmark..." >&2
node "$NODE_BENCH" > "$TMP_NODE"

echo "[4/4] Aggregating verified comparison report -> ${OUT_PATH}" >&2
node - "$TMP_RUST" "$TMP_NODE" "$OUT_PATH" <<'EOF'
const fs = require('node:fs');
const os = require('node:os');
const { execSync } = require('node:child_process');

const [rustPath, nodePath, outPath] = process.argv.slice(2);
const rust = JSON.parse(fs.readFileSync(rustPath, 'utf8'));
const nodeRes = JSON.parse(fs.readFileSync(nodePath, 'utf8'));

// Verify cross-runtime checksum parity on deterministic workloads!
if (rust.evidence_scoring_and_claim_hash.checksum !== nodeRes.evidence_scoring_and_claim_hash.checksum) {
  throw new Error(
    `Evidence/claim checksum MISMATCH: rust=${rust.evidence_scoring_and_claim_hash.checksum} vs node=${nodeRes.evidence_scoring_and_claim_hash.checksum}`
  );
}
if (rust.pii_hkdf_aes_gcm_roundtrip.checksum !== nodeRes.pii_hkdf_aes_gcm_roundtrip.checksum) {
  throw new Error(
    `Crypto length checksum MISMATCH: rust=${rust.pii_hkdf_aes_gcm_roundtrip.checksum} vs node=${nodeRes.pii_hkdf_aes_gcm_roundtrip.checksum}`
  );
}
if (
  rust.rfp_chunking_and_pii_scan_10kb.extra.pii_findings_per_doc !==
  nodeRes.rfp_chunking_and_pii_scan_10kb.extra.pii_findings_per_doc
) {
  throw new Error(
    `PII findings count MISMATCH: rust=${rust.rfp_chunking_and_pii_scan_10kb.extra.pii_findings_per_doc} vs node=${nodeRes.rfp_chunking_and_pii_scan_10kb.extra.pii_findings_per_doc}`
  );
}

const rustcVersion = execSync('rustc --version', { encoding: 'utf8' }).trim();
const nodeVersion = process.version;

function compare(name, r, n) {
  const speedup = n.elapsed_ms / r.elapsed_ms;
  return {
    workload: name,
    iterations: r.iterations,
    rust_elapsed_ms: Number(r.elapsed_ms.toFixed(3)),
    node_elapsed_ms: Number(n.elapsed_ms.toFixed(3)),
    rust_ops_per_sec: Number(r.ops_per_sec.toFixed(1)),
    node_ops_per_sec: Number(n.ops_per_sec.toFixed(1)),
    rust_us_per_op: Number(r.us_per_op.toFixed(3)),
    node_us_per_op: Number(n.us_per_op.toFixed(3)),
    speedup_factor: Number(speedup.toFixed(2)),
    rust_extra: r.extra,
    node_extra: n.extra,
  };
}

const report = {
  measured_at_utc: new Date().toISOString(),
  environment: {
    platform: `${os.platform()}/${os.arch()}`,
    cpu_model: os.cpus()[0]?.model ?? 'unknown',
    cpu_cores: os.cpus().length,
    rustc_version: rustcVersion,
    node_version: nodeVersion,
  },
  parity_verified: {
    evidence_and_claim_hash_checksum_exact_match: true,
    evidence_checksum: rust.evidence_scoring_and_claim_hash.checksum,
    crypto_envelope_roundtrip_length_match: true,
    pii_findings_per_10kb_doc_exact_match: true,
    pii_findings_per_doc: rust.rfp_chunking_and_pii_scan_10kb.extra.pii_findings_per_doc,
  },
  workloads: {
    evidence_scoring_and_claim_hash: compare(
      '50,000 ADR-0004 Noisy-OR evidence scorings + Unicode NFKC/punct-strip/SHA-256 claim normalizations',
      rust.evidence_scoring_and_claim_hash,
      nodeRes.evidence_scoring_and_claim_hash
    ),
    pii_hkdf_aes_gcm_roundtrip: compare(
      '25,000 HKDF-SHA256 + AES-256-GCM PII encrypt/decrypt cycles',
      rust.pii_hkdf_aes_gcm_roundtrip,
      nodeRes.pii_hkdf_aes_gcm_roundtrip
    ),
    rfp_chunking_and_pii_scan_10kb: compare(
      '5,000 large RFP document chunking + PII scans (10 KB document each)',
      rust.rfp_chunking_and_pii_scan_10kb,
      nodeRes.rfp_chunking_and_pii_scan_10kb
    ),
  },
  memory_footprint: {
    rust_startup_rss_mb: Number(rust.memory.startup_rss_mb.toFixed(2)),
    rust_peak_rss_mb: Number(rust.memory.peak_rss_mb.toFixed(2)),
    node_startup_rss_mb: Number(nodeRes.memory.startup_rss_mb.toFixed(2)),
    node_peak_rss_mb: Number(nodeRes.memory.peak_rss_mb.toFixed(2)),
    peak_rss_reduction_factor: Number(
      (nodeRes.memory.peak_rss_mb / Math.max(rust.memory.peak_rss_mb, 0.01)).toFixed(2)
    ),
    peak_rss_savings_percent: Number(
      (((nodeRes.memory.peak_rss_mb - rust.memory.peak_rss_mb) / nodeRes.memory.peak_rss_mb) * 100).toFixed(1)
    ),
  },
};

fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(JSON.stringify(report, null, 2));
EOF
