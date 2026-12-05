#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_FILE="${BENCH_OUT_FILE:-/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/600d35af-cc23-4cb8-a08a-bdb0a8f486d2/scratch/go_bench_results.json}"
mkdir -p "$(dirname "$OUT_FILE")"

BIN_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$BIN_DIR"
}
trap cleanup EXIT

read_rss_mb() {
  local pid="$1"
  local field="$2" # VmRSS or VmHWM
  awk -v f="${field}:" '$1 == f { printf "%.2f", $2 / 1024.0 }' "/proc/${pid}/status" 2>/dev/null || echo "0.00"
}

wait_ready() {
  local url="$1"
  for _ in $(seq 1 50); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "Timed out waiting for $url" >&2
  return 1
}

echo "[1/5] Building optimized Go benchmark binaries..."
cd "$ROOT_DIR"
go build -trimpath -ldflags="-s -w" -o "$BIN_DIR/bench-server" ./bench/cmd/bench-server
go build -trimpath -ldflags="-s -w" -o "$BIN_DIR/bench-loadgen" ./bench/cmd/bench-loadgen

GO_PORT=18400
NODE_PORT=18401
SINK_PORT=18402

echo "[2/5] Starting Go polo-gateway benchmark server (:${GO_PORT}) and Node.js server (:${NODE_PORT})..."
"$BIN_DIR/bench-server" -mode=server -addr="127.0.0.1:${GO_PORT}" &
GO_PID=$!
PIDS+=("$GO_PID")

BENCH_PORT="$NODE_PORT" node "$SCRIPT_DIR/node_server.mjs" &
NODE_PID=$!
PIDS+=("$NODE_PID")

"$BIN_DIR/bench-loadgen" -workload=sink -target="127.0.0.1:${SINK_PORT}" &
SINK_PID=$!
PIDS+=("$SINK_PID")

wait_ready "http://127.0.0.1:${GO_PORT}/bench/ready"
wait_ready "http://127.0.0.1:${NODE_PORT}/bench/ready"
wait_ready "http://127.0.0.1:${SINK_PORT}/ready"

GO_STARTUP_RSS=$(read_rss_mb "$GO_PID" "VmRSS")
NODE_STARTUP_RSS=$(read_rss_mb "$NODE_PID" "VmRSS")

echo "[3/5] Workload 1: 20,000 concurrent HTTP requests (64 conns) — Auth + Rate Limit + HMAC Webhook Ingress..."
GO_W1=$("$BIN_DIR/bench-loadgen" -workload=webhook -target="http://127.0.0.1:${GO_PORT}" -requests=20000 -warmup=500 -concurrency=64)
GO_W1_PEAK_RSS=$(read_rss_mb "$GO_PID" "VmHWM")

NODE_W1=$("$BIN_DIR/bench-loadgen" -workload=webhook -target="http://127.0.0.1:${NODE_PORT}" -requests=20000 -warmup=500 -concurrency=64)
NODE_W1_PEAK_RSS=$(read_rss_mb "$NODE_PID" "VmHWM")

echo "[4/5] Workload 2: 20,000 concurrent MCP tools/list (34 tools) + SERUM policy checks (64 conns)..."
GO_W2=$("$BIN_DIR/bench-loadgen" -workload=mcp -target="http://127.0.0.1:${GO_PORT}" -requests=20000 -warmup=500 -concurrency=64)
GO_W2_PEAK_RSS=$(read_rss_mb "$GO_PID" "VmHWM")

NODE_W2=$("$BIN_DIR/bench-loadgen" -workload=mcp -target="http://127.0.0.1:${NODE_PORT}" -requests=20000 -warmup=500 -concurrency=64)
NODE_W2_PEAK_RSS=$(read_rss_mb "$NODE_PID" "VmHWM")

echo "[5/5] Workload 3: 5,000 outbound HMAC-signed webhook fan-outs with SSRF validation (64 conns)..."
GO_W3=$("$BIN_DIR/bench-server" -mode=fanout -sink="http://127.0.0.1:${SINK_PORT}/sink" -count=5000 -concurrency=64)
NODE_W3=$(node "$SCRIPT_DIR/node_fanout.mjs" "http://127.0.0.1:${SINK_PORT}/sink" 5000 64)

GO_VERSION="$(go version)"
NODE_VERSION="$(node -v)"
CPU_MODEL="$(awk -F': ' '/model name/ { print $2; exit }' /proc/cpuinfo 2>/dev/null || echo 'unknown')"
CPU_CORES="$(nproc)"

export GO_W1 NODE_W1 GO_W2 NODE_W2 GO_W3 NODE_W3
export GO_STARTUP_RSS NODE_STARTUP_RSS GO_W1_PEAK_RSS NODE_W1_PEAK_RSS GO_W2_PEAK_RSS NODE_W2_PEAK_RSS
export GO_VERSION NODE_VERSION CPU_MODEL CPU_CORES OUT_FILE

node - <<'EOF'
import fs from 'node:fs';

const goW1 = JSON.parse(process.env.GO_W1);
const nodeW1 = JSON.parse(process.env.NODE_W1);
const goW2 = JSON.parse(process.env.GO_W2);
const nodeW2 = JSON.parse(process.env.NODE_W2);
const goW3 = JSON.parse(process.env.GO_W3);
const nodeW3 = JSON.parse(process.env.NODE_W3);

const goStartRss = Number(process.env.GO_STARTUP_RSS);
const nodeStartRss = Number(process.env.NODE_STARTUP_RSS);
const goW1PeakRss = Number(process.env.GO_W1_PEAK_RSS);
const nodeW1PeakRss = Number(process.env.NODE_W1_PEAK_RSS);
const goW2PeakRss = Number(process.env.GO_W2_PEAK_RSS);
const nodeW2PeakRss = Number(process.env.NODE_W2_PEAK_RSS);

const round2 = (v) => Math.round(v * 100) / 100;

const report = {
  measured_at_utc: new Date().toISOString(),
  environment: {
    platform: `${process.platform}/${process.arch}`,
    cpu_model: process.env.CPU_MODEL,
    cpu_cores: Number(process.env.CPU_CORES),
    go_version: process.env.GO_VERSION,
    node_version: process.env.NODE_VERSION,
  },
  parity_verified: {
    w1_zero_errors: goW1.errors === 0 && nodeW1.errors === 0 && goW1.ok === 20000 && nodeW1.ok === 20000,
    w2_zero_errors_and_34_tools: goW2.errors === 0 && nodeW2.errors === 0 && goW2.mcp_tool_count === 34 && nodeW2.mcp_tool_count === 34,
    w3_zero_errors_and_ssrf_validated: goW3.errors === 0 && nodeW3.errors === 0 && goW3.ssrf_validated === 5000 && nodeW3.ssrf_validated === 5000,
  },
  workloads: {
    auth_ratelimit_hmac_webhook_ingress: {
      workload: '20,000 concurrent HTTP requests (64 connections) through API key auth + sliding-window rate-limit + raw-body HMAC webhook ingress',
      requests: 20000,
      concurrency: 64,
      go_elapsed_ms: goW1.elapsed_ms,
      node_elapsed_ms: nodeW1.elapsed_ms,
      go_req_per_sec: goW1.req_per_sec,
      node_req_per_sec: nodeW1.req_per_sec,
      throughput_speedup_factor: round2(goW1.req_per_sec / nodeW1.req_per_sec),
      go_p50_ms: goW1.p50_ms,
      go_p95_ms: goW1.p95_ms,
      go_p99_ms: goW1.p99_ms,
      node_p50_ms: nodeW1.p50_ms,
      node_p95_ms: nodeW1.p95_ms,
      node_p99_ms: nodeW1.p99_ms,
      p99_latency_reduction_factor: round2(nodeW1.p99_ms / Math.max(goW1.p99_ms, 0.001)),
      go_peak_rss_mb: goW1PeakRss,
      node_peak_rss_mb: nodeW1PeakRss,
    },
    mcp_tools_list_and_serum_policy: {
      workload: '20,000 concurrent MCP tools/list (34 tools) + live SERUM policy checks (64 connections)',
      requests: 20000,
      concurrency: 64,
      mcp_tool_count: goW2.mcp_tool_count,
      go_elapsed_ms: goW2.elapsed_ms,
      node_elapsed_ms: nodeW2.elapsed_ms,
      go_req_per_sec: goW2.req_per_sec,
      node_req_per_sec: nodeW2.req_per_sec,
      throughput_speedup_factor: round2(goW2.req_per_sec / nodeW2.req_per_sec),
      go_p50_ms: goW2.p50_ms,
      go_p95_ms: goW2.p95_ms,
      go_p99_ms: goW2.p99_ms,
      node_p50_ms: nodeW2.p50_ms,
      node_p95_ms: nodeW2.p95_ms,
      node_p99_ms: nodeW2.p99_ms,
      p99_latency_reduction_factor: round2(nodeW2.p99_ms / Math.max(goW2.p99_ms, 0.001)),
      go_peak_rss_mb: goW2PeakRss,
      node_peak_rss_mb: nodeW2PeakRss,
    },
    outbound_hmac_webhook_fanout_ssrf: {
      workload: '5,000 outbound HMAC-signed webhook fan-outs with SSRF validation (64 connections)',
      requests: 5000,
      concurrency: 64,
      go_total_ms: goW3.elapsed_ms,
      node_total_ms: nodeW3.elapsed_ms,
      go_ops_per_sec: goW3.ops_per_sec,
      node_ops_per_sec: nodeW3.ops_per_sec,
      speedup_factor: round2(nodeW3.elapsed_ms / Math.max(goW3.elapsed_ms, 0.001)),
      go_peak_rss_mb: goW3.peak_rss_mb,
      node_peak_rss_mb: nodeW3.peak_rss_mb,
    },
  },
  memory_footprint: {
    go_server_startup_rss_mb: goStartRss,
    go_server_peak_rss_mb: goW2PeakRss,
    node_server_startup_rss_mb: nodeStartRss,
    node_server_peak_rss_mb: nodeW2PeakRss,
    server_peak_rss_reduction_factor: round2(nodeW2PeakRss / Math.max(goW2PeakRss, 0.01)),
    server_peak_rss_savings_percent: round2(((nodeW2PeakRss - goW2PeakRss) / Math.max(nodeW2PeakRss, 0.01)) * 100),
    go_fanout_peak_rss_mb: goW3.peak_rss_mb,
    node_fanout_peak_rss_mb: nodeW3.peak_rss_mb,
  },
};

fs.writeFileSync(process.env.OUT_FILE, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
EOF

echo "Benchmark results written to ${OUT_FILE}"
