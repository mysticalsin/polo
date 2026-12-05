# Phase Three — Technology Optimization Analysis & Measured Benchmarks (Python/Odoo, Go, Rust)

> **Principle:** Never rewrite a component in another language out of fashion. Every language choice below is evaluated across all **10 required architectural & operational dimensions** and backed by **reproducible, parity-verified benchmarks** measured on this exact host (`Linux x64`, `Intel Xeon @ 2.30 GHz`, `2 cores`, `Node.js v22.23.5`, `Go 1.24.3`, `Rust 1.100.0`, `Python 3.12.3` / `Odoo 18.0-20261203`).

---

## 1. Executive Summary of Language Placement

| Runtime | Owned Components | Primary Justification | Measured Win vs Legacy Node.js |
| :--- | :--- | :--- | :--- |
| **Python 3.12 / Odoo 18.0 CE** | Core CRM, Multi-Company `ir.rule`, 9 Custom `polo_*` Addons (128 models), QWeb PDF Reports, `ir.cron` Business Automation | Native Odoo ORM eliminates ~55% of custom Prisma/Fastify boilerplate, delivers PostgreSQL `ir.rule` row-level security, replaces 400 MB headless Chromium with QWeb PDF, and turns headless CS into full UI automatically. | Eliminates ~85 commodity tables & 4-way Company split-brain; **40/40** live Odoo tests green in 7.97s. |
| **Python 3.12 (`polo-ai`)** | FastAPI + Arq AI/ML/OCR Service (PDF/OCR extraction, 5-LLM Router + Dust, Cohere/`pgvector`, 10-Stage RFP Pipeline, `scikit-learn`/XGBoost ML, Deepgram Call AI, Crews) | Native Python AI/ML/PDF/OCR ecosystem; eliminates Node↔Python subprocess hacks & isolates heavy OCR/ML memory from API/webhook traffic. | Zero Node↔Python IPC serialization; independently scalable OCR/LLM workers; **31/31** pytest green in 2.52s. |
| **Go 1.24 (`polo-gateway`)** | `/api/v1/*` Compatibility BFF, 34-Tool MCP Server, SERUM Policy Cache, Raw-Byte Inbound Webhooks, SSRF-Pinned Outbound Webhook Dispatcher, Unified WS Presence / SSE Hub | True multi-core goroutine concurrency, tiny static binary, zero-GC-stall network I/O, dial-time SSRF control (`net.Dialer.Control`), native raw-body & form-urlencoded parsing. | **2.59×–4.58× throughput**, **1.77×–2.34× lower P99**, **3.68×–4.40× lower peak RSS (-77.3% RAM)**. |
| **Rust 1.100 (`polo-engine`)** | ADR-0004 Noisy-OR `BidFact` Scorer + NFKC/SHA-256 Normalizer, `yrs` (Yjs) CRDT Compaction, Per-Org HKDF-SHA256 + AES-256-GCM PII/Token Crypto, 10 KB RFP Chunker + 7-Rule Pre-LLM PII Scanner | Memory-safe (`ZeroizeOnDrop` key material, zero GC pauses), deterministic SIMD/LLVM cryptography & Unicode processing, native `yrs` CRDT engine, 4.1 MB stripped binary. | **1.68×–7.86× throughput**, **19.45× lower peak RSS (-94.9% RAM: 3.24 MB vs 63.06 MB)**. |
| **TypeScript / React 18 (`web`)** | Focused Pre-Sales Cockpit SPA (Account 360°, Bid/No-Bid, RFP `BidFact` Strip, KAM Cockpit, Kanban, `table-kit`) | Preserves Polo's Apple-HIG `#006b4f` dark/light presales UX where Odoo OWL views are not optimized for dense interactive bid cockpits. | Focused SPA without 9,393 LOC legacy CSS monolith or 3 conflicting table kits. |

---

## 2. Detailed 10-Point Component Evaluations

### Component A — Core CRM, Bid Management, KAM, Account Intel, SERUM State, Comms State, E-Sign & Customer Success
1. **Current implementation:** `apps/api` (Fastify 5 + Prisma 5, 156 models, 541 handlers) + `apps/worker` (49 BullMQ workers in 1 Node process) + headless Chromium in API for PDFs.
2. **Current performance:** 73 sequential `await prisma.*` loops; Chromium PDF generation spikes API pod RAM past 512 MB; 0 PostgreSQL RLS; 4 overlapping company route trees.
3. **Current limitations:** ~60–65% commodity CRM re-implementation; Quote-to-Cash removed due to maintenance load; Customer Success has 0 UI; triple RBAC drift.
4. **Proposed language:** **Python 3.12 / Odoo 18.0 Community Edition** (`odoo-platform/addons/polo_*`).
5. **Architectural impact:** Makes Odoo 18 the authoritative ACID System of Record for all CRM, Bid, RFP, KAM, Account Intel, SERUM, Comms, E-Sign, and CS entities with `ir.rule` multi-company enforcement and native QWeb PDF.
6. **Expected performance improvement:** Eliminates Chromium-in-API OOMs; consolidates 4 account queries into single `res.partner` indexes; enables native SQL `read_group` reporting.
7. **Operational complexity:** Low — standard `odoo:18.0` Docker image with 9 declarative LGPL-3 modules.
8. **Development and maintenance cost:** Lowest of all options — native Odoo views, ACLs, `mail.thread` Chatter, `ir.cron`, `sale_management`, and `account` require zero custom boilerplate.
9. **Benchmark / Verification results:** Live Odoo 18.0 installed all 9 addons cleanly (`128` custom models, `40/40` live `TransactionCase` tests passed in `7.97s` across `4,854` queries; PostgreSQL `polo_audit_log` immutability trigger enforced live).
10. **Final recommendation:** **KEEP IN PYTHON / ODOO 18** — business logic belongs in Odoo whenever doing so is simpler and sufficiently performant.

### Component B — Edge API Compatibility BFF, 34-Tool MCP Server, Inbound/Outbound Webhooks & WS/SSE Realtime Hub
1. **Current implementation:** `apps/api` (Fastify 5) + `apps/mcp-server` (Fastify 5 + `@modelcontextprotocol/sdk`) + `apps/worker/src/queues/webhook-delivery.ts` (Node.js v22).
2. **Current performance:** Measured Node.js baseline on this 2-core host: `5,522.5 req/s` (P99 `28.39 ms`, Peak RSS `52.50 MB`) on Auth+RateLimit+HMAC ingress; `2,801.6 req/s` (P99 `52.56 ms`, Peak RSS `65.65 MB`) on MCP `tools/list` + SERUM; `1,441.6 ops/s` (`3,468.32 ms`) on 5,000 outbound HMAC webhook fan-outs.
3. **Current limitations:** Single-threaded event loop stalls under concurrent fan-out; broken `rewriteUrl` collision on WS/OpenAPI routes; missing `formbody`/`rawBody` parsers; 14 double-prefixed integration routes; broken dual Presence stack; 65+ MB RAM per replica even idle.
4. **Proposed language:** **Go 1.24 (`polo-gateway`)**.
5. **Architectural impact:** Unifies `/api/v1/*` BFF, 34-tool MCP server (`:4001`), raw-byte HMAC webhook ingress, dial-time SSRF-pinned outbound webhook dispatcher, unified WS Presence + SSE streamer, and SERUM L1/Redis policy cache into one tiny static binary.
6. **Expected performance improvement:** 2.5×–4.5× throughput, ~2× lower tail latency, >75% RAM reduction.
7. **Operational complexity:** Very low — single static binary (`go build`), native `net/http` + race detector (`go test -race`), zero runtime VM/node_modules supply chain.
8. **Development and maintenance cost:** Low — Go's stdlib HTTP/crypto/testing makes webhook HMAC, SSRF `net.Dialer.Control`, and JSON-RPC straightforward and durable.
9. **Benchmark results (REAL MEASURED — Section 3.2 below):** **2.59×** on Auth+HMAC ingress (`14,329.9 req/s`), **3.43×** on MCP+SERUM (`9,596.2 req/s`), **4.58×** on outbound SSRF webhook fan-out (`6,596.1 ops/s`), **4.40× lower peak RSS** (`14.91 MB` vs `65.65 MB`).
10. **Final recommendation:** **ADOPT GO (`polo-gateway`)** — clear, measured multi-factor gain in throughput, tail latency, memory efficiency, and security isolation.

### Component C — ADR-0004 `BidFact` Scorer, NFKC/SHA-256 Normalization, HKDF+AES-256-GCM Crypto, `yrs` CRDT & RFP Chunking/PII Scan
1. **Current implementation:** `apps/worker/src/agent/{evidence,facts}.ts`, `packages/shared/src/crypto/pii-field-cipher.ts`, `apps/api/src/services/yjs-*.ts`, `apps/worker/src/queues/yjs-compaction.ts`, `apps/api/src/lib/pii-detector.ts` (dead code).
2. **Current performance:** Measured Node.js baseline on this 2-core host: `89,429.7 ops/s` (`559.10 ms` / 50k) on Evidence+NFKC+SHA-256; `13,300.0 ops/s` (`1,879.71 ms` / 25k) on HKDF+AES-256-GCM round-trips; `2,561.9 docs/s` (`1,951.70 ms` / 5k) on 10 KB chunking + 7-rule PII scan; Peak RSS `63.06 MB`.
3. **Current limitations:** Critical SEC-02 vulnerability (3 separate copies of silent `'0'.repeat(64)` all-zero AES key fallback); key material lives in V8 GC heap (cannot be reliably zeroized); CPU-bound Unicode NFKC + crypto + Yjs CRDT compaction blocks Node.js event loop.
4. **Proposed language:** **Rust 1.100 (`polo-engine`)**.
5. **Architectural impact:** Isolates all security-critical cryptography (`ZeroizeOnDrop` `MasterKey` rejecting all-zero keys at boot), deterministic ADR-0004 evidence arithmetic, `yrs` Yjs CRDT compaction, and pre-LLM PII scanning behind a 4.1 MB memory-safe service called by both Go and Python.
6. **Expected performance improvement:** 5×+ on crypto & evidence scoring, >90% memory reduction, compile-time memory safety.
7. **Operational complexity:** Low — single 4.1 MB stripped binary, zero runtime dependencies, Prometheus `/metrics` + `/livez`.
8. **Development and maintenance cost:** Moderate initial authoring cost, very low ongoing cost because ADR-0004 arithmetic, `enc:v1` crypto spec, and Yjs V1 wire format are strictly pinned invariants.
9. **Benchmark results (REAL MEASURED — Section 3.1 below):** **5.39×** on Evidence+NFKC/SHA-256 (`481,690 ops/s`), **7.86×** on HKDF+AES-256-GCM (`104,494 ops/s`), **1.68×** on 10 KB chunking + 7-rule PII scan (`4,302 docs/s`), **19.45× lower peak RSS** (`3.24 MB` vs `63.06 MB`, `-94.9%`).
10. **Final recommendation:** **ADOPT RUST (`polo-engine`)** — massive measured crypto/scoring speedup, 19.45× memory reduction, and eliminates SEC-02 with compile-time memory safety and `ZeroizeOnDrop`.

### Component D — Sandboxed PDF/OCR Extraction, 5-Provider LLM Router, `pgvector` Retrieval, 10-Stage RFP Pipeline, Predictive ML & Call AI
1. **Current implementation:** `apps/worker` (Node.js spawning `python3`/`ocrmypdf`/`tesseract`/`ghostscript` subprocesses + pure-JS `simple-statistics` ML fallback + 49 workers sharing 1 Node process & 512 MB RAM cap).
2. **Current performance:** Subprocess spawn overhead + event-loop contention between OCR/ML and latency-sensitive webhooks/SMS; `calls/analysis.service.ts` bypassed org LLM routing and SERUM entirely.
3. **Current limitations:** Fragile Node↔Python IPC; poor ML library support in Node; inability to scale CPU/RAM-heavy OCR/LLM pools independently from CRM HTTP traffic.
4. **Proposed language:** **Python 3.12 (`polo-ai`, FastAPI + `scikit-learn` + `pypdf`/`ocrmypdf` + `httpx`)**.
5. **Architectural impact:** Consolidates all AI, OCR, embedding, 10-stage RFP pipeline, Crew, Call AI, and ML workloads in Python's native ecosystem, delegating deterministic scoring/PII/chunking to Rust `polo-engine` and CRM state writes to Odoo 18.
6. **Expected performance improvement:** Eliminates Node↔Python IPC overhead, unlocks native C/Cython `scikit-learn`/`numpy`/`xgboost`, and isolates memory-heavy PDF/OCR bursts from Odoo & Go gateway pods.
7. **Operational complexity:** Low — shares Python 3.12 expertise with the Odoo engineering team.
8. **Development and maintenance cost:** Lowest possible for AI/ML/OCR workloads.
9. **Benchmark / Verification results:** `31/31` `pytest` tests green in `2.52s` including live PDF extraction, 10-stage RFP pipeline + SSE, NDA Tier-D fail-closed enforcement, and real `scikit-learn` training/inference.
10. **Final recommendation:** **ADOPT PYTHON (`polo-ai`)** — keeps AI/ML/OCR in its native language without fragmenting into unnecessary microservices.

---

## 3. Reproducible Measured Benchmark Results

All benchmarks were executed live on this VM (`Linux x64`, `Intel(R) Xeon(R) CPU @ 2.30GHz`, `2 cores`) with strict cross-runtime output checksum verification confirming 100% identical outputs between the legacy Node.js (`v22.23.5`) baseline and the new Rust (`1.100.0`) / Go (`1.24.3`) implementations.

### 3.1 Rust `polo-engine` (`--release`) vs Node.js `v22.23.5`
- **Reproduce:** `bash odoo-platform/services/polo-engine/benches/run_benchmark.sh`
- **Parity Verified:** Exact checksum match (`76789321525000`) on all 50,000 ADR-0004 scorings + NFKC/SHA-256 hashes; exact `enc:v1` cross-runtime bidirectional encrypt/decrypt verified against `packages/shared/src/crypto/pii-field-cipher.ts`; exact `64` PII findings/doc (`320,000` total) and `8` chunks/doc (`40,000` total).

| Workload | Iterations | Rust `--release` | Node.js `v22.23.5` | Throughput (Rust vs Node) | Speedup |
| :--- | ---: | ---: | ---: | :---: | ---: |
| ADR-0004 Evidence Scoring + Unicode NFKC/SHA-256 Claim Hash | 50,000 | **103.80 ms** (`2.08 µs/op`) | 559.10 ms (`11.18 µs/op`) | `481,690` vs `89,430` ops/s | **5.39×** |
| HKDF-SHA256 + AES-256-GCM PII Encrypt/Decrypt Cycle | 25,000 | **239.25 ms** (`9.57 µs/op`) | 1,879.71 ms (`75.19 µs/op`) | `104,494` vs `13,300` ops/s | **7.86×** |
| 10 KB RFP Chunking (8 chunks) + 7-Rule PII Scan & Redact | 5,000 | **1,162.30 ms** (`232.5 µs/doc`) | 1,951.70 ms (`390.3 µs/doc`) | `4,302` vs `2,562` docs/s | **1.68×** |
| **Memory Footprint (`Startup RSS` / `Peak VmHWM`)** | — | **1.47 MB / 3.24 MB** | 41.17 MB / 63.06 MB | **-94.9% Peak RSS** | **19.45× less RAM** |

### 3.2 Go `polo-gateway` (`go1.24.3`) vs Node.js `v22.23.5`
- **Reproduce:** `bash odoo-platform/services/polo-gateway/bench/run_benchmark.sh`
- **Parity Verified:** `0` errors across all 45,000 requests; exact `34` MCP tools returned per request; exact `5,000` SSRF-validated HMAC-SHA256 webhook deliveries.

| Workload (64 Concurrent Connections) | Requests | Go `polo-gateway` | Node.js `v22.23.5` | P99 Latency (Go vs Node) | Peak RSS (Go vs Node) | Speedup |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: |
| Auth + Sliding Rate Limit + Raw-Body HMAC Webhook Ingress | 20,000 | **14,329.9 req/s** (`1,395.7 ms`) | 5,522.5 req/s (`3,621.6 ms`) | **16.00 ms** vs 28.39 ms (**1.77×**) | **14.25 MB** vs 52.50 MB (**3.68×**) | **2.59×** |
| MCP `tools/list` (34 Tools) + SERUM Policy Check | 20,000 | **9,596.2 req/s** (`2,084.1 ms`) | 2,801.6 req/s (`7,138.9 ms`) | **22.47 ms** vs 52.56 ms (**2.34×**) | **14.91 MB** vs 65.65 MB (**4.40×**) | **3.43×** |
| Outbound HMAC-Signed Webhook Fan-Out + SSRF Guard | 5,000 | **6,596.1 ops/s** (`758.0 ms`) | 1,441.6 ops/s (`3,468.3 ms`) | — | **14.17 MB** vs 52.61 MB (**3.71×**) | **4.58×** |

---

## 4. What Was Deliberately NOT Rewritten in Rust or Go

Following Section 7's anti-fragmentation rule (*"Keep business logic inside Odoo whenever doing so is simpler and sufficiently performant"*):
- **All CRM CRUD, Kanban stages, Bid/No-Bid scoring, MemOS policy storage, KAM initiative transitions, Account Intel overrides, SERUM config versioning, E-Sign lifecycle, and Customer Success crons** remain directly in **Python/Odoo 18** — zero duplicate business logic in Go or Rust.
- **No Kafka / RabbitMQ / Consul / Service Mesh** introduced — PostgreSQL 16 (`pgvector`) + Redis 7 cleanly cover ACID state, vectors, caching, rate limits, locks, pub/sub, and queues.
