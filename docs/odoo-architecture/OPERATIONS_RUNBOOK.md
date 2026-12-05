# Operations Runbook — Polo PreSales on Odoo 18.0 Community

> **Scope:** Complete Day-0 through Day-2 operational guide for installing, configuring, running, deploying, updating, backing up, monitoring, troubleshooting, and managing integrations for the rebuilt Odoo 18.0 platform under `odoo-platform/`.

---

## 1. Prerequisites & System Requirements

- **Containers:** Docker Engine 24+ and Docker Compose v2+ (`docker compose`).
- **Local Development Toolchains (optional outside Docker):** Python 3.12+, Go 1.24+, Rust 1.86+ (`cargo`), Node.js 22+ (`npm`/`pnpm`).
- **Minimum Sizing:**
  - **Dev / Single-Node Staging:** 4 vCPU, 8 GB RAM, 40 GB SSD.
  - **Production HA:** PostgreSQL 16 Flexible Server (`pgvector`, 4+ vCPU, 16 GB RAM, encrypted storage + PITR), Redis 7 (`noeviction`, TLS + auth), 2+ replicas each of `odoo` (2 GB RAM), `polo-gateway` (256 MB RAM), `polo-engine` (128 MB RAM), `polo-ai` (2–4 GB RAM depending on OCR concurrency), and S3-compatible object storage with SSE-KMS.

---

## 2. Configuration & Secrets Management (Fail-Closed Policy)

Copy the environment template and generate cryptographically strong secrets (**NEVER commit `.env` to Git**):

```bash
cd odoo-platform/deploy
cp .env.example .env
```

Generate required 32-byte hex keys (`openssl rand -hex 32`):
- `POSTGRES_PASSWORD` — PostgreSQL password (or Azure Managed Identity in cloud).
- `REDIS_PASSWORD` — Redis authentication secret.
- `PII_ENCRYPTION_MASTER_KEY` — 64 hex chars (32 bytes). **Fail-closed:** `polo-engine` refuses to boot if missing, non-64-hex, or all-zero (`0000...`).
- `APP_SECRET` — 64 hex chars (32 bytes) for Yjs CRDT encryption. **Fail-closed** in `polo-gateway` and `polo-engine`.
- `INTEGRATION_TOKEN_KEY` — 64 hex chars (32 bytes) for OAuth token encryption at rest.
- `POLO_S2S_SECRET` — 64 hex chars (32 bytes) shared HMAC-SHA256 secret between `polo-gateway`, `polo-ai`, and Odoo `/polo/internal/v1/*`.
- `NPS_TOKEN_SECRET` — ≥32-char random secret for public NPS HMAC links (**fail-closed**; rejects `'change-me-in-production'`).
- `DOCUSIGN_AUTH_HOST` — Set to `account.docusign.com` for production or `account-d.docusign.com` for demo (never hardcoded).

---

## 3. Installing & Running the Complete Stack

### 3.1 Start Data Layer & Initialize Odoo 18 Database with All 9 Custom Addons

```bash
cd odoo-platform/deploy

# 1. Start PostgreSQL 16 (pgvector) + Redis 7
docker compose up -d postgres redis

# 2. Initialize Odoo 18 database and install all 9 custom polo_* addons
docker compose run --rm --entrypoint /usr/bin/odoo odoo \
  --config=/etc/odoo/odoo.conf \
  --db_host=postgres --db_port=5432 --db_user="$POSTGRES_USER" --db_password="$POSTGRES_PASSWORD" \
  -d "${POSTGRES_DB:-polo_odoo}" \
  -i polo_core,polo_bid,polo_rfp,polo_kam,polo_account_intel,polo_serum,polo_comms,polo_esign,polo_cs \
  --without-demo=all \
  --stop-after-init \
  --no-http

# 3. Build and boot all services
docker compose up -d --build
```

### 3.2 Service Endpoints

| Service | Host Port (Default) | Internal Address | Health / Metrics |
| :--- | :---: | :--- | :--- |
| **Web Ingress (SPA + Proxy)** | `:18080` | `web:8080` | `GET /healthz` |
| **Go API Gateway (REST BFF + WS/SSE)** | `:14000` | `polo-gateway:4000` | `GET /livez`, `GET /readyz`, `GET /metrics` |
| **Go MCP Server (34 Tools)** | `:14001` | `polo-gateway:4001` | `GET /health`, `GET /.well-known/mcp`, `POST /mcp` |
| **Odoo 18.0 Community Core & Web UI** | `:18069` | `odoo:8069` | `GET /web/health`, `POST /jsonrpc`, `GET /polo/internal/v1/health` |
| **Rust Compute & Crypto Engine** | `:18090` | `polo-engine:8090` | `GET /livez`, `GET /health`, `GET /metrics` |
| **Python AI / OCR / ML Service** | `:18000` | `polo-ai:8000` | `GET /livez`, `GET /health`, `GET /metrics` |
| **PostgreSQL 16 + `pgvector`** | `:15432` | `postgres:5432` | `pg_isready` |
| **Redis 7** | `:16379` | `redis:6379` | `redis-cli ping` |

---

## 4. Upgrading Addons & Rolling Deployments

1. **Take a verified pre-upgrade encrypted backup** (Section 5) — NEVER upgrade schema without a restorable snapshot.
2. **Upgrade Odoo addons cleanly:**
   ```bash
   docker compose run --rm --entrypoint /usr/bin/odoo odoo \
     --config=/etc/odoo/odoo.conf \
     -d polo_odoo \
     -u polo_core,polo_bid,polo_rfp,polo_kam,polo_account_intel,polo_serum,polo_comms,polo_esign,polo_cs \
     --stop-after-init --no-http
   ```
3. **Run Odoo addon regression suite in staging before production rollout:**
   ```bash
   docker compose run --rm --entrypoint /usr/bin/odoo odoo \
     --config=/etc/odoo/odoo.conf \
     -d polo_odoo_staging \
     --test-enable \
     --test-tags=/polo_core,/polo_bid,/polo_rfp,/polo_kam,/polo_account_intel,/polo_serum,/polo_comms,/polo_esign,/polo_cs \
     --stop-after-init --no-http
   ```
4. **Rolling restart stateless services (`polo-engine` → `polo-ai` → `polo-gateway` → `web`)** verifying `/readyz` returns `200 OK` on each replica before shifting traffic.
5. **Production Odoo tuning:** Set `workers = 4` (2× vCPU + 1), `max_cron_threads = 2`, `limit_memory_hard = 2684354560`, `proxy_mode = True` in `odoo.conf` behind Nginx / Azure Front Door.

---

## 5. Backup, Restore & Disaster Recovery

### 5.1 Automated Daily Backup (PostgreSQL + Odoo Filestore)

```bash
TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p /var/backups/polo/$TS

# Logical compressed dump (preserves pgvector indexes, triggers, and immutability rules)
docker exec deploy-postgres-1 pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB" \
  > "/var/backups/polo/$TS/polo_odoo.dump"

# Archive Odoo filestore
docker run --rm -v deploy_polo_odoo_filestore:/src:ro -v "/var/backups/polo/$TS":/dst alpine \
  tar -czf /dst/filestore.tar.gz -C /src .

# Record SHA-256 checksums
sha256sum "/var/backups/polo/$TS/"* > "/var/backups/polo/$TS/SHA256SUMS"
```

### 5.2 Restore Verification Drill (RTO Target: ≤ 30 min / RPO Target: ≤ 15 min w/ WAL PITR)

```bash
sha256sum -c /var/backups/polo/$TS/SHA256SUMS
docker exec -i deploy-postgres-1 pg_restore -U "$POSTGRES_USER" -d polo_odoo_restore --clean --if-exists \
  < "/var/backups/polo/$TS/polo_odoo.dump"
# Verify row counts & immutability trigger on restored DB
docker exec deploy-postgres-1 psql -U "$POSTGRES_USER" -d polo_odoo_restore \
  -c "SELECT count(*) FROM crm_lead; SELECT tgname FROM pg_trigger WHERE tgname='polo_audit_log_immutable_trg';"
```

---

## 6. Monitoring, Alerting & Observability

- **Prometheus Scraping:** Configure Prometheus to scrape `/metrics` (with `Authorization: Bearer $METRICS_BEARER_TOKEN` in production) from:
  - `polo-gateway:4000/metrics` (HTTP request rate/duration, webhook HMAC failures, SSRF blocks, MCP tool calls, rate-limit 429s, Odoo RPC latency)
  - `polo-engine:8090/metrics` (BidFact scoring ops, crypto ops, CRDT compactions, PII scan detections)
  - `polo-ai:8000/metrics` (LLM latency/cost, NDA Tier-D blocks, RFP stage durations, ML predictions)
- **Critical Alert Thresholds:**
  - Any `/readyz` non-200 for >30s → Page On-Call
  - `polo_gateway_ratelimit_redis_errors_total > 0` (fail-closed 503 active) → Critical
  - `polo_ai_nda_tier_d_blocks_total` spike → Security Review
  - `polo_rfp_orchestration` stuck >20 min → Warning (reaper triggers at 30 min)
  - `polo_webhook_subscription` auto-disabled (`consecutive_failures >= 10`) → Ops Alert
- **Error Tracking & Tracing:** Wire `SENTRY_DSN` and `OTEL_EXPORTER_OTLP_ENDPOINT` across `polo-gateway`, `polo-ai`, and `web` (PII scrubbing enforced before telemetry emission).

---

## 7. Managing External Integrations & Credential Rotation

| Integration | Configuration Surface | Webhook / Callback URL | Rotation Procedure |
| :--- | :--- | :--- | :--- |
| **Dust Workspace** | Odoo `polo_serum` + `polo_comms` (`polo.integration.config`) + `DUST_WEBHOOK_SECRET` | `POST /webhooks/dust` + MCP `POST /mcp` | Publish new key in `polo.integration.config`, run SERUM connector test, verify `200 OK`, revoke old key. |
| **Microsoft 365 (Entra / Mail / Cal / Teams / SharePoint)** | `MICROSOFT_CLIENT_ID/SECRET`, `SHAREPOINT_*`, Odoo `auth.oauth.provider` | `GET /api/v1/integrations/microsoft/mail/oauth/callback`, `POST /api/v1/integrations/microsoft/webhook/notifications` | Rotate Entra client secret in dual-secret overlap window; Redis single-flight refresh handles user tokens automatically. |
| **Google Workspace (Gmail / Cal / Meet)** | `GOOGLE_CLIENT_ID/SECRET` | `GET /api/v1/integrations/gmail/oauth/callback` | Update OAuth client secret; renew watch channels via cron. |
| **Slack** | `SLACK_CLIENT_ID/SECRET`, `SLACK_SIGNING_SECRET` | `POST /api/v1/integrations/slack/events`, `POST /api/v1/integrations/slack/commands` | Rotate signing secret during low-traffic window; verify raw-byte HMAC signature tests. |
| **Twilio SMS & Voice** | Per-org `polo.integration.token` + `TWILIO_AUTH_TOKEN` | `POST /api/v1/integrations/twilio/webhook/{inbound,status}`, `/twilio-voice/twiml/:id` | Promote secondary Twilio auth token before revoking primary. |
| **Zoom & DocuSign** | `ZOOM_*`, `DOCUSIGN_*`, `DOCUSIGN_AUTH_HOST=account.docusign.com` | `POST /api/v1/integrations/{zoom,docusign}/webhook` | Rotate DocuSign RSA keypair & Connect HMAC key; verify signed webhook test. |
| **5 LLM Providers + Cohere + Deepgram** | Per-org encrypted `polo.integration.config` (or env) | Outbound only (SERUM `model_router` gated) | Use Settings → AI Providers → Test Connection before switching active org provider. |
| **API Keys (`X-API-Key` / MCP)** | Admin-only `POST /api/v1/integrations/api-keys` (or Odoo `polo.api.key`) | N/A | Mint replacement key with exact minimum scopes (`read`, `write`, `kam`, `mcp`), cut over client, revoke old key. |

---

## 8. Troubleshooting Quick Reference

| Symptom | Most Likely Cause | Diagnostic Command & Fix |
| :--- | :--- | :--- |
| `polo-engine` or `polo-gateway` exits immediately on boot | Missing, short, or all-zero `PII_ENCRYPTION_MASTER_KEY` / `APP_SECRET` / `POLO_S2S_SECRET` / `NPS_TOKEN_SECRET` (fail-closed `SEC-02`) | Check `docker compose logs polo-engine polo-gateway`; generate 64-hex secrets via `openssl rand -hex 32`. |
| MCP `/mcp` returns `503 Service Unavailable` in production | Redis unreachable (fail-closed production rate limiter) | Verify `docker exec deploy-redis-1 redis-cli -a "$REDIS_PASSWORD" ping`. |
| MCP `tools/call` returns `403 SERUM policy denied` | No published `tools` SERUM config version for active `company_id` + `environment` | Publish a validated `tools` policy in Odoo → Polo PreSales → SERUM Governance (or SPA SERUM tab). |
| RFP `compliance_fill` denied by SERUM | Gate 1 (`approve_drafting`) not yet approved by a human actor (`approval_confirmed=False`) | Approve Gate 1 in Bid Workspace; verify `polo.approval.gate` state is `approved`. |
| Odoo `UPDATE`/`DELETE` fails on `polo_audit_log` | **Expected behavior!** PostgreSQL `polo_audit_log_immutable_trg` enforces strict append-only compliance. | Never mutate audit rows; write a compensating event instead. |
| Inbound webhook returns `401 Invalid Signature` | Reverse proxy altering raw request body or stale timestamp (>5 min) | Confirm Nginx `proxy_request_buffering off` / unmodified body forwarding and NTP clock sync. |
| SSE RFP stream drops after 30s | Upstream load balancer idle timeout too short | Ensure `proxy_read_timeout 1800s; proxy_buffering off;` is preserved in `nginx.conf` / Azure Front Door. |
