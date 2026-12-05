# Polo 360° (PreSales · GAM · KAM) — 1-Click Plug-and-Play Odoo 18 Addons

Drop this `addons/` directory into **any** Odoo 18.0 Community, Enterprise, or Odoo.sh instance and install a single app: **Polo 360° — PreSales, GAM & KAM Suite** (`polo_presales`).

- **Zero `pip install` dependencies** — 100% Python stdlib + built-in Odoo 18.0 Community modules (`base`, `web`, `mail`, `bus`, `contacts`, `crm`, `calendar`, `project`, `sale_management`, `account`, `base_automation`, `auth_oauth`, `portal`, `utm`).
- **Zero mandatory external sidecars** — no Docker Compose, Go, Rust, FastAPI, React build server, Nginx, or `pgvector` required.
- **Complete 66/66 Polo Feature Coverage (`F01`–`F66`)** across **PreSales, GAM (Global Account Management), KAM (Key Account Management), RFP Automation, Account Intel 360°, Customer Success, E-Sign, Comms, SERUM AI Governance, and MemOS/Hindsight Memory**.
- **Safe on existing CRM databases** — installs non-destructively alongside existing `res.partner`, `crm.lead`, `crm.stage`, and `res.users` records.

---

## 2-Step Install

### Step 1 — Add `odoo-platform/addons` to your Odoo 18 `addons_path`

In `odoo.conf` (or copy the `polo_*` folders into your Odoo.sh repository root):

```ini
[options]
addons_path = /usr/lib/python3/dist-packages/odoo/addons,/path/to/odoo-platform/addons
```

Restart Odoo (or refresh the module list in Developer Mode).

### Step 2 — Click **Install** on **Polo 360° — PreSales, GAM & KAM Suite**

- **Via UI:** Open **Apps**, search **Polo 360°**, and click **Install**.
- **Via CLI:**
  ```bash
  odoo -c /etc/odoo/odoo.conf -d <your_db> -i polo_presales --stop-after-init
  ```

Open the **Polo 360°** app tile to launch the native 7-tab OWL 2 Cockpit.

---

## Included 10-Module Suite

| Addon | Domain Coverage |
| --- | --- |
| `polo_core` | Multi-company foundation, 8 security groups (incl. first-class **GAM** `group_polo_gam` & **KAM** `group_polo_kam`), 15 RBAC roles × 53 permissions, DB-immutable audit log, API keys, custom schema, analytics, migration & GDPR Art. 17/20. |
| `polo_bid` | 7-stage Pre-Sales pipeline, exact 64-bit `value_micros`, BANT leads, 10-criteria Bid/No-Bid matrix, MemOS L1/L2/L3, decision unit, competitors, win/loss, forecasts & predictive scores. |
| `polo_rfp` | Bid Workspaces, NDA Tier A–D document vault, OCR extraction, RFP orchestrations, ADR-0004 Noisy-OR BidFacts, compliance matrix, proposals, approval gates & Spotlight Ref library. |
| `polo_kam` | **GAM** multi-country parent/subsidiary hierarchy rollups (countries footprint, rolled-up pipeline, initiatives, contracts & whitespace) + **KAM** 4-stage initiatives, atomic CRM opportunity & ABC/OM handoffs, human-only session drafts, consultants & prospections. |
| `polo_account_intel` | Global Contracts & Rebates, QBR/Governance Comitology, Cross-Sell Whitespace, Buying Signals, Account Enrichment with human field overrides, Tech Stack, Sector Metrics & Sales Toolkits. |
| `polo_serum` | SERUM AI Governance policy versions, secret-leak guard, Multi-Agent Crews & stuck-run reaper, and EU AI Act Art. 50 immutable invocation ledger. |
| `polo_comms` | Public Booking Pages, Calendar sync, Voice/Video Calls, Email sync & HMAC tracking, SMS TCPA consent, Slack workspaces, Workflow Automation Engine, SSRF-hardened Webhooks & Zapier REST-hooks. |
| `polo_esign` | Versioned Document Templates, QWeb PDF rendering, Internal & DocuSign E-Signatures with immutable event audit logs & automated reminders. |
| `polo_cs` | Customer Success Subscriptions & ARR, nightly Health Scores, Churn Risk Signals, fail-closed HMAC NPS surveys, 90/60/30-day Renewals, Expansion scans & Service Desk SLA cases. |
| `polo_presales` | Unified 1-click Plug-and-Play App: 7-tab OWL 2 Cockpit (Overview, GAM, KAM, RFP & BidFacts, CS/E-Sign/Comms, Memory & SERUM, All 66 Polo Features), Pure-Python ADR-0004/PII Engine, Offline-First MemOS/Hindsight Client, Settings Hub & native HTTP endpoints. |

---

## What Works Out of the Box (Standalone Zero-Sidecar Mode)

| Capability | Native Odoo Implementation |
| --- | --- |
| **7-Tab OWL 2 Polo 360° Cockpit** | Overview & Pipeline, GAM Global Accounts, KAM Key Accounts, RFP & BidFacts (with live Noisy-OR scorer), CS/E-Sign/Comms, Memory & SERUM, and Searchable All 66 Features (`F01`–`F66`) directory. |
| **GAM Global Account Rollups** | Automatic multi-country parent + subsidiary aggregation on `res.partner` (`global_subsidiary_count`, `global_countries_summary`, `global_open_pipeline_micros`, `global_open_initiatives_count`, `global_active_contracts_count`, `global_whitespace_arr_micros`). |
| **ADR-0004 Evidence Scorer & 7-Rule PII Scrubber** | Pure-Python `polo.presales.engine` (Noisy-OR formula, NFKC + SHA-256 hashing, 7-rule PII/secret redaction). |
| **MemOS / Hindsight Memory** | Offline-first per-company `polo.memos.trace` / `policy` / `world.model` with fail-closed NDA Tier-D & `ai_opt_out` guards. |
| **34-Tool MCP Server** | Hosted directly at `POST /polo/mcp` (JSON-RPC 2.0 `2025-06-18`, Bearer `polo.api.key` auth, non-hierarchical `read` / `write` / `kam` scopes; `kam_list_accounts` includes Global, Key & Top accounts). |
| **Public Booking Pages** | `GET/POST /polo/book/<slug>` → creates `polo.booking` + `calendar.event`. |
| **Public E-Signature** | `GET/POST /polo/sign/<token>` → immutable `polo.signature.event` audit log. |
| **Fail-Closed HMAC NPS** | `GET/POST /polo/nps/<token>` → verifies HMAC secret (`>= 32` chars) & persists `polo.cs.nps.response`. |

---

## Optional External Acceleration (Settings → Polo 360° (PreSales · GAM · KAM))

Configure any optional accelerator later directly inside Odoo **Settings → Polo 360° (PreSales · GAM · KAM)** — zero code changes required:

| Setting | `ir.config_parameter` | Default | Purpose |
| --- | --- | --- | --- |
| Native 34-Tool MCP Server | `polo.mcp_enabled` | `True` | Toggle `POST /polo/mcp` hosted inside Odoo. |
| Hindsight REST v1 URL | `polo.hindsight_url` | *(empty)* | Enable external Hindsight semantic memory bank sync (`polo-org-<company_uuid>`). |
| Hindsight API Key | `polo.hindsight_api_key` | *(empty)* | Bearer token for remote Hindsight server. |
| Rust `polo-engine` URL | `polo.engine_url` | *(empty)* | Delegate high-throughput PII scanning / ADR-0004 scoring over signed S2S HTTP (automatic pure-Python fallback). |
| Python `polo-ai` URL | `polo.ai_url` | *(empty)* | Enable external multi-agent LLM orchestration sidecar. |
| DocuSign Auth Host | `polo.docusign_auth_host` | *(empty)* | Explicit DocuSign OAuth hostname (e.g. `account.docusign.com`; synced to `polo_esign.docusign_auth_host`). |
| NPS HMAC Token Secret | `polo.nps_token_secret` | *(empty)* | High-entropy secret (`>= 32` chars) for fail-closed `/polo/nps/<token>` verification (synced to `polo_cs.nps_token_secret`). |

Click **Run Polo Health Check** in Settings at any time to verify **Standalone Zero-Sidecar Mode** vs **Accelerated Mode**.
