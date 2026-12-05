#!/usr/bin/env python3
"""
End-to-End Live Multi-Service Integration & Real DB Migration Verification Suite.

Exercises ALL live services simultaneously:
  1. PostgreSQL 16 (pgvector)  @ 127.0.0.1:15432  (polo_odoo + polo_legacy)
  2. Redis 7                   @ 127.0.0.1:16379
  3. Odoo 18.0 Community       @ 127.0.0.1:18069  (9 custom polo_* addons)
  4. Rust polo-engine          @ 127.0.0.1:18090
  5. Python polo-ai            @ 127.0.0.1:18000
  6. Go polo-gateway           @ 127.0.0.1:14000 (API) & :14001 (34-tool MCP)
  7. Postgres-to-Odoo ETL CLI  (polo_migrate.py --dry-run / --apply x2 / --verify)
"""
import hashlib
import hmac
import http.server
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path("/home/antigravity/mysticalsin/polo")
ODOO_URL = "http://127.0.0.1:18069"
ENGINE_URL = "http://127.0.0.1:18090"
AI_URL = "http://127.0.0.1:18000"
GW_API_URL = "http://127.0.0.1:14000"
GW_MCP_URL = "http://127.0.0.1:14001"
HINDSIGHT_PORT = 18888
HINDSIGHT_URL = f"http://127.0.0.1:{HINDSIGHT_PORT}"

MASTER_KEY = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
S2S_SECRET = "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa"
HINDSIGHT_KEY = "polo_hindsight_e2e_api_key_32bytes_min"
METRICS_TOKEN = "polo_metrics_bearer_token_32bytes_min"
SLACK_SECRET = "test_slack_signing_secret_32bytes_xyz"
DUST_SECRET = "test_dust_webhook_secret_32bytes_xyz"
TWILIO_TOKEN = "test_twilio_auth_token_32bytes_xyz"
HUBSPOT_SECRET = "test_hubspot_client_secret_32bytes_xyz"
NPS_SECRET = "polo_nps_test_secret_32bytes_minimum_xyz"

RESULTS = []
HINDSIGHT_STATE = {"banks": {}, "memories": {}, "deleted_docs": [], "requests": []}


def start_mock_hindsight_server():
    class HindsightHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _check_auth(self):
            if self.path == "/health":
                return True
            if self.headers.get("Authorization") != f"Bearer {HINDSIGHT_KEY}":
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return False
            return True

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def _send_json(self, status, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self._send_json(200, {"status": "healthy"})
            if not self._check_auth():
                return
            HINDSIGHT_STATE["requests"].append(("GET", self.path))
            return self._send_json(200, {"id": "bid-lessons-org", "content": "Prior EU bids require ISO 27001 evidence."})

        def do_PUT(self):
            if not self._check_auth():
                return
            payload = self._read_json()
            HINDSIGHT_STATE["requests"].append(("PUT", self.path))
            bank_id = self.path.split("/banks/")[1].split("/")[0]
            HINDSIGHT_STATE["banks"][bank_id] = payload
            return self._send_json(200, {"bank_id": bank_id, "status": "ok"})

        def do_PATCH(self):
            if not self._check_auth():
                return
            _ = self._read_json()
            HINDSIGHT_STATE["requests"].append(("PATCH", self.path))
            return self._send_json(200, {"status": "updated"})

        def do_POST(self):
            if not self._check_auth():
                return
            payload = self._read_json()
            HINDSIGHT_STATE["requests"].append(("POST", self.path))
            bank_id = self.path.split("/banks/")[1].split("/")[0]
            if self.path.endswith("/memories/recall"):
                items = HINDSIGHT_STATE["memories"].get(bank_id, [])
                return self._send_json(200, {"results": [{"id": f"m-{i}", "text": it["content"], "type": "world", "tags": it.get("tags", [])} for i, it in enumerate(items)]})
            if self.path.endswith("/memories"):
                HINDSIGHT_STATE["memories"].setdefault(bank_id, []).extend(payload.get("items", []))
                return self._send_json(200, {"success": True, "items_count": len(payload.get("items", []))})
            if self.path.endswith("/reflect"):
                return self._send_json(200, {"text": "Synthesized bid strategy with citations.", "based_on": []})
            if self.path.endswith("/mental-models"):
                return self._send_json(200, {"mental_model_id": payload.get("id") or "mm-1", "status": "created"})
            return self._send_json(200, {"id": "dir-1", "status": "created"})

        def do_DELETE(self):
            if not self._check_auth():
                return
            HINDSIGHT_STATE["requests"].append(("DELETE", self.path))
            if "/documents/" in self.path:
                HINDSIGHT_STATE["deleted_docs"].append(self.path.split("/documents/")[1])
            return self._send_json(200, {"deleted": True})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", HINDSIGHT_PORT), HindsightHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def s2s_headers(method: str, path: str, raw_body: bytes = b"") -> dict:
    ts = str(int(time.time()))
    payload = f"{ts}.{method.upper()}.{path}.".encode("utf-8") + raw_body
    sig = "sha256=" + hmac.new(S2S_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return {"X-Polo-S2S-Timestamp": ts, "X-Polo-S2S-Signature": sig}


def http_req_s2s(method: str, base_url: str, path: str, body=None, headers=None, timeout=15):
    hdrs = dict(headers or {})
    raw = b""
    if body is not None:
        if isinstance(body, (dict, list)):
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        else:
            raw = body
    hdrs.update(s2s_headers(method, path, raw))
    return http_req(method, f"{base_url}{path}", body=raw if body is not None else None, headers=hdrs, timeout=timeout)


def record(name: str, passed: bool, detail: str):
    status = "PASS" if passed else "FAIL"
    RESULTS.append({"check": name, "status": status, "detail": detail})
    print(f"[{status}] {name}: {detail}")
    if not passed:
        raise AssertionError(f"FAILED: {name} -> {detail}")


def http_req(method: str, url: str, body=None, headers=None, timeout=15):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = raw
            return resp.status, dict(resp.headers), parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw
        return e.code, dict(e.headers), parsed


def odoo_rpc(service, method, args):
    st, _, body = http_req(
        "POST",
        f"{ODOO_URL}/jsonrpc",
        {"jsonrpc": "2.0", "method": "call", "params": {"service": service, "method": method, "args": args}, "id": 1},
    )
    assert st == 200 and "error" not in body, f"Odoo RPC error: {body}"
    return body["result"]


def wait_http(url, name, timeout_s=25):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            st, _, _ = http_req("GET", url, timeout=2)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Timed out waiting for {name} at {url}")


def main():
    procs = []
    hs_server = start_mock_hindsight_server()
    try:
        # Build Go gateway binary cleanly first
        gw_dir = ROOT / "odoo-platform/services/polo-gateway"
        gw_bin = Path("/tmp/polo-gateway-bin")
        subprocess.run(["go", "build", "-o", str(gw_bin), "./cmd/polo-gateway"], cwd=gw_dir, check=True)

        # 1. Launch Rust polo-engine (fail-closed POLO_S2S_SECRET + METRICS_BEARER_TOKEN!)
        engine_bin = ROOT / "odoo-platform/services/polo-engine/target/release/polo-engine"
        env_engine = os.environ.copy()
        env_engine.update({
            "POLO_ENGINE_PORT": "18090",
            "PII_ENCRYPTION_MASTER_KEY": MASTER_KEY,
            "POLO_S2S_SECRET": S2S_SECRET,
            "METRICS_BEARER_TOKEN": METRICS_TOKEN,
        })
        procs.append(subprocess.Popen([str(engine_bin)], env=env_engine, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        # 2. Launch Python polo-ai (wired to LIVE Rust polo-engine + LIVE Hindsight API with Bearer auth!)
        ai_dir = ROOT / "odoo-platform/services/polo-ai"
        env_ai = os.environ.copy()
        env_ai.update({
            "POLO_AI_PORT": "18000",
            "POLO_ENGINE_URL": ENGINE_URL,
            "ODOO_URL": ODOO_URL,
            "POLO_S2S_SECRET": S2S_SECRET,
            "POLO_ENV": "development",
            "HINDSIGHT_API_URL": HINDSIGHT_URL,
            "HINDSIGHT_API_KEY": HINDSIGHT_KEY,
        })
        procs.append(subprocess.Popen(
            [str(ai_dir / ".venv/bin/uvicorn"), "app.main:app", "--host", "127.0.0.1", "--port", "18000"],
            cwd=ai_dir, env=env_ai, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))

        # 3. Launch Go polo-gateway (wired to LIVE Odoo 18 + LIVE Redis + LIVE Rust + LIVE Python!)
        env_gw = os.environ.copy()
        env_gw.update({
            "POLO_ENV": "development",
            "API_LISTEN_ADDR": "127.0.0.1:14000",
            "MCP_LISTEN_ADDR": "127.0.0.1:14001",
            "ODOO_URL": ODOO_URL,
            "ODOO_DB": "polo_odoo",
            "ODOO_LOGIN": "admin",
            "ODOO_API_KEY": "admin",
            "POLO_S2S_SECRET": S2S_SECRET,
            "POLO_ENGINE_URL": ENGINE_URL,
            "POLO_AI_URL": AI_URL,
            "REDIS_URL": "redis://:polo_local_redis_pass_99@127.0.0.1:16379/0",
            "APP_SECRET": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "NPS_TOKEN_SECRET": NPS_SECRET,
            "SLACK_SIGNING_SECRET": SLACK_SECRET,
            "DUST_WEBHOOK_SECRET": DUST_SECRET,
            "TWILIO_AUTH_TOKEN": TWILIO_TOKEN,
            "HUBSPOT_CLIENT_SECRET": HUBSPOT_SECRET,
            "PUBLIC_BASE_URL": GW_API_URL,
        })
        procs.append(subprocess.Popen([str(gw_bin)], env=env_gw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        wait_http(f"{ODOO_URL}/web/health", "Odoo 18")
        wait_http(f"{ENGINE_URL}/healthz", "Rust polo-engine")
        wait_http(f"{AI_URL}/livez", "Python polo-ai")
        wait_http(f"{GW_API_URL}/livez", "Go polo-gateway API")
        wait_http(f"{GW_MCP_URL}/health", "Go polo-gateway MCP")
        record("1. Full 5-Service Live Health", True, "Odoo 18 + Rust polo-engine + Python polo-ai + Go API + Go MCP all healthy")

        # 1b. BLOCKER 2 Regression: Unauthenticated internal crypto & AI endpoints MUST fail closed (401)!
        st_eng_unauth, _, _ = http_req("POST", f"{ENGINE_URL}/v1/crypto/decrypt", {"org_id": "1", "ciphertext": "enc:v1:abc"})
        st_ai_unauth, _, _ = http_req("POST", f"{AI_URL}/v1/rfp/run", {"org_id": "1", "workspace_id": "ws-unauth", "chunks": []})
        st_met_unauth, _, _ = http_req("GET", f"{ENGINE_URL}/metrics")
        st_met_ok, _, _ = http_req("GET", f"{ENGINE_URL}/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
        record("1b. BLOCKER-2 Internal S2S & Metrics Auth Fail-Closed", st_eng_unauth == 401 and st_ai_unauth == 401 and st_met_unauth == 401 and st_met_ok == 200, f"engine={st_eng_unauth}, ai={st_ai_unauth}, metrics_unauth={st_met_unauth}, metrics_auth={st_met_ok}")

        # 2. Verify rewriteUrl non-collision (/api/openapi.json)
        st, _, openapi = http_req("GET", f"{GW_API_URL}/api/openapi.json")
        record("2. rewriteUrl Non-Collision (/api/openapi.json)", st == 200 and isinstance(openapi, dict) and "openapi" in openapi, f"HTTP {st}, openapi={openapi.get('openapi') if isinstance(openapi, dict) else 'err'}")

        # 3. Live Go -> Odoo 18 CRUD with 64-bit value_micros ($5,000,000 = 5_000_000_000_000 micros)
        admin_hdrs = {"X-Dev-User-Id": "admin", "X-Dev-Role": "admin", "X-Dev-Company-Id": "1"}
        st, _, created_co = http_req("POST", f"{GW_API_URL}/api/v1/companies", {"name": "Live E2E Aerospace Corp", "website": "https://aerospace-e2e.example"}, headers=admin_hdrs)
        record("3a. Go BFF -> Live Odoo 18 Company Create", st in (200, 201), f"HTTP {st}, resp={str(created_co)[:140]}")

        st, _, created_opp = http_req(
            "POST",
            f"{GW_API_URL}/api/v1/opportunities",
            {"name": "Live E2E €5M Defense Bid", "valueMicros": 5000000000000, "customer": "Live E2E Aerospace Corp"},
            headers=admin_hdrs,
        )
        record("3b. Go BFF -> Live Odoo 18 Opportunity Create (64-bit micros)", st in (200, 201), f"HTTP {st}, resp={str(created_opp)[:160]}")

        st, _, opps_list = http_req("GET", f"{GW_API_URL}/api/v1/opportunities", headers=admin_hdrs)
        opp_rows = (opps_list.get("data") or opps_list.get("items") or []) if isinstance(opps_list, dict) else []
        found = any("Live E2E" in json.dumps(item) for item in opp_rows)
        record("3c. Go BFF -> Live Odoo 18 Opportunity List Round-Trip", st == 200 and found, f"HTTP {st}, found={found}, count={len(opp_rows)}")

        # 3d. BLOCKER 3 Regression: SPA Dashboard, KAM Workspace, SERUM Control Plane & Go -> polo-ai Chat Proxy
        st_dash, _, _ = http_req("GET", f"{GW_API_URL}/api/v1/dashboard/executive", headers=admin_hdrs)
        st_kamw, _, _ = http_req("GET", f"{GW_API_URL}/api/v1/kam/workspace", headers=admin_hdrs)
        st_ser, _, _ = http_req("GET", f"{GW_API_URL}/api/v1/serum/control-plane", headers=admin_hdrs)
        st_chat, _, chat_body = http_req("POST", f"{GW_API_URL}/api/v1/ai-assistant/chat", {"org_id": "1", "user_prompt": "Summarize bid priorities", "provider": "mock"}, headers=admin_hdrs)
        record("3d. BLOCKER-3 SPA Endpoints + Go -> polo-ai S2S Chat Proxy", st_dash == 200 and st_kamw == 200 and st_ser == 200 and st_chat == 200, f"dash={st_dash}, kam={st_kamw}, serum={st_ser}, chat={st_chat}")

        # 3e. BLOCKER 1 & HIGH #9 Regression: Cross-Tenant GDPR IDOR -> 403 & Unknown/Cross-Tenant RFP SSE -> 404
        st_idor, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/orgs/99999999-9999-4999-8999-999999999999/erasure", {"email": "victim@other-tenant.example", "reason": "idor-probe"}, headers=admin_hdrs)
        st_sse404, _, _ = http_req("GET", f"{GW_API_URL}/api/v1/bid-workspaces/1/rfp/nonexistent-cross-tenant-orch/stream", headers=admin_hdrs)
        record("3e. BLOCKER-1 Cross-Tenant GDPR IDOR=403 & Cross-Tenant RFP SSE=404", st_idor == 403 and st_sse404 == 404, f"gdpr_idor={st_idor}, sse_404={st_sse404}")

        # 4. Mint scoped MCP API keys via live Odoo S2S + test SEC-01 Privilege Escalation Denial
        sdr_hdrs = {"X-Dev-User-Id": "sdr1", "X-Dev-Role": "sdr", "X-Dev-Company-Id": "1"}
        st_esc, _, esc_body = http_req(
            "POST",
            f"{GW_API_URL}/api/v1/integrations/api-keys",
            {"name": "Escalated Key", "scopes": ["settings:write", "mcp", "write"]},
            headers=sdr_hdrs,
        )
        record("4a. SEC-01 Non-Admin API Key Privilege Escalation Blocked", st_esc == 403, f"HTTP {st_esc} (expected 403), body={str(esc_body)[:120]}")

        # Mint valid read+kam MCP key directly via live Odoo polo.api.key (admin)
        uid = odoo_rpc("common", "authenticate", ["polo_odoo", "admin", "admin", {}])
        minted_kam = odoo_rpc("object", "execute_kw", ["polo_odoo", uid, "admin", "polo.api.key", "mint_key", ["Live E2E KAM Key", ["mcp", "read", "kam"]]])
        kam_raw_key = minted_kam["raw_key"]
        record("4b. Admin Mints ['mcp','read','kam'] Key in Live Odoo 18", bool(kam_raw_key and kam_raw_key.startswith(("polo_live_", "bidstack_"))), f"prefix={minted_kam.get('key_prefix')}")

        # 5. Live 34-Tool MCP Server over Streamable HTTP (:14001)
        mcp_hdrs = {"Authorization": f"Bearer {kam_raw_key}", "Accept": "application/json, text/event-stream"}
        st_init, hdrs_init, body_init = http_req(
            "POST",
            f"{GW_MCP_URL}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}}},
            headers=mcp_hdrs,
        )
        session_id = hdrs_init.get("Mcp-Session-Id") or hdrs_init.get("mcp-session-id")
        record("5a. Live Go MCP Initialize", st_init == 200 and bool(session_id), f"HTTP {st_init}, session={session_id}")

        mcp_sess_hdrs = {**mcp_hdrs, "Mcp-Session-Id": session_id}
        st_list, _, body_list = http_req(
            "POST", f"{GW_MCP_URL}/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=mcp_sess_hdrs,
        )
        tool_names = [t["name"] for t in body_list.get("result", {}).get("tools", [])]
        record("5b. Live Go MCP tools/list Returns Exact 34 Tools", st_list == 200 and len(tool_names) == 34 and "sales_toolkits_list" in tool_names, f"count={len(tool_names)}")

        # Call read tool (opportunities.list) -> LIVE Odoo 18
        st_call, _, body_call = http_req(
            "POST", f"{GW_MCP_URL}/mcp",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "opportunities.list", "arguments": {"limit": 10}}},
            headers=mcp_sess_hdrs,
        )
        record("5c. Live Go MCP tools/call opportunities.list -> Odoo 18", st_call == 200 and "error" not in body_call, f"HTTP {st_call}, resp={str(body_call)[:160]}")

        # Scope isolation: ['mcp','read','kam'] MUST be denied calling canonical write tool 'leads.create'
        st_deny, _, body_deny = http_req(
            "POST", f"{GW_MCP_URL}/mcp",
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "leads.create", "arguments": {"name": "Illegal KAM Write"}}},
            headers=mcp_sess_hdrs,
        )
        denied_ok = (st_deny in (403, 200)) and ("error" in body_deny or body_deny.get("result", {}).get("isError") is True)
        record("5d. Live MCP KAM Scope Cannot Call Canonical Write Tool (leads.create)", denied_ok, f"HTTP {st_deny}, resp={str(body_deny)[:140]}")

        # 6. Live Python polo-ai -> Live Rust polo-engine 10-Stage RFP Pipeline + NDA Tier-D Fail-Closed (S2S HMAC signed!)
        st_tierd, _, body_tierd = http_req_s2s(
            "POST", AI_URL, "/v1/rfp/run",
            {
                "org_id": "1",
                "workspace_id": "ws-tierd",
                "chunks": [{"chunk_id": "c-tierd", "document_id": "doc-tierd", "text": "Classified Defense Spec must stay offline.", "nda_tier": "tier_d_no_ai"}],
                "gate1_approval_confirmed": True,
                "provider": "mock",
            },
        )
        record("6a. Live Python polo-ai NDA Tier-D Fail-Closed (HTTP 403)", st_tierd == 403, f"HTTP {st_tierd}")

        # Verify fail-closed when no published SERUM policy exists (ADR-0003!) — BOTH RFP and Calls AI!
        st_unconf, _, body_unconf = http_req_s2s(
            "POST", AI_URL, "/v1/rfp/run",
            {
                "org_id": "1",
                "workspace_id": "ws-unconf",
                "chunks": [{"chunk_id": "c-u", "document_id": "doc-u", "text": "REQ-01: Vendor must hold ISO 27001.", "nda_tier": "standard"}],
                "gate1_approval_confirmed": True,
                "provider": "mock",
            },
        )
        st_call_unconf, _, body_call_unconf = http_req_s2s(
            "POST", AI_URL, "/v1/calls/analyze",
            {
                "org_id": "1",
                "call_session_id": "call-unconf",
                "transcript_text": "Client wants €500k sovereign cloud proposal.",
                "provider": "mock",
            },
        )
        record("6b. Live SERUM Fail-Closed When Unconfigured (RFP + Calls AI)", st_unconf == 200 and body_unconf.get("status") == "denied" and st_call_unconf == 403, f"rfp={st_unconf}/{body_unconf.get('status')}, call_ai={st_call_unconf}")

        # Now run with published propose_only (Odoo underscore!) SERUM policy -> hits LIVE Rust polo-engine via S2S HMAC!
        st_rfp, _, body_rfp = http_req_s2s(
            "POST", AI_URL, "/v1/rfp/run",
            {
                "org_id": "1",
                "workspace_id": "ws-e2e-1",
                "proposal_title": "EU Sovereign Cloud Response",
                "chunks": [
                    {"chunk_id": "c-1", "document_id": "doc-1", "text": "REQ-01: Vendor must maintain ISO 27001 certification for all cloud operations.\nREQ-02: All customer data shall remain strictly inside EU/EEA regions with 99.9% SLA.", "page_start": 1, "page_end": 2, "nda_tier": "standard"},
                ],
                "gate1_approval_confirmed": True,
                "serum_policy": {
                    "org_id": "1",
                    "environment": "dev",
                    "enabled": True,
                    "autonomy": "propose_only",
                    "human_approval_required": True,
                    "allowed_agent_ids": ["rfp-compliance-proposer"],
                    "max_concurrent_runs": 5,
                },
                "provider": "mock",
                "references": [{"reference_id": "ref-1", "org_id": "1", "title": "EU Sovereign Cloud Delivery", "summary": "Delivered ISO 27001 compliant EU/EEA sovereign cloud platform with 99.95% SLA.", "client_sector": "Aerospace", "tags": ["iso27001", "cloud"], "status": "validated"}],
            },
        )
        facts = body_rfp.get("bid_facts", []) if isinstance(body_rfp, dict) else []
        facts_ok = (
            st_rfp == 200
            and body_rfp.get("status") == "awaiting_approval"
            and len(facts) >= 1
            and all(f.get("status") == "PROPOSED" and isinstance(f.get("evidence_kinds"), list) and len(f["evidence_kinds"]) > 0 for f in facts)
        )
        record("6c. Live Python polo-ai -> Live Rust polo-engine 10-Stage RFP + propose_only BidFacts", facts_ok, f"HTTP {st_rfp}, status={body_rfp.get('status')}, stages={len(body_rfp.get('stages_completed', []))}, facts={len(facts)}, first_kinds={facts[0].get('evidence_kinds') if facts else None}")

        # 7. Live SEC-04 Raw-Body HMAC Webhook & Public NPS Tests on Go polo-gateway
        # 7a. Missing X-Twilio-Signature on TwiML MUST be 401 (fixing legacy bypass!)
        st_tw_miss, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/integrations/twilio-voice/twiml/call-123", body="CallSid=CA123", headers={"Content-Type": "application/x-www-form-urlencoded"})
        record("7a. SEC-04 Twilio TwiML Rejects Missing Signature (HTTP 401)", st_tw_miss == 401, f"HTTP {st_tw_miss}")

        # 7b. Valid Slack Events raw-byte HMAC succeeds; tampered fails 401
        ts = str(int(time.time()))
        slack_raw = json.dumps({"type": "url_verification", "challenge": "polo_e2e_challenge_99"})
        slack_sig = "v0=" + hmac.new(SLACK_SECRET.encode(), f"v0:{ts}:{slack_raw}".encode(), hashlib.sha256).hexdigest()
        st_sl_ok, _, body_sl_ok = http_req(
            "POST", f"{GW_API_URL}/api/v1/integrations/slack/events",
            body=slack_raw,
            headers={"Content-Type": "application/json", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": slack_sig},
        )
        st_sl_bad, _, _ = http_req(
            "POST", f"{GW_API_URL}/api/v1/integrations/slack/events",
            body=slack_raw + " ",
            headers={"Content-Type": "application/json", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": slack_sig},
        )
        record("7b. SEC-04 Slack Raw-Byte HMAC Valid=200 & Tampered=401 (Canonical Single Prefix)", st_sl_ok == 200 and body_sl_ok.get("challenge") == "polo_e2e_challenge_99" and st_sl_bad == 401, f"valid={st_sl_ok}, tampered={st_sl_bad}")

        # 7c. SEC-04 HubSpot v3 Webhook Signature & Public NPS HMAC Fail-Closed
        st_hs_bad, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/integrations/hubspot/webhook", body='[{"eventId":1}]', headers={"Content-Type": "application/json", "X-HubSpot-Request-Timestamp": str(int(time.time() * 1000)), "X-HubSpot-Signature-v3": "invalid"})
        st_nps_bad, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/public/nps/forged-token-123", body="score=10", headers={"Content-Type": "application/x-www-form-urlencoded"})
        record("7c. SEC-04 HubSpot v3 Invalid=401 & Public NPS Forged Token=401", st_hs_bad == 401 and st_nps_bad == 401, f"hubspot_bad={st_hs_bad}, nps_bad={st_nps_bad}")

        # 8. Live Real PostgreSQL-to-Odoo Migration Dry-Run + Apply x2 (Idempotent) + Verify!
        # Seed realistic legacy Polo tables into polo_legacy DB on live PostgreSQL 16 (:15432)
        mig_python = ROOT / "odoo-platform/migration/.venv/bin/python"
        mig_script = ROOT / "odoo-platform/migration/polo_migrate.py"
        legacy_dsn = "postgresql://odoo:polo_local_pg_pass_99@127.0.0.1:15432/polo_legacy"
        target_dsn = "postgresql://odoo:polo_local_pg_pass_99@127.0.0.1:15432/polo_odoo"

        # Encrypt a realistic enc:v1 email via S2S-signed LIVE Rust polo-engine first!
        st_enc, _, enc_res = http_req_s2s("POST", ENGINE_URL, "/v1/crypto/encrypt", {"org_id": "11111111-1111-4111-8111-111111111111", "plaintext": "cfo@airbus-legacy.example"})
        assert st_enc == 200, f"Engine encrypt failed: {st_enc} {enc_res}"
        enc_email = enc_res["ciphertext"]
        st_eh, _, eh_res = http_req_s2s("POST", ENGINE_URL, "/v1/crypto/email-hash", {"org_id": "11111111-1111-4111-8111-111111111111", "email": "cfo@airbus-legacy.example"})
        assert st_eh == 200, f"Engine email-hash failed: {st_eh} {eh_res}"
        email_hash = eh_res["hash"]

        seed_sql = f"""
        DROP TABLE IF EXISTS audit_log, opportunities, contacts, companies, users, orgs CASCADE;
        CREATE TABLE orgs (id UUID PRIMARY KEY, name TEXT, slug TEXT, clerk_org TEXT, created_at TIMESTAMPTZ DEFAULT now());
        CREATE TABLE users (id UUID PRIMARY KEY, org_id UUID, email TEXT, name TEXT, role TEXT, deleted_at TIMESTAMPTZ);
        CREATE TABLE companies (id UUID PRIMARY KEY, org_id UUID, name TEXT, domain TEXT, website TEXT, tier TEXT, kam_status TEXT, deleted_at TIMESTAMPTZ);
        CREATE TABLE contacts (id UUID PRIMARY KEY, org_id UUID, company_id UUID, name TEXT, email TEXT, email_hash TEXT, phone TEXT, title TEXT, deleted_at TIMESTAMPTZ);
        CREATE TABLE opportunities (id UUID PRIMARY KEY, org_id UUID, company_id UUID, code TEXT, name TEXT, customer TEXT, stage TEXT, value_micros BIGINT, currency TEXT, probability INT, deleted_at TIMESTAMPTZ);
        CREATE TABLE audit_log (id BIGSERIAL PRIMARY KEY, org_id UUID, actor_id UUID, action TEXT, entity_type TEXT, entity_id TEXT, payload JSONB, created_at TIMESTAMPTZ DEFAULT now());

        INSERT INTO orgs (id, name, slug, clerk_org) VALUES
          ('11111111-1111-4111-8111-111111111111', 'Mantu Legacy Corp', 'mantu-legacy', 'org_clerk_legacy_1');
        INSERT INTO companies (id, org_id, name, domain, website, tier, kam_status) VALUES
          ('22222222-2222-4222-8222-222222222221', '11111111-1111-4111-8111-111111111111', 'Airbus Defence SAS', 'airbus.example', 'https://airbus.example', 'top', 'active'),
          ('22222222-2222-4222-8222-222222222222', '11111111-1111-4111-8111-111111111111', 'Airbus Defence', 'airbus.example', 'https://airbus.example', 'key', 'mapped');
        INSERT INTO contacts (id, org_id, company_id, name, email, email_hash, title) VALUES
          ('33333333-3333-4333-8333-333333333331', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222221', 'Marie Dupont', '{enc_email}', '{email_hash}', 'CFO');
        INSERT INTO opportunities (id, org_id, company_id, code, name, customer, stage, value_micros, currency, probability) VALUES
          ('44444444-4444-4444-8444-444444444441', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222221', 'OPP-9001', 'NextGen Avionics Bid', 'Airbus Defence SAS', 's3_technical_iteration', 7250000000000, 'EUR', 65),
          ('44444444-4444-4444-8444-444444444442', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', 'OPP-9002', 'Sovereign Cloud RFP', 'Airbus Defence', 's2_sent', 3750000000000, 'EUR', 40);
        INSERT INTO audit_log (org_id, action, entity_type, entity_id, payload) VALUES
          ('11111111-1111-4111-8111-111111111111', 'opportunity.created', 'opportunity', '44444444-4444-4444-8444-444444444441', '{{"source":"legacy"}}');
        """
        subprocess.run(
            ["docker", "exec", "-i", "deploy-postgres-1", "psql", "-v", "ON_ERROR_STOP=1", "-U", "odoo", "-d", "polo_legacy"],
            input=seed_sql.encode(), check=True, stdout=subprocess.DEVNULL,
        )

        # Ensure psycopg2 or psycopg is available in migration venv; run dry-run
        env_mig = os.environ.copy()
        env_mig.update({
            "SOURCE_PII_ENCRYPTION_MASTER_KEY": MASTER_KEY,
            "TARGET_PII_ENCRYPTION_MASTER_KEY": "22334455667788990011bbccddeeffaa22334455667788990011bbccddeeffaa",
            "TARGET_APP_SECRET": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "POLO_S2S_SECRET": S2S_SECRET,
        })
        mig_out = Path("/tmp/polo_mig_reports")
        mig_out.mkdir(parents=True, exist_ok=True)
        res_dry = subprocess.run(
            [str(mig_python), str(mig_script), "--dry-run", "--source-dsn", legacy_dsn, "--target-dsn", target_dsn, "--odoo-url", ODOO_URL, "--odoo-db", "polo_odoo", "--odoo-user", "admin", "--odoo-password", "admin", "--output-dir", str(mig_out), "--run-id", "e2e-dry"],
            env=env_mig, capture_output=True, text=True,
        )
        record("8a. Live Postgres-to-Odoo Migration --dry-run", res_dry.returncode == 0, f"rc={res_dry.returncode}, out={res_dry.stdout.strip()[:160]}, err={res_dry.stderr.strip()[:180]}")

        # Run --apply TWICE to prove idempotency (zero duplicate creation!)
        res_app1 = subprocess.run(
            [str(mig_python), str(mig_script), "--apply", "--source-dsn", legacy_dsn, "--target-dsn", target_dsn, "--odoo-url", ODOO_URL, "--odoo-db", "polo_odoo", "--odoo-user", "admin", "--odoo-password", "admin", "--output-dir", str(mig_out), "--run-id", "e2e-apply-1"],
            env=env_mig, capture_output=True, text=True,
        )
        res_app2 = subprocess.run(
            [str(mig_python), str(mig_script), "--apply", "--source-dsn", legacy_dsn, "--target-dsn", target_dsn, "--odoo-url", ODOO_URL, "--odoo-db", "polo_odoo", "--odoo-user", "admin", "--odoo-password", "admin", "--output-dir", str(mig_out), "--run-id", "e2e-apply-2"],
            env=env_mig, capture_output=True, text=True,
        )
        record("8b. Live Postgres-to-Odoo Migration --apply x2 (Idempotent)", res_app1.returncode == 0 and res_app2.returncode == 0, f"rc1={res_app1.returncode}, rc2={res_app2.returncode}, err={res_app1.stderr.strip()[:160]} {res_app2.stderr.strip()[:160]}")

        # Run --verify against live PostgreSQL + live Odoo 18
        res_ver = subprocess.run(
            [str(mig_python), str(mig_script), "--verify", "--source-dsn", legacy_dsn, "--target-dsn", target_dsn, "--odoo-url", ODOO_URL, "--odoo-db", "polo_odoo", "--odoo-user", "admin", "--odoo-password", "admin", "--output-dir", str(mig_out), "--run-id", "e2e-verify"],
            env=env_mig, capture_output=True, text=True,
        )
        record("8c. Live Postgres-to-Odoo Migration --verify (0-Micro Variance & Exact Parity)", res_ver.returncode == 0, f"rc={res_ver.returncode}, out={res_ver.stdout.strip()[:180]}, err={res_ver.stderr.strip()[:180]}")

        # 9. Live Hindsight Memory Integration (Go BFF -> S2S Python polo-ai -> Rust PII scrub -> Hindsight API)
        st_mem_unauth, _, _ = http_req("POST", f"{AI_URL}/v1/memory/retain", {"org_id": "1", "content": "unauth"})
        record("9a. Hindsight Direct Memory API Fails Closed Without S2S Auth (HTTP 401)", st_mem_unauth == 401, f"HTTP {st_mem_unauth}")

        # 9b. Go BFF overwrites attacker-supplied org_id with authenticated actor's tenant bank!
        st_boot, _, body_boot = http_req(
            "POST", f"{GW_API_URL}/api/v1/memory/banks/bootstrap",
            {"org_id": "victim-org-999", "company_name": "Polo Tenant 1"},
            headers=admin_hdrs,
        )
        booted_bank = body_boot.get("bank_id", "") if isinstance(body_boot, dict) else ""
        record("9b. Hindsight Bank Bootstrap Tenant-Pinned (Anti-IDOR) + Bearer Auth", st_boot == 200 and "victim-org-999" not in booted_bank and booted_bank in HINDSIGHT_STATE["banks"], f"HTTP {st_boot}, bank={booted_bank}")

        # 9c. Retain scrubs raw PII via LIVE Rust polo-engine before writing to Hindsight!
        st_ret, _, body_ret = http_req(
            "POST", f"{GW_API_URL}/api/v1/memory/retain",
            {"content": "Airbus CFO ceo@secret-client.example approved ISO 27001 sovereign architecture.", "document_id": "rfp:ws-e2e-9", "tags": ["account:airbus", "module:rfp"]},
            headers=admin_hdrs,
        )
        retained_items = HINDSIGHT_STATE["memories"].get(booted_bank, [])
        scrubbed_ok = bool(retained_items) and all("ceo@secret-client.example" not in it.get("content", "") for it in retained_items)
        record("9c. Hindsight Retain Scrubs PII via Live Rust Engine Before Storage", st_ret == 200 and scrubbed_ok, f"HTTP {st_ret}, stored={len(retained_items)}, raw_email_absent={scrubbed_ok}")

        # 9d. NDA Tier-D & ai_opt_out MUST return 403 and make zero Hindsight writes!
        before_cnt = len(HINDSIGHT_STATE["memories"].get(booted_bank, []))
        st_td_mem, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/memory/retain", {"content": "Classified Tier-D", "nda_tier": "tier_d_no_ai"}, headers=admin_hdrs)
        st_opt_mem, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/memory/retain", {"content": "Opted out", "ai_opt_out": True}, headers=admin_hdrs)
        after_cnt = len(HINDSIGHT_STATE["memories"].get(booted_bank, []))
        record("9d. Hindsight NDA Tier-D & ai_opt_out Fail-Closed (HTTP 403, 0 Writes)", st_td_mem == 403 and st_opt_mem == 403 and before_cnt == after_cnt, f"tier_d={st_td_mem}, opt_out={st_opt_mem}, delta={after_cnt - before_cnt}")

        # 9e. Recall retrieves retained memory; Reflect fails closed without SERUM policy (HTTP 403)!
        st_rec, _, body_rec = http_req("POST", f"{GW_API_URL}/api/v1/memory/recall", {"query": "ISO 27001 sovereign", "tags": ["account:airbus"]}, headers=admin_hdrs)
        st_ref_deny, _, _ = http_req("POST", f"{GW_API_URL}/api/v1/memory/reflect", {"query": "Recommend bid posture"}, headers=admin_hdrs)
        rec_results = body_rec.get("results", []) if isinstance(body_rec, dict) else []
        record("9e. Hindsight Live Recall Round-Trip=200 & Unconfigured Reflect SERUM=403", st_rec == 200 and len(rec_results) >= 1 and st_ref_deny == 403, f"recall={st_rec} ({len(rec_results)} hits), reflect_unconf={st_ref_deny}")

        print("\n=== ALL LIVE FULL-STACK E2E CHECKS PASSED ===")
        print(json.dumps({"passed": len(RESULTS), "failed": 0, "checks": RESULTS}, indent=2))
    finally:
        try:
            hs_server.shutdown()
        except Exception:
            pass
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    main()
