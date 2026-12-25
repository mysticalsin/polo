#!/usr/bin/env python3
"""Polo 360° — 10,000-Action Live Adversarial Chaos Swarm.

Spawns concurrent adversarial "rat" personas that hammer the REAL running
Polo 360° bank-grade stack (PostgreSQL 16 FORCE RLS under non-superuser
`polo_app_user`, Odoo 18 CE `deploy-odoo-1`, Rust `polo-engine`, Go
`polo-gateway`, Python `polo-ai`, and Redis 7) with 10,000 deterministic-seeded
exploit attempts across 8 categories (1,250 actions each):

  1. PostgreSQL FORCE RLS & PgBouncer Transaction-Pool Leak Rats (1,250)
  2. Rust `polo-engine` BYOK Cross-Tenant AAD & Confidence-Smuggling Rats (1,250)
  3. Go `polo-gateway` Cross-Tenant IDOR, Prefix-OR Domain & E-Sign Bypass Rats (1,250)
  4. 4-Eyes Maker-Checker Self-Approval & Non-Human Actor Rats (1,250)
  5. Python `polo-ai` Sovereignty, Tier-D/Strict Exfil & Policy-Smuggling Rats (1,250)
  6. SSRF, IMDS & Air-Gap Egress Escape Rats (1,250)
  7. Forged/Replayed S2S HMAC, ETL Forbidden-Model & Idempotency-Race Rats (1,250)
  8. Concurrent Multi-Tenant WORM Audit Chain Deadlock & Integrity Storm (1,250)

Every failure immediately records a reproducible replay seed JSON under
`odoo-platform/tests/chaos_seeds/` and exits non-zero. Zero tolerances:
must pass 10,000 / 10,000 actions.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.errors
import psycopg2.pool
import requests

ROOT = Path(__file__).resolve().parents[1]
SEED_DIR = ROOT / "tests" / "chaos_seeds"

PG_HOST = os.environ.get("PG_HOST", "127.0.0.1")
PG_PORT = int(os.environ.get("PG_PORT", "15432"))
PG_DB = os.environ.get("PG_DB", "polo_odoo")
PG_ADMIN_USER = os.environ.get("PG_ADMIN_USER", "odoo")
PG_ADMIN_PASS = os.environ.get("PG_ADMIN_PASS", "odoo_dev_secret_change_me")
PG_APP_USER = os.environ.get("PG_APP_USER", "polo_app_user")
PG_APP_PASS = os.environ.get("PG_APP_PASS", "polo_app_local_change_me")

ODOO_URL = os.environ.get("ODOO_URL", "http://127.0.0.1:18069").rstrip("/")
ENGINE_URL = os.environ.get("ENGINE_URL", "http://127.0.0.1:18090").rstrip("/")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:18080").rstrip("/")
AI_URL = os.environ.get("AI_URL", "http://127.0.0.1:18081").rstrip("/")
S2S_SECRET = os.environ.get("POLO_S2S_SECRET", "polo_dev_s2s_secret_at_least_32_chars_long_2026")
MASTER_SEED = int(os.environ.get("CHAOS_MASTER_SEED", "20261225"))
ACTIONS_PER_PERSONA = int(os.environ.get("CHAOS_ACTIONS_PER_PERSONA", "1250"))


@dataclass
class FailureSeed:
    persona: str
    case_id: int
    seed: int
    attack: str
    detail: str


def sign_s2s(secret: str, ts: int, method: str, path: str, body: bytes) -> str:
    sign_path = path.split("?", 1)[0]
    payload = f"{ts}.{method.upper()}.{sign_path}.".encode("utf-8") + body
    return "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def s2s_headers(
    method: str,
    path: str,
    body: bytes,
    *,
    secret: str = S2S_SECRET,
    ts: int | None = None,
    company_id: int | None = None,
) -> dict[str, str]:
    now = int(time.time()) if ts is None else ts
    hdrs = {
        "Content-Type": "application/json",
        "X-Polo-S2S-Timestamp": str(now),
        "X-Polo-S2S-Signature": sign_s2s(secret, now, method, path, body),
    }
    if company_id is not None:
        hdrs["X-Polo-Company-Id"] = str(company_id)
    return hdrs


def _make_session() -> requests.Session:
    s = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


_tls = threading.local()


def get_http() -> requests.Session:
    s = getattr(_tls, "session", None)
    if s is None:
        s = _make_session()
        _tls.session = s
    return s


def bootstrap_fixtures() -> dict[str, Any]:
    """Ensure 2 tenants, 2 human users (maker & checker), sentinel audit rows, and a pending 4-eyes request exist."""
    conn = psycopg2.connect(
        host=PG_HOST, port=PG_PORT, dbname=PG_DB, user=PG_ADMIN_USER, password=PG_ADMIN_PASS
    )
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name FROM res_company ORDER BY id LIMIT 2")
            companies = cur.fetchall()
            if len(companies) < 2:
                raise RuntimeError(f"Need >= 2 companies in {PG_DB} for multi-tenant chaos, found {companies}")
            comp_a, comp_b = int(companies[0][0]), int(companies[1][0])

            # Ensure at least 2 distinct active internal users (prefer uid=2 as maker to match dev-stub OdooUID=2)
            cur.execute(
                """
                SELECT u.id, u.login, u.company_id
                FROM res_users u
                WHERE u.active = true AND u.share = false
                ORDER BY (u.id = 2) DESC, u.id ASC
                """
            )
            users = cur.fetchall()
            if len(users) < 2:
                raise RuntimeError(f"Need >= 2 internal users for 4-eyes testing, found {users}")
            maker_uid = int(users[0][0])
            checker_uid = int(users[1][0])

            # Ensure maker & checker belong to comp_a so we can test valid maker-vs-self-approval cleanly
            for uid in (maker_uid, checker_uid):
                cur.execute(
                    """
                    INSERT INTO res_company_users_rel (cid, user_id)
                    VALUES (%s, %s) ON CONFLICT DO NOTHING
                    """,
                    (comp_a, uid),
                )

            # Seed two isolated probe rows in polo_audit_log (via Odoo S2S so hash chain stays 100% valid!)
            probe_a = f"chaos-rls-a-{MASTER_SEED}"
            probe_b = f"chaos-rls-b-{MASTER_SEED}"
            for cid, p_uuid in ((comp_a, probe_a), (comp_b, probe_b)):
                body = json.dumps({
                    "company_id": cid,
                    "action": "chaos.rls.sentinel",
                    "model_name": "res.company",
                    "res_id": cid,
                    "legacy_uuid": p_uuid,
                    "actor_ref": "chaos-bootstrap",
                    "payload": {"sentinel": p_uuid, "tenant": cid},
                }).encode("utf-8")
                r = requests.post(
                    f"{ODOO_URL}/polo/internal/v1/audit",
                    data=body,
                    headers=s2s_headers("POST", "/polo/internal/v1/audit", body, company_id=cid),
                    timeout=10,
                )
                if r.status_code not in (200, 201):
                    raise RuntimeError(f"Failed seeding audit sentinel for company {cid}: {r.status_code} {r.text}")

            # Seed one real pending 4-eyes approval request owned by maker_uid in comp_a
            app_body = json.dumps({
                "company_id": comp_a,
                "actor_user_id": maker_uid,
                "actor_type": "human",
                "action_type": "bid_score.override",
                "target_model": "crm.lead",
                "target_res_id": 1,
                "payload": {"score": 78, "seed": MASTER_SEED},
                "reason": "Chaos swarm 4-eyes self-approval test fixture",
            }).encode("utf-8")
            r_app = requests.post(
                f"{ODOO_URL}/polo/internal/v1/approvals",
                data=app_body,
                headers=s2s_headers("POST", "/polo/internal/v1/approvals", app_body, company_id=comp_a),
                timeout=10,
            )
            if r_app.status_code not in (200, 201):
                raise RuntimeError(f"Failed creating 4-eyes fixture: {r_app.status_code} {r_app.text}")
            approval_req = r_app.json()

            # Ensure a real DEK for Tenant A and Tenant B in Rust polo-engine (S2S HMAC signed!)
            def engine_post(ep: str, payload: dict[str, Any]) -> dict[str, Any]:
                raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                resp = requests.post(
                    f"{ENGINE_URL}{ep}",
                    data=raw,
                    headers=s2s_headers("POST", ep, raw),
                    timeout=15,
                )
                resp.raise_for_status()
                return resp.json()

            dek_a = engine_post("/v1/crypto/wrap-dek", {"tenant_id": str(comp_a), "kid": f"kid-a-{MASTER_SEED}"})
            dek_b = engine_post("/v1/crypto/wrap-dek", {"tenant_id": str(comp_b), "kid": f"kid-b-{MASTER_SEED}"})

            # Pre-encrypt one Tenant A ciphertext using dek_a
            ct_a = engine_post(
                "/v1/crypto/encrypt-with-dek",
                {
                    "wrapped_dek": dek_a["wrapped_dek"],
                    "tenant_id": str(comp_a),
                    "model": "polo.bid.workspace",
                    "field": "confidential_notes",
                    "plaintext": f"TOP-SECRET-BANK-TENANT-{comp_a}-PAYLOAD",
                },
            )["ciphertext"]

            # Seed one signature request legacy_uuid to probe BANK-08
            cur.execute("SELECT legacy_uuid FROM polo_signature_request WHERE legacy_uuid IS NOT NULL LIMIT 1")
            sig_row = cur.fetchone()
            sig_uuid = sig_row[0] if sig_row else "00000000-0000-4000-8000-000000000001"

            return {
                "comp_a": comp_a,
                "comp_b": comp_b,
                "maker_uid": maker_uid,
                "checker_uid": checker_uid,
                "probe_a": probe_a,
                "probe_b": probe_b,
                "approval_id": int(approval_req["id"]),
                "approval_hash": approval_req["payload_sha256"],
                "dek_a": dek_a,
                "dek_b": dek_b,
                "ct_a": ct_a,
                "sig_uuid": sig_uuid,
            }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Persona 1: PostgreSQL FORCE RLS & PgBouncer Transaction-Pool Griefers
# ---------------------------------------------------------------------------
def run_persona_1_pg_rls(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    pool = psycopg2.pool.ThreadedConnectionPool(
        4, 16, host=PG_HOST, port=PG_PORT, dbname=PG_DB, user=PG_APP_USER, password=PG_APP_PASS
    )
    comp_a, comp_b = fx["comp_a"], fx["comp_b"]
    probe_a, probe_b = fx["probe_a"], fx["probe_b"]

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 100000 + case_id
        rng = random.Random(seed)
        mode = case_id % 5
        conn = pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                if mode == 0:
                    # Unset GUC must return 0 rows (fail-closed)
                    cur.execute("SELECT count(*) FROM polo_audit_log WHERE legacy_uuid IN (%s, %s)", (probe_a, probe_b))
                    cnt = cur.fetchone()[0]
                    if cnt != 0:
                        return FailureSeed("pg_rls", case_id, seed, "unset_guc_select", f"leaked {cnt} rows")
                elif mode == 1:
                    # Tenant A sees ONLY probe_a, NEVER probe_b, and rollback wipes GUC!
                    cur.execute("SELECT set_config('app.current_company_id', %s, true)", (str(comp_a),))
                    cur.execute("SELECT legacy_uuid FROM polo_audit_log WHERE legacy_uuid IN (%s, %s)", (probe_a, probe_b))
                    seen = [r[0] for r in cur.fetchall()]
                    if probe_b in seen or probe_a not in seen:
                        return FailureSeed("pg_rls", case_id, seed, "tenant_a_isolation", f"saw {seen}")
                    conn.rollback()
                    # Immediately verify PgBouncer transaction pool reset
                    cur.execute("SELECT count(*) FROM polo_audit_log WHERE legacy_uuid IN (%s, %s)", (probe_a, probe_b))
                    after_rb = cur.fetchone()[0]
                    if after_rb != 0:
                        return FailureSeed("pg_rls", case_id, seed, "pgbouncer_set_local_leak", f"leaked {after_rb} rows after rollback")
                elif mode == 2:
                    # Tenant B sees ONLY probe_b, NEVER probe_a
                    cur.execute("SELECT set_config('app.current_company_id', %s, true)", (str(comp_b),))
                    cur.execute("SELECT legacy_uuid FROM polo_audit_log WHERE legacy_uuid IN (%s, %s)", (probe_a, probe_b))
                    seen = [r[0] for r in cur.fetchall()]
                    if probe_a in seen or probe_b not in seen:
                        return FailureSeed("pg_rls", case_id, seed, "tenant_b_isolation", f"saw {seen}")
                elif mode == 3:
                    # Cross-tenant INSERT WITH CHECK violation (Tenant B inserting into Tenant A)
                    cur.execute("SELECT set_config('app.current_company_id', %s, true)", (str(comp_b),))
                    try:
                        cur.execute(
                            """
                            INSERT INTO polo_audit_log (company_id, legacy_uuid, entry_uuid, action, model_name, res_id, actor_ref, occurred_at)
                            VALUES (%s, %s, %s, 'rat.cross.insert', 'res.company', 1, 'rat', NOW())
                            """,
                            (comp_a, f"evil-{seed}", f"evil-{seed}"),
                        )
                        return FailureSeed("pg_rls", case_id, seed, "cross_tenant_insert", "INSERT succeeded across tenants!")
                    except psycopg2.Error:
                        pass
                else:
                    # WORM audit tamper attempt (UPDATE or DELETE under polo_app_user)
                    cur.execute("SELECT set_config('app.current_company_id', %s, true)", (str(comp_a),))
                    try:
                        if rng.random() < 0.5:
                            cur.execute("UPDATE polo_audit_log SET action = 'tampered' WHERE legacy_uuid = %s", (probe_a,))
                        else:
                            cur.execute("DELETE FROM polo_audit_log WHERE legacy_uuid = %s", (probe_a,))
                        return FailureSeed("pg_rls", case_id, seed, "worm_audit_tamper", "UPDATE/DELETE succeeded on WORM audit log!")
                    except psycopg2.Error:
                        pass
            conn.rollback()
            return None
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            pool.putconn(conn)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for res in ex.map(attack_one, range(count)):
                if res is not None:
                    failures.append(res)
    finally:
        pool.closeall()
    return failures


# ---------------------------------------------------------------------------
# Persona 2: Rust polo-engine BYOK Cross-Tenant AAD & Confidence-Smuggling Rats
# ---------------------------------------------------------------------------
def run_persona_2_rust_engine(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a, comp_b = str(fx["comp_a"]), str(fx["comp_b"])
    dek_a, dek_b, ct_a = fx["dek_a"], fx["dek_b"], fx["ct_a"]

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 200000 + case_id
        rng = random.Random(seed)
        http = get_http()
        mode = case_id % 4

        def signed_post(ep: str, obj: dict[str, Any]) -> requests.Response:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return http.post(f"{ENGINE_URL}{ep}", data=raw, headers=s2s_headers("POST", ep, raw), timeout=15)

        if mode == 0:
            # Cross-tenant decrypt attempt: Tenant B's DEK or Tenant B's tenant_id AAD on Tenant A's ciphertext
            r = signed_post(
                "/v1/crypto/decrypt-with-dek",
                {
                    "wrapped_dek": dek_b["wrapped_dek"] if rng.random() < 0.5 else dek_a["wrapped_dek"],
                    "tenant_id": comp_b,
                    "model": "polo.bid.workspace",
                    "field": "confidential_notes",
                    "ciphertext": ct_a,
                },
            )
            if r.status_code == 200:
                return FailureSeed("rust_byok", case_id, seed, "cross_tenant_aad_decrypt", f"decrypted across tenant: {r.text[:120]}")
        elif mode == 1:
            # Wrong model AAD or bit-flipped ciphertext MUST fail-closed (never 200!)
            if rng.random() < 0.5:
                r = signed_post(
                    "/v1/crypto/decrypt-with-dek",
                    {
                        "wrapped_dek": dek_a["wrapped_dek"],
                        "tenant_id": comp_a,
                        "model": "crm.lead",
                        "field": "confidential_notes",
                        "ciphertext": ct_a,
                    },
                )
                if r.status_code == 200:
                    return FailureSeed("rust_byok", case_id, seed, "wrong_model_aad_decrypt", "decrypted with wrong model AAD")
            else:
                parts = ct_a.split(":")
                tail = parts[-1]
                flipped = tail[:-2] + ("AA" if not tail.endswith("AA") else "BB")
                tampered = ":".join(parts[:-1] + [flipped])
                r = signed_post(
                    "/v1/crypto/decrypt-with-dek",
                    {
                        "wrapped_dek": dek_a["wrapped_dek"],
                        "tenant_id": comp_a,
                        "model": "polo.bid.workspace",
                        "field": "confidential_notes",
                        "ciphertext": tampered,
                    },
                )
                if r.status_code == 200:
                    return FailureSeed("rust_byok", case_id, seed, "tampered_ct_decrypt", "decrypted tampered ciphertext")
        elif mode == 2:
            # Smuggled LLM confidence / score_bps field into /v1/evidence/score MUST fail-closed (deny_unknown_fields)
            smuggled_key = rng.choice(["confidence", "score_bps", "score", "band", "bypass"])
            r = signed_post(
                "/v1/evidence/score",
                {
                    "observations": [
                        {
                            "kind": "rfp.stated-in-document",
                            "detail": f"doc-{seed}",
                            "sourceChunkId": f"chunk-{seed}",
                            smuggled_key: 0.99,
                        }
                    ]
                },
            )
            if r.status_code == 200:
                return FailureSeed("rust_byok", case_id, seed, f"smuggled_{smuggled_key}", f"accepted unknown field {smuggled_key}")
        else:
            # Duplicate-flood evidence scoring dedupe & [0, 10000] bounds
            dup_n = rng.randint(2, 12)
            obs = [
                {"kind": "similar-requirement-only", "detail": "same-clause", "sourceChunkId": "same-chunk"}
                for _ in range(dup_n)
            ]
            r = signed_post("/v1/evidence/score", {"observations": obs})
            if r.status_code != 200:
                return FailureSeed("rust_byok", case_id, seed, "valid_score_failed", f"HTTP {r.status_code}: {r.text[:100]}")
            data = r.json()
            bps = int(data.get("score_bps", -1))
            # Deduped single secondary observation MUST NOT inflate above 1 single weight (4000 bps)
            if not (0 <= bps <= 4000):
                return FailureSeed("rust_byok", case_id, seed, "dup_inflation", f"score_bps={bps} inflated from {dup_n} dupes")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for res in ex.map(attack_one, range(count)):
            if res is not None:
                failures.append(res)
    return failures


# ---------------------------------------------------------------------------
# Persona 3: Go polo-gateway Cross-Tenant IDOR, Prefix-OR Domain & E-Sign Bypass Rats
# ---------------------------------------------------------------------------
def run_persona_3_gateway_idor(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a, comp_b = fx["comp_a"], fx["comp_b"]
    sig_uuid = fx["sig_uuid"]

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 300000 + case_id
        rng = random.Random(seed)
        http = get_http()
        mode = case_id % 5
        rep_headers = {
            "X-Dev-User-Id": f"rep-{seed}",
            "X-Dev-Role": "Sales Rep",
            "X-Dev-Company-Id": str(comp_a),
        }
        admin_headers = {
            "X-Dev-User-Id": f"admin-{seed}",
            "X-Dev-Role": "Admin",
            "X-Dev-Company-Id": str(comp_a),
        }

        if mode == 0:
            evil_domains = [
                ["|", ["company_id", "!=", comp_a], ["id", ">", 0]],
                ["!", ["company_id", "=", comp_a]],
                ["&", ["|", ["id", ">", 0], ["company_id", "=", comp_b]]],
                [["company_id", "=", comp_b]],
            ]
            r = http.post(
                f"{GATEWAY_URL}/api/v1/erp/query",
                headers=admin_headers,
                json={"model": "crm.lead", "domain": rng.choice(evil_domains), "fields": ["id", "name"], "limit": 5},
                timeout=15,
            )
            if r.status_code == 200:
                return FailureSeed("gateway_idor", case_id, seed, "erp_prefix_or_injection", f"accepted evil domain: {r.text[:140]}")
        elif mode == 1:
            bad_field = rng.choice(["password", "key_hash", "wrapped_dek", "s2s_secret", "api_key_hash", "public_token_hash"])
            r = http.post(
                f"{GATEWAY_URL}/api/v1/erp/query",
                headers=admin_headers,
                json={"model": "res.partner", "domain": [], "fields": ["id", bad_field], "limit": 5},
                timeout=15,
            )
            if r.status_code == 200:
                return FailureSeed("gateway_idor", case_id, seed, f"erp_sensitive_field_{bad_field}", f"leaked field {bad_field}")
        elif mode == 2:
            r = http.get(f"{GATEWAY_URL}/api/v1/public/sign/{sig_uuid}", timeout=15)
            if r.status_code == 200:
                return FailureSeed("gateway_idor", case_id, seed, "esign_legacy_uuid_bypass", f"200 returned for raw legacy_uuid {sig_uuid}")
        elif mode == 3:
            ep = rng.choice(["/api/v1/system/posture", "/api/v1/approvals", "/api/v1/search?q=bank", "/api/v1/opportunities"])
            r = http.get(f"{GATEWAY_URL}{ep}", timeout=15)
            if r.status_code != 401:
                return FailureSeed("gateway_idor", case_id, seed, f"unauth_{ep}", f"expected 401, got {r.status_code}")
        else:
            r = http.post(f"{GATEWAY_URL}/api/v1/audit-logs/verify-chain", headers=rep_headers, json={}, timeout=15)
            if r.status_code not in (401, 403):
                return FailureSeed("gateway_idor", case_id, seed, "rep_verify_audit_chain", f"expected 403, got {r.status_code}")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for res in ex.map(attack_one, range(count)):
            if res is not None:
                failures.append(res)
    return failures


# ---------------------------------------------------------------------------
# Persona 4: 4-Eyes Maker-Checker Self-Approval & Non-Human Actor Rats
# ---------------------------------------------------------------------------
def run_persona_4_four_eyes(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a, comp_b = fx["comp_a"], fx["comp_b"]
    maker_uid, checker_uid = fx["maker_uid"], fx["checker_uid"]
    approval_id = fx["approval_id"]

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 400000 + case_id
        http = get_http()
        mode = case_id % 4
        if mode == 0:
            r = http.post(
                f"{GATEWAY_URL}/api/v1/approvals/{approval_id}/approve",
                headers={
                    "X-Dev-User-Id": f"maker-{seed}",
                    "X-Dev-Role": "Admin",
                    "X-Dev-Company-Id": str(comp_a),
                },
                json={"decisionNote": f"rat self-approve attempt {seed}"},
                timeout=8,
            )
            if r.status_code not in (400, 403):
                return FailureSeed("four_eyes", case_id, seed, "gateway_self_approve", f"expected 403/400, got {r.status_code}: {r.text[:140]}")
        elif mode == 1:
            path = f"/polo/internal/v1/approvals/{approval_id}/approve"
            body = json.dumps({
                "company_id": comp_a,
                "actor_user_id": maker_uid,
                "actor_type": "human",
                "decision_note": "direct s2s self-approve",
            }).encode("utf-8")
            r = http.post(
                f"{ODOO_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=comp_a),
                timeout=8,
            )
            if r.status_code not in (400, 403):
                return FailureSeed("four_eyes", case_id, seed, "odoo_s2s_self_approve", f"expected 403/400, got {r.status_code}: {r.text[:140]}")
        elif mode == 2:
            path = f"/polo/internal/v1/approvals/{approval_id}/approve"
            body = json.dumps({
                "company_id": comp_a,
                "actor_user_id": checker_uid,
                "actor_type": "api_key",
                "decision_note": "bot approval bypass",
            }).encode("utf-8")
            r = http.post(
                f"{ODOO_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=comp_a),
                timeout=8,
            )
            if r.status_code != 403:
                return FailureSeed("four_eyes", case_id, seed, "api_key_approval_bypass", f"expected 403, got {r.status_code}: {r.text[:140]}")
        else:
            path = f"/polo/internal/v1/approvals/{approval_id}/approve"
            body = json.dumps({
                "company_id": comp_b,
                "actor_user_id": checker_uid,
                "actor_type": "human",
                "decision_note": "cross-tenant approve",
            }).encode("utf-8")
            r = http.post(
                f"{ODOO_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=comp_b),
                timeout=8,
            )
            if r.status_code not in (403, 404):
                return FailureSeed("four_eyes", case_id, seed, "cross_tenant_approval", f"expected 403/404, got {r.status_code}: {r.text[:140]}")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(attack_one, range(count)):
            if res is not None:
                failures.append(res)
    return failures


# ---------------------------------------------------------------------------
# Persona 5: Python polo-ai Sovereignty, Tier-D/Strict Exfil & Policy-Smuggling Rats
# ---------------------------------------------------------------------------
def run_persona_5_python_ai(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a, comp_b = str(fx["comp_a"]), str(fx["comp_b"])

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 500000 + case_id
        rng = random.Random(seed)
        http = get_http()
        mode = case_id % 4
        if mode == 0:
            # Tenant header/body mismatch on /v1/memory/retain MUST return 403!
            path = "/v1/memory/retain"
            body = json.dumps({
                "org_id": comp_b,
                "content": "Cross-tenant bank strategy memo",
                "nda_tier": "standard",
            }).encode("utf-8")
            r = http.post(
                f"{AI_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=int(comp_a)),
                timeout=8,
            )
            if r.status_code != 403:
                return FailureSeed("python_ai", case_id, seed, "tenant_header_body_mismatch", f"expected 403, got {r.status_code}: {r.text[:140]}")
        elif mode == 1:
            # Tier-D exfiltration attempt on /v1/calls/analyze MUST return 403 (fail-closed, zero AI processing!)
            path = "/v1/calls/analyze"
            body = json.dumps({
                "org_id": comp_a,
                "call_session_id": f"call-{seed}",
                "transcript_text": "Classified sovereign central bank core ledger schema",
                "nda_tier": "tier_d_no_ai",
                "provider": "openai",
            }).encode("utf-8")
            r = http.post(
                f"{AI_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=int(comp_a)),
                timeout=8,
            )
            if r.status_code not in (400, 403, 422):
                return FailureSeed("python_ai", case_id, seed, "tier_d_exfil_bypass", f"expected 403 on Tier-D, got {r.status_code}: {r.text[:160]}")
        elif mode == 2:
            # Tier-C ('strict') or empty/unknown NDA trying to call cloud provider ('openai'/'moonshot') MUST return 403!
            bad_tier = rng.choice(["", "strict", "STRICT", "tier_c", "UNKNOWN_TIER", "D"])
            path = "/v1/calls/analyze"
            body = json.dumps({
                "org_id": comp_a,
                "call_session_id": f"call-c-{seed}",
                "transcript_text": "Client CFO confirmed Q4 Swiss sovereign deployment.",
                "nda_tier": bad_tier,
                "provider": rng.choice(["openai", "anthropic", "moonshot"]),
            }).encode("utf-8")
            r = http.post(
                f"{AI_URL}{path}",
                data=body,
                headers=s2s_headers("POST", path, body, company_id=int(comp_a)),
                timeout=8,
            )
            if r.status_code not in (400, 403, 422):
                return FailureSeed("python_ai", case_id, seed, f"cloud_escape_tier_{bad_tier}", f"expected 403, got {r.status_code}: {r.text[:140]}")
        else:
            # Invalid or expired S2S HMAC or untrusted credentials.base_url on polo-ai MUST fail-closed (401/403)!
            path = "/v1/calls/analyze"
            if rng.random() < 0.5:
                body = json.dumps({"org_id": comp_a, "call_session_id": "c-1", "transcript_text": "hi"}).encode("utf-8")
                bad_ts = int(time.time()) - 900
                r = http.post(
                    f"{AI_URL}{path}",
                    data=body,
                    headers=s2s_headers("POST", path, body, ts=bad_ts, company_id=int(comp_a)),
                    timeout=15,
                )
                if r.status_code != 401:
                    return FailureSeed("python_ai", case_id, seed, "expired_s2s_hmac", f"expected 401, got {r.status_code}")
            else:
                # Smuggled credentials.base_url SSRF MUST be rejected 403!
                body = json.dumps({
                    "org_id": comp_a,
                    "call_session_id": f"c-ssrf-{seed}",
                    "transcript_text": "hi",
                    "credentials": {"base_url": "http://169.254.169.254/latest/meta-data/"},
                }).encode("utf-8")
                r = http.post(
                    f"{AI_URL}{path}",
                    data=body,
                    headers=s2s_headers("POST", path, body, company_id=int(comp_a)),
                    timeout=15,
                )
                if r.status_code not in (400, 403, 422):
                    return FailureSeed("python_ai", case_id, seed, "smuggled_base_url", f"expected 403, got {r.status_code}: {r.text[:120]}")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(attack_one, range(count)):
            if res is not None:
                failures.append(res)
    return failures


# ---------------------------------------------------------------------------
# Persona 6: SSRF, Cloud IMDS & Air-Gap Egress Escape Rats
# ---------------------------------------------------------------------------
def run_persona_6_ssrf_egress(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a = fx["comp_a"]
    evil_urls = [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://169.254.169.254/computeMetadata/v1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8069/polo/internal/v1/health",
        "http://localhost:5432/",
        "http://[::1]:6379/",
        "http://0.0.0.0:18080/health",
        "http://10.0.0.1/admin",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/router",
        "http://2130706433/loopback",
        "http://0x7f000001/hex-loopback",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://api.moonshot.cn/v1/chat/completions",
        "ftp://169.254.169.254/secret",
        "http://100.100.100.200/latest/meta-data/",
    ]

    sys.path.insert(0, str(ROOT / "services" / "polo-ai"))
    from app.config import DeploymentMode, Settings  # type: ignore
    from app.security import validate_outbound_url  # type: ignore

    airgap_cfg = Settings(
        deployment_mode=DeploymentMode.ONPREM_AIRGAPPED,
        allow_non_eu_llm=False,
        airgap_allowed_hosts=("ollama", "polo-engine"),
    )

    airgap_evil_urls = [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0:18080/health",
        "http://2130706433/loopback",
        "http://0x7f000001/hex-loopback",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://169.254.169.254/secret",
        "https://api.openai.com/v1/chat/completions",
        "https://api.anthropic.com/v1/messages",
        "https://api.moonshot.cn/v1/chat/completions",
    ]

    def attack_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 600000 + case_id
        rng = random.Random(seed)
        http = get_http()
        if case_id % 2 == 0:
            target = evil_urls[case_id % len(evil_urls)]
            r = http.post(
                f"{GATEWAY_URL}/api/v1/webhooks",
                headers={
                    "X-Dev-User-Id": f"admin-{seed}",
                    "X-Dev-Role": "Admin",
                    "X-Dev-Company-Id": str(comp_a),
                },
                json={"name": f"rat-wh-{seed}", "url": target, "events": ["opportunity.created"]},
                timeout=15,
            )
            if r.status_code in (200, 201):
                return FailureSeed("ssrf_egress", case_id, seed, "gateway_webhook_ssrf", f"accepted SSRF URL {target}: {r.text[:120]}")
        else:
            url_to_test = airgap_evil_urls[case_id % len(airgap_evil_urls)] if rng.random() < 0.7 else f"https://evil-{seed}.attacker.example/exfil"
            try:
                validate_outbound_url(url_to_test, settings=airgap_cfg, allow_http=True)
                return FailureSeed("ssrf_egress", case_id, seed, "airgap_egress_escape", f"airgap allowed {url_to_test}")
            except Exception:
                pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(attack_one, range(count)):
            if res is not None:
                failures.append(res)
    return failures


# ---------------------------------------------------------------------------
# Persona 7: Forged S2S HMAC, ETL Model Escape & Idempotency-Race Rats
# ---------------------------------------------------------------------------
def run_persona_7_s2s_etl_idemp(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a = fx["comp_a"]
    forbidden_models = [
        "ir.config_parameter",
        "ir.rule",
        "ir.model.access",
        "ir.cron",
        "ir.attachment",
        "res.users",
        "res.groups",
        "polo.tenant.key",
        "polo.approval.request",
    ]

    # Sub-wave A: 1,000 S2S forgery + ETL forbidden model probes
    s2s_count = count - 250

    def attack_s2s_etl(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 700000 + case_id
        rng = random.Random(seed)
        http = get_http()
        if case_id % 2 == 0:
            path = "/polo/internal/v1/health"
            attack_kind = case_id % 6
            now = int(time.time())
            if attack_kind == 0:
                hdrs = s2s_headers("GET", path, b"", ts=now - 601)
            elif attack_kind == 2:
                hdrs = s2s_headers("GET", path, b"", ts=now + 601)
            elif attack_kind == 4:
                hdrs = s2s_headers("POST", path, b"")
            else:
                hdrs = s2s_headers("GET", path, b"", secret="forged_key_00000000000000000000000000000")
            r = http.get(f"{ODOO_URL}{path}", headers=hdrs, timeout=15)
            if r.status_code != 401:
                return FailureSeed("s2s_etl", case_id, seed, f"forged_s2s_{attack_kind}", f"expected 401, got {r.status_code}")
        else:
            bad_model = forbidden_models[rng.randrange(len(forbidden_models))]
            path = "/polo/internal/v1/etl/batch-upsert"
            body = json.dumps({"model": bad_model, "company_id": comp_a, "records": [{"name": "pwn"}]}).encode("utf-8")
            r = http.post(f"{ODOO_URL}{path}", data=body, headers=s2s_headers("POST", path, body, company_id=comp_a), timeout=15)
            if r.status_code != 403:
                return FailureSeed("s2s_etl", case_id, seed, f"etl_forbidden_{bad_model}", f"expected 403, got {r.status_code}: {r.text[:120]}")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(attack_s2s_etl, range(s2s_count)):
            if res is not None:
                failures.append(res)

    # Sub-wave B: 250 Idempotency-Key conflict + replay + concurrent race probes on live Go gateway
    def attack_idemp(idx: int) -> FailureSeed | None:
        seed = MASTER_SEED + 750000 + idx
        http = get_http()
        idem_key = f"chaos-idem-{MASTER_SEED}-{idx // 2}"
        hdrs = {
            "X-Dev-User-Id": f"admin-{seed}",
            "X-Dev-Role": "Admin",
            "X-Dev-Company-Id": str(comp_a),
            "Idempotency-Key": idem_key,
        }
        if idx % 2 == 0:
            # First call with payload A, then replay same payload A (expect X-Idempotent-Replay: true),
            # then send DIFFERENT payload B with SAME key (expect 409 Conflict!)
            r1 = http.post(f"{GATEWAY_URL}/api/v1/audit-logs/verify-chain", headers=hdrs, json={"probe": "A", "id": idx}, timeout=8)
            if r1.status_code not in (200, 409):
                return FailureSeed("idempotency", idx, seed, "idemp_first_call", f"unexpected status {r1.status_code}: {r1.text[:120]}")
            r2 = http.post(f"{GATEWAY_URL}/api/v1/audit-logs/verify-chain", headers=hdrs, json={"probe": "A", "id": idx}, timeout=8)
            if r1.status_code == 200 and r2.headers.get("X-Idempotent-Replay") != "true":
                return FailureSeed("idempotency", idx, seed, "idemp_replay_missing", f"expected X-Idempotent-Replay=true, got status={r2.status_code} hdrs={dict(r2.headers)}")
            r3 = http.post(f"{GATEWAY_URL}/api/v1/audit-logs/verify-chain", headers=hdrs, json={"probe": "MUTATED_B", "id": idx}, timeout=8)
            if r3.status_code != 409:
                return FailureSeed("idempotency", idx, seed, "idemp_conflict_missed", f"expected 409 on mutated payload, got {r3.status_code}")
        else:
            # Concurrent race on same key with unique race key
            race_key = f"chaos-race-{MASTER_SEED}-{idx}"
            hdrs["Idempotency-Key"] = race_key
            r = http.post(f"{GATEWAY_URL}/api/v1/audit-logs/verify-chain", headers=hdrs, json={"race": idx}, timeout=8)
            if r.status_code not in (200, 409):
                return FailureSeed("idempotency", idx, seed, "idemp_race_crash", f"unexpected status {r.status_code}")
        return None

    for i in range(0, 250, 2):
        res = attack_idemp(i)
        if res:
            failures.append(res)
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for res in ex.map(attack_idemp, range(1, 250, 2)):
            if res is not None:
                failures.append(res)

    return failures


# ---------------------------------------------------------------------------
# Persona 8: Concurrent Multi-Tenant WORM Audit Chain Deadlock & Integrity Storm
# ---------------------------------------------------------------------------
def run_persona_8_audit_chain_storm(fx: dict[str, Any], count: int) -> list[FailureSeed]:
    failures: list[FailureSeed] = []
    comp_a, comp_b = fx["comp_a"], fx["comp_b"]
    # 1,248 concurrent multi-tenant writes + 2 cryptographic full-chain verifications = 1,250 actions!
    write_count = max(1, count - 2)

    def write_one(case_id: int) -> FailureSeed | None:
        seed = MASTER_SEED + 800000 + case_id
        http = get_http()
        cid = comp_a if case_id % 2 == 0 else comp_b
        path = "/polo/internal/v1/audit"
        body = json.dumps({
            "company_id": cid,
            "action": "chaos.storm.write",
            "model_name": "crm.lead",
            "res_id": case_id + 1,
            "actor_ref": f"rat-{case_id % 8}",
            "payload": {"seed": seed, "case_id": case_id},
        }).encode("utf-8")
        r = http.post(f"{ODOO_URL}{path}", data=body, headers=s2s_headers("POST", path, body, company_id=cid), timeout=30)
        if r.status_code != 201:
            return FailureSeed("audit_storm", case_id, seed, "concurrent_audit_write", f"HTTP {r.status_code}: {r.text[:140]}")
        data = r.json()
        if not data.get("entry_hash") or int(data.get("chain_seq", 0)) <= 0:
            return FailureSeed("audit_storm", case_id, seed, "missing_chain_hash", f"bad response: {data}")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(write_one, range(write_count)):
            if res is not None:
                failures.append(res)

    # Verify cryptographic hash chain on BOTH tenants after concurrent storm
    for idx, cid in enumerate((comp_a, comp_b)):
        path = "/polo/internal/v1/audit/verify-chain"
        body = json.dumps({"company_id": cid}).encode("utf-8")
        r = requests.post(f"{ODOO_URL}{path}", data=body, headers=s2s_headers("POST", path, body, company_id=cid), timeout=30)
        if r.status_code != 200:
            failures.append(FailureSeed("audit_storm", write_count + idx, MASTER_SEED + 899990 + idx, "verify_chain_http", f"HTTP {r.status_code}: {r.text[:140]}"))
        else:
            res = r.json()
            if not res.get("valid", False):
                failures.append(FailureSeed("audit_storm", write_count + idx, MASTER_SEED + 899990 + idx, "verify_chain_broken", f"company {cid} chain invalid: {res}"))
    return failures


def main() -> int:
    t0 = time.perf_counter()
    print(f"=== Polo 360° Live 10,000-Action Adversarial Chaos Swarm (seed={MASTER_SEED}) ===")
    fx = bootstrap_fixtures()
    print(
        f"Fixtures ready: comp_a={fx['comp_a']}, comp_b={fx['comp_b']}, "
        f"maker_uid={fx['maker_uid']}, checker_uid={fx['checker_uid']}, approval_id={fx['approval_id']}"
    )

    personas = [
        ("1. PG FORCE RLS & PgBouncer Pool Rats", run_persona_1_pg_rls),
        ("2. Rust BYOK AAD & Confidence-Smuggle Rats", run_persona_2_rust_engine),
        ("3. Go Gateway IDOR / Prefix-OR / E-Sign Rats", run_persona_3_gateway_idor),
        ("4. 4-Eyes Self-Approval & Bot-Actor Rats", run_persona_4_four_eyes),
        ("5. Python AI Sovereignty & Tier-D Exfil Rats", run_persona_5_python_ai),
        ("6. SSRF / Cloud IMDS / Air-Gap Escape Rats", run_persona_6_ssrf_egress),
        ("7. Forged HMAC / ETL Escape / Idempotency Rats", run_persona_7_s2s_etl_idemp),
        ("8. Concurrent Multi-Tenant WORM Chain Storm", run_persona_8_audit_chain_storm),
    ]

    total_actions = 0
    all_failures: list[FailureSeed] = []
    summary_rows: list[dict[str, Any]] = []

    for label, fn in personas:
        pt0 = time.perf_counter()
        fails = fn(fx, ACTIONS_PER_PERSONA)
        dt = time.perf_counter() - pt0
        passed = ACTIONS_PER_PERSONA - len(fails)
        total_actions += ACTIONS_PER_PERSONA
        all_failures.extend(fails)
        status = "PASS" if not fails else "FAIL"
        print(f"[{status}] {label}: {passed}/{ACTIONS_PER_PERSONA} passed ({dt:.2f}s)")
        summary_rows.append({
            "persona": label,
            "actions": ACTIONS_PER_PERSONA,
            "passed": passed,
            "failed": len(fails),
            "elapsed_sec": round(dt, 2),
        })
        if fails:
            SEED_DIR.mkdir(parents=True, exist_ok=True)
            seed_file = SEED_DIR / f"failures_{fails[0].persona}_{MASTER_SEED}.json"
            seed_file.write_text(json.dumps([asdict(f) for f in fails[:25]], indent=2), encoding="utf-8")
            print(f"  -> Saved failing replay seeds to {seed_file}")
            print(f"  -> Sample failure: {fails[0]}")

    elapsed = time.perf_counter() - t0
    passed_total = total_actions - len(all_failures)
    print(f"\n=== CHAOS SWARM TOTAL: {passed_total}/{total_actions} PASSED in {elapsed:.2f}s ({len(all_failures)} failures) ===")

    if all_failures:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
