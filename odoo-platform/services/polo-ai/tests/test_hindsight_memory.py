"""Comprehensive tests for Hindsight per-tenant AI Agent Memory & Learning Engine integration."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.calls_ai import CallAnalyzeRequest, CallIntelligenceService, DeepgramClient
from app.config import Settings
from app.crews import AiAssistantService, AssistantRequest, run_ai_assistant
from app.embeddings import EmbeddingService, HybridReferenceSearcher, ReferenceRecord
from app.hindsight_memory import (
    DEFAULT_ORG_MENTAL_MODEL_ID,
    HindsightMemoryClient,
    MemoryPolicyViolationError,
    assert_memory_allowed,
    build_polo_tags,
    build_tenant_bank_id,
)
from app.llm_router import LlmRouter
from app.main import create_app
from app.rfp_pipeline import RfpPipelineEngine, RfpRunRequest, RfpSourceChunk
from app.security import NdaTierDViolationError, SerumAgentPolicy, SerumPolicyClient
from tests.conftest import TEST_S2S_SECRET, S2SHmacAuth

HINDSIGHT_URL = "http://hindsight.internal:8888"
HINDSIGHT_TOKEN = "hs_live_9d4e7f1a2b3c8d5e6f7a8b9c0d1e2f3a"


def _make_memory_app_client(
    *,
    hindsight_url: str = HINDSIGHT_URL,
    hindsight_api_key: str = HINDSIGHT_TOKEN,
    polo_engine_url: str = "",
    authenticated: bool = True,
    published_policy: SerumAgentPolicy | None = None,
) -> TestClient:
    cfg = Settings(
        environment="test",
        polo_s2s_secret=TEST_S2S_SECRET,
        polo_engine_url=polo_engine_url,
        hindsight_api_url=hindsight_url,
        hindsight_api_key=hindsight_api_key,
        hindsight_default_max_tokens=10000,
        hindsight_timeout_seconds=15.0,
        serum_config_environment="dev",
    )
    app = create_app(settings=cfg)
    if published_policy is not None:
        app.state.services.serum_client.publish_policy(published_policy)
    client = TestClient(app)
    if authenticated:
        client.auth = S2SHmacAuth(TEST_S2S_SECRET)
    return client


# ─── 1. Config & Pure Security Validators ───────────────────────────────────


def test_config_hindsight_env_and_secret_non_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HINDSIGHT_API_URL", "http://hindsight.svc.local:8888/")
    monkeypatch.setenv("HINDSIGHT_API_KEY", HINDSIGHT_TOKEN)
    monkeypatch.setenv("HINDSIGHT_DEFAULT_MAX_TOKENS", "12000")
    monkeypatch.setenv("HINDSIGHT_TIMEOUT_SECONDS", "20.5")

    cfg = Settings.from_env()
    assert cfg.hindsight_enabled is True
    assert cfg.hindsight_api_url == "http://hindsight.svc.local:8888"
    assert cfg.hindsight_api_key == HINDSIGHT_TOKEN
    assert cfg.hindsight_default_max_tokens == 12000
    assert cfg.hindsight_timeout_seconds == 20.5
    # Secret must NEVER leak in repr(settings)!
    assert HINDSIGHT_TOKEN not in repr(cfg)

    disabled = Settings(hindsight_api_url="   ")
    assert disabled.hindsight_enabled is False

    # Placeholder HINDSIGHT_API_KEY rejected in production
    prod_bad = Settings(
        environment="production",
        polo_s2s_secret=TEST_S2S_SECRET,
        hindsight_api_url=HINDSIGHT_URL,
        hindsight_api_key="change-me-in-production-hindsight",
    )
    with pytest.raises(RuntimeError, match="HINDSIGHT_API_KEY"):
        prod_bad.validate_production_secrets()


def test_tenant_bank_id_sanitization() -> None:
    assert build_tenant_bank_id("org-acme_01") == "polo-org-org-acme_01"
    assert build_tenant_bank_id("42") == "polo-org-42"
    assert build_tenant_bank_id("A" * 96) == f"polo-org-{'A' * 96}"

    for bad_org_id in (
        "",
        "   ",
        "../other",
        "foo/bar",
        "org..evil",
        "org acme",
        "org-acme\n",
        "org\x00id",
        "org?admin=1",
        "A" * 97,
    ):
        with pytest.raises(ValueError):
            build_tenant_bank_id(bad_org_id)


def test_deterministic_tag_builder_and_email_pii_guard() -> None:
    tags = build_polo_tags(
        account_id="acc-42",
        opportunity_id="opp-99",
        user_id="usr-7",
        workspace_id="ws-rfp-1",
        module="rfp",
    )
    assert tags == [
        "account:acc-42",
        "opp:opp-99",
        "user:usr-7",
        "workspace:ws-rfp-1",
        "module:rfp",
    ]
    assert build_polo_tags(account_id=101, module="calls") == ["account:101", "module:calls"]

    # Reject raw email PII ('@') on any tag dimension
    with pytest.raises(ValueError, match="@"):
        build_polo_tags(user_id="alice@acme.com")
    with pytest.raises(ValueError, match="@"):
        build_polo_tags(account_id="sales@acme.com")

    # Reject path traversal, whitespace, control characters, booleans
    for bad in ("../escape", "acc/123", "acc 123", "acc\nid", ""):
        with pytest.raises(ValueError):
            build_polo_tags(account_id=bad)


# ─── 2. NDA Tier-D & ai_opt_out Fail-Closed (403, ZERO HTTP calls) ──────────


def test_nda_tier_d_and_ai_opt_out_block_all_memory_endpoints_with_zero_http_calls() -> None:
    # Unit-level guard raises PermissionError subclass
    for tier in ("tier_d_no_ai", "d", "D", "tier_d", "tier-d", "unknown_classified"):
        with pytest.raises(PermissionError):
            assert_memory_allowed(nda_tier=tier, ai_opt_out=False)
    with pytest.raises(PermissionError):
        assert_memory_allowed(nda_tier="standard", ai_opt_out=True)

    # HTTP-level checks: 403 and ZERO outbound HTTP calls to Hindsight!
    with _make_memory_app_client() as client, respx.mock(assert_all_called=False) as mock_http:
        any_hindsight = mock_http.route(host="hindsight.internal").mock(
            return_value=httpx.Response(200, json={"unexpected": True})
        )

        # Tier-D variants on retain
        for tier in ("tier_d_no_ai", "d", "tier_d"):
            resp = client.post(
                "/v1/memory/retain",
                json={
                    "org_id": "org-acme",
                    "content": "Top secret defense bid",
                    "nda_tier": tier,
                },
            )
            assert resp.status_code == 403, f"Expected 403 for tier={tier}, got {resp.status_code}"
            assert resp.json()["error"] == "memory_policy_blocked"

        # ai_opt_out=True on retain, recall, reflect, create & get mental model
        r_retain = client.post(
            "/v1/memory/retain",
            json={"org_id": "org-acme", "content": "Opted out content", "ai_opt_out": True},
        )
        assert r_retain.status_code == 403

        r_recall = client.post(
            "/v1/memory/recall",
            json={"org_id": "org-acme", "query": "Bid lessons", "nda_tier": "tier_d_no_ai"},
        )
        assert r_recall.status_code == 403

        r_recall_optout = client.post(
            "/v1/memory/recall",
            json={"org_id": "org-acme", "query": "Bid lessons", "ai_opt_out": True},
        )
        assert r_recall_optout.status_code == 403

        r_reflect = client.post(
            "/v1/memory/reflect",
            json={
                "org_id": "org-acme",
                "query": "Summarize objections",
                "nda_tier": "tier_d",
                "approval_confirmed": True,
                "serum_policy": {
                    "org_id": "org-acme",
                    "enabled": True,
                    "human_approval_required": True,
                    "autonomy": "propose-only",
                },
            },
        )
        assert r_reflect.status_code == 403

        r_mm_get = client.get(
            "/v1/memory/mental-models/org-acme/bid-lessons-org",
            params={"ai_opt_out": "true"},
        )
        assert r_mm_get.status_code == 403

        # CRITICAL: ZERO outbound HTTP calls reached Hindsight!
        assert any_hindsight.call_count == 0


# ─── 3. Pre-Retain PII Scrubbing + Bearer Authorization Header ──────────────


def test_pre_retain_pii_scrubbing_and_bearer_auth_header() -> None:
    with _make_memory_app_client() as client, respx.mock() as mock_http:
        retain_route = mock_http.post(
            f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme/memories"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "success": True,
                    "bank_id": "polo-org-org-acme",
                    "items_count": 1,
                    "async": False,
                },
            )
        )

        resp = client.post(
            "/v1/memory/retain",
            json={
                "org_id": "org-acme",
                "document_id": "call:sess-101",
                "context": "Call with alice@acme.com",
                "content": (
                    "Buyer contact is alice.dupont@acme-bank.eu and phone +33 6 12 34 56 78. "
                    "They require ISO 27001 hosting in EU-West."
                ),
                "account_id": "acc-42",
                "module": "calls",
                "metadata": {"source": "odoo_call"},
                "async_mode": False,
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "ok"
        assert data["bank_id"] == "polo-org-org-acme"
        assert data["scrubbed"] is True
        assert data["pii_redacted_count"] >= 2

        assert retain_route.call_count == 1
        sent_req = retain_route.calls.last.request
        # Bearer Authorization header verified!
        assert sent_req.headers["Authorization"] == f"Bearer {HINDSIGHT_TOKEN}"

        sent_body = json.loads(sent_req.content)
        assert sent_body["async"] is False
        assert len(sent_body["items"]) == 1
        item = sent_body["items"][0]
        assert item["document_id"] == "call:sess-101"
        assert item["tags"] == ["account:acc-42", "module:calls"]
        assert item["metadata"] == {"source": "odoo_call"}

        # CRITICAL: Raw email & phone NEVER reach Hindsight!
        assert "alice.dupont@acme-bank.eu" not in item["content"]
        assert "+33 6 12 34 56 78" not in item["content"]
        assert "[REDACTED:EMAIL]" in item["content"]
        assert "[REDACTED:PHONE]" in item["content"]
        assert "alice@acme.com" not in item["context"]
        assert "[REDACTED:EMAIL]" in item["context"]


@pytest.mark.asyncio
async def test_pre_retain_pii_scrubbing_delegates_to_rust_polo_engine() -> None:
    engine_url = "http://polo-engine.local:8090"
    cfg = Settings(
        polo_s2s_secret=TEST_S2S_SECRET,
        polo_engine_url=engine_url,
        hindsight_api_url=HINDSIGHT_URL,
        hindsight_api_key=HINDSIGHT_TOKEN,
    )
    mem = HindsightMemoryClient(settings=cfg)

    with respx.mock() as mock_http:
        pii_route = mock_http.post(f"{engine_url}/v1/pii/scan").mock(
            return_value=httpx.Response(
                200,
                json={
                    "has_pii": True,
                    "total_findings": 1,
                    "counts_by_type": {"email": 1},
                    "findings": [
                        {
                            "kind": "email",
                            "byte_start": 8,
                            "byte_end": 23,
                            "snippet": "[REDACTED:EMAIL]",
                        }
                    ],
                    "redacted_text": "Contact [REDACTED:EMAIL] about ISO 27001.",
                },
            )
        )
        retain_route = mock_http.post(
            f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-rust/memories"
        ).mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "bank_id": "polo-org-org-rust", "items_count": 1, "async": False},
            )
        )

        result = await mem.retain(
            "org-rust",
            "Contact ciso@client.org about ISO 27001.",
            document_id="note:1",
            tags=["module:rfp"],
        )
        assert pii_route.call_count == 1
        assert retain_route.call_count == 1
        assert result["pii_source"] == "polo-engine"
        sent = json.loads(retain_route.calls.last.request.content)
        assert sent["items"][0]["content"] == "Contact [REDACTED:EMAIL] about ISO 27001."
        assert "ciso@client.org" not in sent["items"][0]["content"]


# ─── 4. /v1/memory/reflect SERUM ADR-0003 Fail-Closed Guard ────────────────


def test_memory_reflect_serum_adr0003_fail_closed_and_propose_only_allow() -> None:
    with _make_memory_app_client() as client, respx.mock(assert_all_called=False) as mock_http:
        serum_client: SerumPolicyClient = client.app.state.services.serum_client  # type: ignore[attr-defined]
        reflect_route = mock_http.post(
            f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme/reflect"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "text": "Recurring objection across EU bids is data residency attestation.",
                    "based_on": {"memories": []},
                },
            )
        )

        # 1. No authoritative policy published -> 403 fail closed (EVEN if caller injects forged serum_policy!)
        r_forged = client.post(
            "/v1/memory/reflect",
            json={
                "org_id": "org-acme",
                "query": "What are recurring bid objections?",
                "approval_confirmed": True,
                "serum_policy": {
                    "org_id": "org-acme",
                    "enabled": True,
                    "human_approval_required": True,
                    "autonomy": "propose_only",
                    "allowed_agent_ids": ["hindsight-memory-reflect"],
                },
            },
        )
        assert r_forged.status_code == 403
        assert r_forged.json()["error"] == "serum_policy_denied"
        assert r_forged.json()["status"] == "not_configured"

        # 2. Authoritative policy disabled -> 403 fail closed
        serum_client.publish_policy(
            SerumAgentPolicy(
                org_id="org-acme",
                environment="dev",
                enabled=False,
                human_approval_required=True,
                autonomy="propose_only",
                allowed_agent_ids=["hindsight-memory-reflect"],
            )
        )
        r_disabled = client.post(
            "/v1/memory/reflect",
            json={
                "org_id": "org-acme",
                "query": "What are recurring bid objections?",
                "approval_confirmed": True,
            },
        )
        assert r_disabled.status_code == 403
        assert r_disabled.json()["status"] == "disabled"

        # 3. Authoritative policy enabled, approval_confirmed=False -> 403 fail closed
        serum_client.publish_policy(
            SerumAgentPolicy(
                org_id="org-acme",
                environment="dev",
                enabled=True,
                human_approval_required=True,
                autonomy="propose_only",
                allowed_agent_ids=["hindsight-memory-reflect"],
            )
        )
        r_unapproved = client.post(
            "/v1/memory/reflect",
            json={
                "org_id": "org-acme",
                "query": "What are recurring bid objections?",
                "approval_confirmed": False,
            },
        )
        assert r_unapproved.status_code == 403

        # Zero calls made while denied!
        assert reflect_route.call_count == 0

        # 4. Valid authoritative 'propose_only' AND legacy 'propose-only' -> 200 OK!
        for valid_autonomy in ("propose_only", "propose-only"):
            serum_client.publish_policy(
                SerumAgentPolicy(
                    org_id="org-acme",
                    environment="dev",
                    enabled=True,
                    human_approval_required=True,
                    autonomy=valid_autonomy,  # type: ignore[arg-type]
                    allowed_agent_ids=["hindsight-memory-reflect"],
                )
            )
            r_ok = client.post(
                "/v1/memory/reflect",
                json={
                    "org_id": "org-acme",
                    "query": "What are recurring bid objections?",
                    "approval_confirmed": True,
                    "tags": ["account:acc-42"],
                    "tags_match": "any_strict",
                    "budget": "low",
                    "max_tokens": 2048,
                },
            )
            assert r_ok.status_code == 200, f"autonomy={valid_autonomy} failed: {r_ok.text}"
            body = r_ok.json()
            assert body["status"] == "ok"
            assert body["bank_id"] == "polo-org-org-acme"
            assert "data residency" in body["text"]

        assert reflect_route.call_count == 2
        last_sent = reflect_route.calls.last.request
        assert last_sent.headers["Authorization"] == f"Bearer {HINDSIGHT_TOKEN}"
        last_json = json.loads(last_sent.content)
        assert last_json["tags"] == ["account:acc-42"]
        assert last_json["tags_match"] == "any_strict"
        assert last_json["budget"] == "low"
        assert last_json["max_tokens"] == 2048


# ─── 5. Bootstrap Bank, Mental Models & GDPR Erase ─────────────────────────


def test_memory_bootstrap_mental_models_and_gdpr_erase() -> None:
    bank_base = f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme"

    with _make_memory_app_client() as client, respx.mock() as mock_http:
        put_bank = mock_http.put(bank_base).mock(
            return_value=httpx.Response(
                200,
                json={
                    "bank_id": "polo-org-org-acme",
                    "name": "Acme SAS",
                    "disposition": {"skepticism": 4, "literalism": 4, "empathy": 3},
                    "mission": "",
                },
            )
        )
        patch_config = mock_http.patch(f"{bank_base}/config").mock(
            return_value=httpx.Response(
                200,
                json={"bank_id": "polo-org-org-acme", "config": {}, "overrides": {"memory_defense": {"enabled": True}}},
            )
        )
        post_directives = mock_http.post(f"{bank_base}/directives").mock(
            return_value=httpx.Response(
                201,
                json={"id": "dir-1", "bank_id": "polo-org-org-acme", "name": "directive", "content": "...", "is_active": True},
            )
        )
        post_mm = mock_http.post(f"{bank_base}/mental-models").mock(
            return_value=httpx.Response(
                201,
                json={"mental_model_id": DEFAULT_ORG_MENTAL_MODEL_ID, "operation_id": "op-1"},
            )
        )
        get_mm = mock_http.get(f"{bank_base}/mental-models/account-42-brief").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "account-42-brief",
                    "bank_id": "polo-org-org-acme",
                    "name": "Account 42 Brief",
                    "content": "Prefers EU-West Sovereign Cloud and fixed-price milestones.",
                },
            )
        )
        del_doc_1 = mock_http.delete(f"{bank_base}/documents/rfp:ws-1").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "message": "deleted", "document_id": "rfp:ws-1", "memory_units_deleted": 4},
            )
        )
        del_doc_2 = mock_http.delete(f"{bank_base}/documents/call:c-9").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "message": "deleted", "document_id": "call:c-9", "memory_units_deleted": 2},
            )
        )
        del_bank = mock_http.delete(bank_base).mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "message": "Bank deleted", "deleted_count": 12},
            )
        )

        # 1. Bootstrap tenant bank
        r_boot = client.post(
            "/v1/memory/banks/bootstrap",
            json={"org_id": "org-acme", "company_name": "Acme SAS"},
        )
        assert r_boot.status_code == 200, r_boot.text
        boot_data = r_boot.json()
        assert boot_data["status"] == "bootstrapped"
        assert boot_data["bank_id"] == "polo-org-org-acme"
        assert put_bank.call_count == 1
        assert patch_config.call_count == 1
        assert post_directives.call_count == 2
        assert post_mm.call_count == 1

        # Verify exact PUT payload
        put_body = json.loads(put_bank.calls.last.request.content)
        assert put_body["name"] == "Acme SAS"
        assert put_body["disposition"] == {"skepticism": 4, "literalism": 4, "empathy": 3}
        assert "retain_mission" in put_body and put_body["retain_mission"]
        assert "observations_mission" in put_body and put_body["observations_mission"]

        # Verify exact PATCH /config payload enables memory_defense sensitive_data redaction
        cfg_body = json.loads(patch_config.calls.last.request.content)
        assert cfg_body == {
            "updates": {
                "memory_defense": {
                    "enabled": True,
                    "rules": [{"on": "sensitive_data", "action": "redact"}],
                }
            }
        }

        # Verify default mental model creation
        mm_boot_body = json.loads(post_mm.calls.last.request.content)
        assert mm_boot_body["id"] == "bid-lessons-org"
        assert mm_boot_body["trigger"] == {"refresh_after_consolidation": True}

        # 2. Explicit mental model create & fast GET read
        r_mm_create = client.post(
            "/v1/memory/mental-models",
            json={
                "org_id": "org-acme",
                "model_id": "account-42-brief",
                "name": "Account 42 Brief",
                "source_query": "Summarize account 42 priorities",
                "tags": ["account:42"],
                "refresh_after_consolidation": True,
            },
        )
        assert r_mm_create.status_code == 200, r_mm_create.text
        assert post_mm.call_count == 2

        r_mm_get = client.get("/v1/memory/mental-models/org-acme/account-42-brief")
        assert r_mm_get.status_code == 200, r_mm_get.text
        assert get_mm.call_count == 1
        assert "Sovereign Cloud" in r_mm_get.json()["content"]

        # 3. GDPR document-level erase
        r_erase_docs = client.post(
            "/v1/memory/gdpr/erase",
            json={"org_id": "org-acme", "document_ids": ["rfp:ws-1", "call:c-9"], "clear_bank": False},
        )
        assert r_erase_docs.status_code == 200, r_erase_docs.text
        erase_docs_data = r_erase_docs.json()
        assert erase_docs_data["bank_id"] == "polo-org-org-acme"
        assert erase_docs_data["deleted_documents"] == ["rfp:ws-1", "call:c-9"]
        assert erase_docs_data["bank_cleared"] is False
        assert erase_docs_data["status"] == "erased"
        assert del_doc_1.call_count == 1
        assert del_doc_2.call_count == 1

        # 4. GDPR full bank clear
        r_erase_bank = client.post(
            "/v1/memory/gdpr/erase",
            json={"org_id": "org-acme", "clear_bank": True},
        )
        assert r_erase_bank.status_code == 200, r_erase_bank.text
        erase_bank_data = r_erase_bank.json()
        assert erase_bank_data["bank_id"] == "polo-org-org-acme"
        assert erase_bank_data["bank_cleared"] is True
        assert erase_bank_data["status"] == "erased"
        assert del_bank.call_count == 1


# ─── 6. S2S Authentication Middleware Enforcement (401 Unauthorized) ───────


def test_unauthenticated_memory_routes_return_401() -> None:
    with _make_memory_app_client(authenticated=False) as unauth:
        r_retain = unauth.post(
            "/v1/memory/retain",
            json={"org_id": "org-acme", "content": "Unauthorized retain"},
        )
        assert r_retain.status_code == 401
        assert r_retain.json()["error"] == "s2s_unauthorized"

        r_recall = unauth.post(
            "/v1/memory/recall",
            json={"org_id": "org-acme", "query": "Unauthorized recall"},
        )
        assert r_recall.status_code == 401
        assert r_recall.json()["error"] == "s2s_unauthorized"

        r_reflect = unauth.post(
            "/v1/memory/reflect",
            json={"org_id": "org-acme", "query": "Unauthorized reflect"},
        )
        assert r_reflect.status_code == 401

        r_erase = unauth.post(
            "/v1/memory/gdpr/erase",
            json={"org_id": "org-acme", "clear_bank": True},
        )
        assert r_erase.status_code == 401

        r_get_mm = unauth.get("/v1/memory/mental-models/org-acme/bid-lessons-org")
        assert r_get_mm.status_code == 401


# ─── 7. End-to-End Pipeline Hooks (RFP, Calls AI, AI Assistant) ─────────────


@pytest.mark.asyncio
async def test_rfp_pipeline_hindsight_recall_retain_and_graceful_degradation(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    bank_base = f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme"

    def _build_rfp_engine(hindsight_url: str) -> RfpPipelineEngine:
        cfg = Settings(
            polo_engine_url="",
            polo_s2s_secret=TEST_S2S_SECRET,
            hindsight_api_url=hindsight_url,
            hindsight_api_key=HINDSIGHT_TOKEN,
        )
        serum = SerumPolicyClient(default_environment="dev")
        serum.publish_policy(published_serum_policy)
        emb = EmbeddingService(settings=cfg)
        return RfpPipelineEngine(
            llm_router=LlmRouter(settings=cfg),
            embedding_service=emb,
            reference_searcher=HybridReferenceSearcher(embedding_service=emb),
            serum_client=serum,
            settings=cfg,
        )

    def _sample_req(*, ai_opt_out: bool = False) -> RfpRunRequest:
        return RfpRunRequest(
            org_id="org-acme",
            workspace_id="ws-rfp-500",
            account_id="acc-77",
            ai_opt_out=ai_opt_out,
            proposal_title="EU Sovereign Banking Platform RFP",
            chunks=[
                RfpSourceChunk(
                    chunk_id="chunk-1",
                    document_id="doc-rfp-500",
                    text=(
                        "The vendor must maintain ISO 27001 certification in EU/EEA regions. "
                        "Contact procurement lead jean.martin@client-bank.eu for clarifications."
                    ),
                    page_start=1,
                    page_end=1,
                    nda_tier="tier_b_confidential",
                )
            ],
            references=[
                ReferenceRecord(
                    reference_id="ref-1",
                    org_id="org-acme",
                    title="ISO 27001 EU Cloud Delivery",
                    summary="Delivered sovereign EU banking cloud.",
                    tags=["iso27001", "eu-eea"],
                    status="validated",
                )
            ],
            gate1_approval_confirmed=True,
            provider="mock",
        )

    # A. Hindsight enabled -> recalls bid lessons + bid-lessons-org mental model & retains scrubbed summary!
    engine_enabled = _build_rfp_engine(HINDSIGHT_URL)
    with respx.mock() as mock_http:
        recall_route = mock_http.post(f"{bank_base}/memories/recall").mock(
            return_value=httpx.Response(
                200,
                json={
                    "results": [
                        {"id": "m-1", "text": "Account 77 strongly prioritizes EU sovereign key management."}
                    ]
                },
            )
        )
        mm_route = mock_http.get(f"{bank_base}/mental-models/bid-lessons-org").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "bid-lessons-org",
                    "bank_id": "polo-org-org-acme",
                    "name": "Organization Bid Lessons",
                    "content": "Always include ISO 27001 scope boundary table in Section 2.",
                },
            )
        )
        retain_route = mock_http.post(f"{bank_base}/memories").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "bank_id": "polo-org-org-acme", "items_count": 1, "async": False},
            )
        )

        state = await engine_enabled.run_pipeline(_sample_req())
        assert state.status == "awaiting_approval"
        assert state.memory_context_used is True
        assert state.memory_retained is True
        assert state.qa_summary["memory_context_used"] is True
        assert recall_route.call_count == 1
        assert mm_route.call_count == 1
        assert retain_route.call_count == 1

        retain_payload = json.loads(retain_route.calls.last.request.content)
        item = retain_payload["items"][0]
        assert item["document_id"] == "rfp:ws-rfp-500"
        assert "workspace:ws-rfp-500" in item["tags"]
        assert "module:rfp" in item["tags"]
        assert "account:acc-77" in item["tags"]
        assert "jean.martin@client-bank.eu" not in item["content"]

    # B. Hindsight unreachable -> degrades gracefully, RFP pipeline STILL completes!
    with respx.mock() as mock_http:
        mock_http.post(f"{bank_base}/memories/recall").mock(side_effect=httpx.ConnectError("Hindsight down"))
        mock_http.get(f"{bank_base}/mental-models/bid-lessons-org").mock(return_value=httpx.Response(503))
        mock_http.post(f"{bank_base}/memories").mock(return_value=httpx.Response(503))

        state_degraded = await engine_enabled.run_pipeline(_sample_req())
        assert state_degraded.status == "awaiting_approval"
        assert state_degraded.memory_context_used is False
        assert state_degraded.memory_retained is False

    # C. Hindsight disabled (HINDSIGHT_API_URL="") -> degrades cleanly with ZERO HTTP calls!
    engine_disabled = _build_rfp_engine("")
    with respx.mock(assert_all_called=False) as mock_http:
        any_call = mock_http.route(host="hindsight.internal").mock(return_value=httpx.Response(200))
        state_off = await engine_disabled.run_pipeline(_sample_req())
        assert state_off.status == "awaiting_approval"
        assert state_off.memory_context_used is False
        assert state_off.memory_retained is False
        assert any_call.call_count == 0

    # D. ai_opt_out=True -> ZERO Hindsight calls even when enabled!
    with respx.mock(assert_all_called=False) as mock_http:
        any_call = mock_http.route(host="hindsight.internal").mock(return_value=httpx.Response(200))
        state_optout = await engine_enabled.run_pipeline(_sample_req(ai_opt_out=True))
        assert state_optout.status == "awaiting_approval"
        assert state_optout.memory_context_used is False
        assert state_optout.memory_retained is False
        assert any_call.call_count == 0


@pytest.mark.asyncio
async def test_run_ai_assistant_and_calls_ai_hindsight_hooks(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    bank_base = f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme"
    cfg_enabled = Settings(
        polo_engine_url="",
        polo_s2s_secret=TEST_S2S_SECRET,
        hindsight_api_url=HINDSIGHT_URL,
        hindsight_api_key=HINDSIGHT_TOKEN,
    )
    router_enabled = LlmRouter(settings=cfg_enabled)

    # 1. run_ai_assistant with Hindsight enabled -> recalls with any_strict & retains assistant:{session_id}
    with respx.mock() as mock_http:
        recall_route = mock_http.post(f"{bank_base}/memories/recall").mock(
            return_value=httpx.Response(
                200,
                json={"results": [{"id": "mem-9", "text": "Champion prefers concise executive bullet points."}]},
            )
        )
        retain_route = mock_http.post(f"{bank_base}/memories").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "bank_id": "polo-org-org-acme", "items_count": 1, "async": False},
            )
        )

        resp = await run_ai_assistant(
            "bid-defense",
            llm_router=router_enabled,
            org_id="org-acme",
            user_prompt="Prepare bid defense for alice@buyer.eu on EU cloud migration.",
            account_id="acc-90",
            opportunity_id="opp-12",
            session_id="sess-42",
            provider="mock",
        )
        assert resp.status == "ok"
        assert resp.memory_context_used is True
        assert resp.memory_retained is True
        assert recall_route.call_count == 1
        assert retain_route.call_count == 1

        recall_body = json.loads(recall_route.calls.last.request.content)
        assert recall_body["tags_match"] == "any_strict"
        assert recall_body["tags"] == ["account:acc-90", "opp:opp-12"]

        retain_body = json.loads(retain_route.calls.last.request.content)
        retained_item = retain_body["items"][0]
        assert retained_item["document_id"] == "assistant:sess-42"
        assert "account:acc-90" in retained_item["tags"]
        assert "opp:opp-12" in retained_item["tags"]
        assert "module:assistant" in retained_item["tags"]
        assert "alice@buyer.eu" not in retained_item["content"]
        assert "[REDACTED:EMAIL]" in retained_item["content"]

    # 2. run_ai_assistant fail-closed on Tier-D (403 / NdaTierDViolationError) & ai_opt_out (0 Hindsight calls)
    with respx.mock(assert_all_called=False) as mock_http:
        any_call = mock_http.route(host="hindsight.internal").mock(return_value=httpx.Response(200))

        with pytest.raises(NdaTierDViolationError):
            await run_ai_assistant(
                "chat",
                llm_router=router_enabled,
                org_id="org-acme",
                user_prompt="Secret tender",
                nda_tier="tier_d_no_ai",
                session_id="sess-blocked",
            )

        optout_resp = await run_ai_assistant(
            "chat",
            llm_router=router_enabled,
            org_id="org-acme",
            user_prompt="Standard query without memory",
            ai_opt_out=True,
            session_id="sess-optout",
        )
        assert optout_resp.status == "ok"
        assert optout_resp.memory_context_used is False
        assert optout_resp.memory_retained is False
        assert any_call.call_count == 0

    # 3. run_ai_assistant degrades cleanly when Hindsight disabled
    cfg_disabled = Settings(polo_engine_url="", hindsight_api_url="")
    disabled_resp = await run_ai_assistant(
        "meeting-prep",
        llm_router=LlmRouter(settings=cfg_disabled),
        org_id="org-acme",
        user_prompt="Prepare briefing",
        session_id="sess-disabled",
    )
    assert disabled_resp.status == "ok"
    assert disabled_resp.memory_context_used is False
    assert disabled_resp.memory_retained is False

    # 4. CallIntelligenceService retains scrubbed call summary with document_id=call:{session_id} & module:calls
    serum = SerumPolicyClient(default_environment="dev")
    serum.publish_policy(published_serum_policy)
    call_svc = CallIntelligenceService(
        llm_router=router_enabled,
        serum_client=serum,
        deepgram_client=DeepgramClient(settings=cfg_enabled),
    )
    with respx.mock() as mock_http:
        call_retain = mock_http.post(f"{bank_base}/memories").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "bank_id": "polo-org-org-acme", "items_count": 1, "async": False},
            )
        )
        call_res = await call_svc.analyze_call(
            CallAnalyzeRequest(
                org_id="org-acme",
                call_session_id="call-888",
                account_id="acc-90",
                opportunity_id="opp-12",
                transcript_text="Customer requires ISO 27001 attestation and Q3 deployment.",
                approval_confirmed=True,
                provider="mock",
            )
        )
        assert call_res.status == "ok"
        assert call_res.memory_retained is True
        assert call_retain.call_count == 1
        c_item = json.loads(call_retain.calls.last.request.content)["items"][0]
        assert c_item["document_id"] == "call:call-888"
        assert c_item["tags"] == ["account:acc-90", "opp:opp-12", "module:calls"]

    # 5. CallIntelligenceService respects ai_opt_out=True -> ZERO Hindsight calls
    with respx.mock(assert_all_called=False) as mock_http:
        any_call = mock_http.route(host="hindsight.internal").mock(return_value=httpx.Response(200))
        call_optout = await call_svc.analyze_call(
            CallAnalyzeRequest(
                org_id="org-acme",
                call_session_id="call-889",
                transcript_text="Customer opted out of memory retention.",
                ai_opt_out=True,
                approval_confirmed=True,
                provider="mock",
            )
        )
        assert call_optout.status == "ok"
        assert call_optout.memory_retained is False
        assert any_call.call_count == 0


def test_memory_recall_http_defaults_and_disabled_mode_behavior() -> None:
    # 1. Enabled recall sends default max_tokens=10000, tags_match='any_strict', types, and Bearer header
    with _make_memory_app_client() as client, respx.mock() as mock_http:
        recall_route = mock_http.post(
            f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme/memories/recall"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": "fact-1",
                            "text": "Client requires EU-West sovereign hosting.",
                            "type": "world",
                            "tags": ["account:acc-42"],
                        }
                    ]
                },
            )
        )
        r = client.post(
            "/v1/memory/recall",
            json={
                "org_id": "org-acme",
                "query": "What are EU hosting requirements?",
                "tags": ["account:acc-42"],
                "types": ["world", "observation"],
            },
        )
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["status"] == "ok"
        assert data["bank_id"] == "polo-org-org-acme"
        assert len(data["results"]) == 1
        assert recall_route.call_count == 1
        req = recall_route.calls.last.request
        assert req.headers["Authorization"] == f"Bearer {HINDSIGHT_TOKEN}"
        sent = json.loads(req.content)
        assert sent["max_tokens"] == 10000
        assert sent["tags_match"] == "any_strict"
        assert sent["budget"] == "mid"
        assert sent["types"] == ["world", "observation"]

    # 2. Disabled Hindsight (HINDSIGHT_API_URL="") returns clean disabled payload without failing callers,
    #    while still rejecting Tier-D and missing SERUM with 403!
    with _make_memory_app_client(hindsight_url="", hindsight_api_key="") as disabled_client:
        r_ret = disabled_client.post(
            "/v1/memory/retain",
            json={"org_id": "org-acme", "content": "Email bob@example.com about SLA"},
        )
        assert r_ret.status_code == 200
        assert r_ret.json()["status"] == "disabled"
        assert r_ret.json()["bank_id"] == "polo-org-org-acme"
        assert r_ret.json()["scrubbed"] is True
        assert r_ret.json()["pii_redacted_count"] == 1

        r_rec = disabled_client.post(
            "/v1/memory/recall",
            json={"org_id": "org-acme", "query": "SLA terms"},
        )
        assert r_rec.status_code == 200
        assert r_rec.json() == {"status": "disabled", "bank_id": "polo-org-org-acme", "results": []}

        # Still fails closed on Tier-D & missing SERUM even when disabled
        assert (
            disabled_client.post(
                "/v1/memory/retain",
                json={"org_id": "org-acme", "content": "Classified", "nda_tier": "tier_d_no_ai"},
            ).status_code
            == 403
        )
        assert (
            disabled_client.post(
                "/v1/memory/reflect",
                json={"org_id": "org-acme", "query": "Reflect without policy"},
            ).status_code
            == 403
        )


@pytest.mark.asyncio
async def test_assistant_injects_recalled_memory_into_llm_system_prompt() -> None:
    bank_base = f"{HINDSIGHT_URL}/v1/default/banks/polo-org-org-acme"
    cfg = Settings(
        polo_engine_url="",
        polo_s2s_secret=TEST_S2S_SECRET,
        hindsight_api_url=HINDSIGHT_URL,
        hindsight_api_key=HINDSIGHT_TOKEN,
        openai_api_key="sk-test-openai-key-1234567890",
        openai_base_url="https://api.openai.com/v1",
    )
    router = LlmRouter(settings=cfg)

    with respx.mock() as mock_http:
        mock_http.post(f"{bank_base}/memories/recall").mock(
            return_value=httpx.Response(
                200,
                json={"results": [{"id": "m-7", "text": "CISO insists on ISO 27001 Annex A.12 evidence."}]},
            )
        )
        openai_route = mock_http.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "Prepared executive bid brief."}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 12},
                },
            )
        )
        retain_route = mock_http.post(f"{bank_base}/memories").mock(
            return_value=httpx.Response(
                200,
                json={"success": True, "bank_id": "polo-org-org-acme", "items_count": 1, "async": False},
            )
        )

        res = await run_ai_assistant(
            "account-intel",
            llm_router=router,
            org_id="org-acme",
            user_prompt="Summarize compliance priorities",
            account_id="acc-7",
            session_id="sess-sysprompt",
            provider="openai",
        )
        assert res.status == "ok"
        assert res.memory_context_used is True
        assert res.memory_retained is True
        assert openai_route.call_count == 1
        assert retain_route.call_count == 1

        llm_sent = json.loads(openai_route.calls.last.request.content)
        system_msg = llm_sent["messages"][0]["content"]
        assert "CISO insists on ISO 27001 Annex A.12 evidence." in system_msg

