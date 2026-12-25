"""Hypothesis property-based tests & bank-grade sovereignty/performance regression tests for polo-ai."""

from __future__ import annotations

import asyncio
import json
import math
import string
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from hypothesis import given, settings as hyp_settings, strategies as st
from pydantic import ValidationError

from app.config import DeploymentMode, Settings, parse_deployment_mode
from app.embeddings import EmbeddingService, HybridReferenceSearcher, ReferenceRecord
from app.hindsight_memory import HindsightMemoryClient, MemoryPolicyViolationError, assert_memory_allowed
from app.llm_router import LlmRequest, LlmRouter
from app.main import create_app
from app.rfp_pipeline import (
    BAND_POSSIBLE,
    BAND_PROBABLE,
    BAND_VERIFIED,
    CEILING,
    CONTRADICTED,
    EVIDENCE_WEIGHTS,
    EvidenceObservation,
    RfpPipelineEngine,
    RfpRunRequest,
    RfpSourceChunk,
    score_evidence_local,
)
from app.security import (
    ALLOWED_AI_NDA_TIERS,
    AirgapEgressViolationError,
    AutonomyMode,
    NdaTier,
    NdaTierDViolationError,
    SerumAgentPolicy,
    SerumPolicyClient,
    TierCSovereigntyError,
    assert_provider_allowed_for_tier,
    coerce_nda_tier,
    is_document_ai_safe,
    parse_autonomy_mode,
    scan_pii_local,
    validate_outbound_url,
)
from tests.conftest import TEST_S2S_SECRET, S2SHmacAuth

# ─── Strategies ─────────────────────────────────────────────────────────────

_SAFE_ORG_ID_ST = st.text(
    alphabet=string.ascii_letters + string.digits + "_-",
    min_size=3,
    max_size=24,
)

_EVIDENCE_KINDS = list(EVIDENCE_WEIGHTS.keys())

_OBSERVATION_ST = st.builds(
    EvidenceObservation,
    kind=st.sampled_from(_EVIDENCE_KINDS),
    detail=st.text(alphabet=string.ascii_letters + " 0123456789.-", min_size=1, max_size=40),
    source_url=st.one_of(st.none(), st.sampled_from(["https://a.example", "https://b.example", "polo://ref/1"])),
    source_chunk_id=st.one_of(st.none(), st.sampled_from(["ch-1", "ch-2", "ch-3"])),
)

_PUBLIC_DOMAIN_LABEL_ST = st.text(alphabet=string.ascii_lowercase + string.digits, min_size=2, max_size=12)
_PUBLIC_TLD_ST = st.sampled_from(["com", "org", "net", "io", "ai", "cloud", "eu", "cn"])
_PUBLIC_FQDN_ST = st.builds(lambda sub, dom, tld: f"{sub}.{dom}.{tld}", _PUBLIC_DOMAIN_LABEL_ST, _PUBLIC_DOMAIN_LABEL_ST, _PUBLIC_TLD_ST)


# ─── Property 1: Fail-Closed NdaTier Coercion ───────────────────────────────


@hyp_settings(max_examples=120, deadline=None)
@given(raw=st.one_of(st.none(), st.text(max_size=40)))
def test_property_nda_tier_always_fails_closed(raw: str | None) -> None:
    coerced = coerce_nda_tier(raw)
    assert isinstance(coerced, NdaTier)

    if raw is None or raw.strip() == "":
        assert coerced == NdaTier.TIER_D_NO_AI
        assert is_document_ai_safe(raw) is False
        with pytest.raises(MemoryPolicyViolationError):
            assert_memory_allowed(raw, ai_opt_out=False)
        return

    norm = raw.strip().lower()
    if norm not in ALLOWED_AI_NDA_TIERS or "tier_d" in norm or "tier-d" in norm or "no_ai" in norm:
        assert coerced == NdaTier.TIER_D_NO_AI
        assert is_document_ai_safe(raw) is False
    else:
        assert coerced in (NdaTier.PUBLIC, NdaTier.STANDARD, NdaTier.STRICT)
        assert is_document_ai_safe(raw) is True


def test_odoo_strict_maps_to_tier_c_not_tier_d() -> None:
    for alias in ("strict", "STRICT", "  strict  ", "c", "tier_c", "tier-c", "tier_c_strict_nda"):
        assert coerce_nda_tier(alias) == NdaTier.STRICT
        assert is_document_ai_safe(alias) is True


# ─── Property 2: Tier-C ('strict') Local-Only Provider Lock ────────────────


@hyp_settings(max_examples=80, deadline=None)
@given(
    cloud_provider=st.sampled_from(
        ["claude", "openai", "kimi", "nvidia_nim", "dust", "cohere", "deepgram", "omniparse", "tavily"]
    ),
    tier_c_alias=st.sampled_from(["strict", "c", "tier_c", "tier-c", "tier_c_strict_nda"]),
)
def test_property_tier_c_strict_blocks_all_public_cloud_providers(
    cloud_provider: str,
    tier_c_alias: str,
) -> None:
    cfg = Settings(allow_non_eu_llm=True, deployment_mode=DeploymentMode.SAAS_POOLED)
    with pytest.raises(TierCSovereigntyError):
        assert_provider_allowed_for_tier(
            cloud_provider,
            tier_c_alias,
            target_url="https://api.openai.com/v1/chat/completions",
            settings=cfg,
        )


@hyp_settings(max_examples=60, deadline=None)
@given(
    local_provider=st.sampled_from(["gemma", "ollama", "vllm", "local"]),
    local_host=st.sampled_from(["http://127.0.0.1:11434/api/chat", "http://ollama:11434/api/chat", "http://vllm.local:8000/v1/chat/completions"]),
    public_host=_PUBLIC_FQDN_ST,
)
def test_property_tier_c_allows_local_hosts_and_blocks_public_override(
    local_provider: str,
    local_host: str,
    public_host: str,
) -> None:
    cfg = Settings(deployment_mode=DeploymentMode.SAAS_POOLED)
    assert assert_provider_allowed_for_tier(local_provider, "strict", target_url=local_host, settings=cfg) == NdaTier.STRICT

    with pytest.raises(TierCSovereigntyError):
        assert_provider_allowed_for_tier(
            local_provider,
            "strict",
            target_url=f"https://{public_host}/v1/chat/completions",
            settings=cfg,
        )


# ─── Property 3: onprem_airgapped Public-URL Rejection & Non-EU Block ───────


@hyp_settings(max_examples=100, deadline=None)
@given(public_fqdn=_PUBLIC_FQDN_ST)
def test_property_onprem_airgapped_blocks_all_public_hosts(public_fqdn: str) -> None:
    airgap_cfg = Settings(
        deployment_mode=DeploymentMode.ONPREM_AIRGAPPED,
        airgap_allowed_hosts=("llm.bank-corp.example",),
        allow_non_eu_llm=True,
    )
    with pytest.raises(AirgapEgressViolationError):
        validate_outbound_url(f"https://{public_fqdn}/v1/chat", settings=airgap_cfg, allow_http=True)

    # Loopback, cluster DNS, and explicitly allowlisted hosts succeed in air-gapped mode
    assert validate_outbound_url("http://127.0.0.1:11434/api/chat", settings=airgap_cfg, allow_http=True)
    assert validate_outbound_url("http://ollama:11434/api/chat", settings=airgap_cfg, allow_http=True)
    assert validate_outbound_url("https://llm.bank-corp.example/v1/chat", settings=airgap_cfg, allow_http=False)


def test_deployment_mode_env_validation_and_moonshot_eu_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_deployment_mode("onprem_airgapped") == DeploymentMode.ONPREM_AIRGAPPED
    assert parse_deployment_mode("saas_silo") == DeploymentMode.SAAS_SILO
    assert parse_deployment_mode("saas_pooled") == DeploymentMode.SAAS_POOLED
    with pytest.raises(ValueError):
        parse_deployment_mode("public_yolo_mode")

    # Default allow_non_eu_llm=False blocks api.moonshot.cn even in saas_pooled mode
    eu_cfg = Settings(deployment_mode=DeploymentMode.SAAS_POOLED, allow_non_eu_llm=False)
    with pytest.raises(AirgapEgressViolationError):
        validate_outbound_url("https://api.moonshot.cn/v1/chat/completions", settings=eu_cfg)


# ─── Property 4: Closed AutonomyMode Allowlist (Zero Denylist Regex) ────────


@hyp_settings(max_examples=120, deadline=None)
@given(raw=st.text(max_size=40))
def test_property_closed_autonomy_allows_only_propose_only(raw: str) -> None:
    normalized = raw.strip().lower().replace("-", "_")
    client = SerumPolicyClient(default_environment="dev")

    if normalized == "propose_only":
        assert parse_autonomy_mode(raw) == AutonomyMode.PROPOSE_ONLY
        policy = SerumAgentPolicy(
            org_id="org-prop",
            enabled=True,
            human_approval_required=True,
            autonomy=raw,  # type: ignore[arg-type]
            allowed_agent_ids=["rfp-compliance-proposer"],
        )
        assert policy.autonomy == AutonomyMode.PROPOSE_ONLY
        dec = client.evaluate_agent_policy(
            org_id="org-prop",
            agent_id="rfp-compliance-proposer",
            approval_confirmed=True,
            policy=policy,
        )
        assert dec.allowed is True
    else:
        with pytest.raises(ValueError):
            parse_autonomy_mode(raw)
        with pytest.raises(ValidationError):
            SerumAgentPolicy(
                org_id="org-prop",
                enabled=True,
                human_approval_required=True,
                autonomy=raw,  # type: ignore[arg-type]
                allowed_agent_ids=["rfp-compliance-proposer"],
            )
        forged = SerumAgentPolicy.model_construct(
            org_id="org-prop",
            environment="dev",
            enabled=True,
            human_approval_required=True,
            autonomy=raw,
            allowed_agent_ids=["rfp-compliance-proposer"],
            max_concurrent_runs=5,
            version=1,
        )
        dec = client.evaluate_agent_policy(
            org_id="org-prop",
            agent_id="rfp-compliance-proposer",
            approval_confirmed=True,
            policy=forged,
        )
        assert dec.allowed is False
        assert dec.status == "denied"


# ─── Property 5: ADR-0004 Bounds, Monotonicity, Dedup & ROUND_HALF_UP ───────


@hyp_settings(max_examples=150, deadline=None)
@given(
    obs=st.lists(_OBSERVATION_ST, min_size=0, max_size=12),
    extra_kind=st.sampled_from([k for k in _EVIDENCE_KINDS if k != "contradiction"]),
)
def test_property_adr0004_bounds_monotonicity_dedup_and_half_up(
    obs: list[EvidenceObservation],
    extra_kind: str,
) -> None:
    res = score_evidence_local(obs)

    # 1. Strict epistemic bounds & ROUND_HALF_UP exactness
    assert 0.0 <= res.score <= CEILING
    expected_bps = int(math.floor(res.score * 10_000.0 + 0.5)) if res.score > 0.0 else 0
    assert res.confidence_bps == expected_bps
    assert 0 <= res.confidence_bps <= 9900

    # 2. Band invariants
    if res.band == "VERIFIED":
        assert res.has_primary is True
        assert res.score >= BAND_VERIFIED
    elif res.band == "PROBABLE":
        assert res.score >= BAND_PROBABLE
    elif res.band == "POSSIBLE":
        assert res.score >= BAND_POSSIBLE
    else:
        assert res.score < BAND_POSSIBLE

    # 3. Contradiction holds at <= 0.45 (never VERIFIED or PROBABLE)
    has_contradiction = any(o.kind == "contradiction" for o in obs)
    if has_contradiction:
        assert res.score <= CONTRADICTED
        assert res.band in (None, "POSSIBLE")

    # 4. Deduplication idempotency: duplicating the list MUST yield identical score & bps
    res_duped = score_evidence_local(obs + obs)
    assert res_duped.score == res.score
    assert res_duped.confidence_bps == res.confidence_bps
    assert res_duped.band == res.band

    # 5. Monotonicity (when uncontradicted): adding a supporting observation never lowers score
    if not has_contradiction:
        extra = EvidenceObservation(kind=extra_kind, detail="new source", source_chunk_id="ch-extra-unique")  # type: ignore[arg-type]
        res_more = score_evidence_local([*obs, extra])
        assert res_more.score >= res.score - 1e-12


# ─── Property 6: Tenant Header/Body Pinning (403) & SSRF/Cap Override Block ─


@hyp_settings(max_examples=40, deadline=None)
@given(org_a=_SAFE_ORG_ID_ST, org_b=_SAFE_ORG_ID_ST)
def test_property_tenant_header_body_mismatch_always_403(org_a: str, org_b: str) -> None:
    if org_a == org_b:
        return
    cfg = Settings(environment="test", polo_s2s_secret=TEST_S2S_SECRET, polo_engine_url="")
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        client.auth = S2SHmacAuth(TEST_S2S_SECRET)

        # POST mismatch on /v1/ai-assistant/chat -> 403
        resp = client.post(
            "/v1/ai-assistant/chat",
            headers={"X-Polo-Company-Id": org_a},
            json={"org_id": org_b, "user_prompt": "cross-tenant probe"},
        )
        assert resp.status_code == 403
        assert resp.json()["error"] == "tenant_header_body_mismatch"

        # GET path mismatch on /v1/memory/mental-models/{org_b}/bid-lessons-org -> 403
        resp_get = client.get(
            f"/v1/memory/mental-models/{org_b}/bid-lessons-org",
            headers={"X-Polo-Company-Id": org_a},
        )
        assert resp_get.status_code == 403
        assert resp_get.json()["error"] == "tenant_header_body_mismatch"


def test_http_blocks_untrusted_credentials_base_url_and_cost_cap_override() -> None:
    cfg = Settings(environment="test", polo_s2s_secret=TEST_S2S_SECRET, polo_engine_url="")
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        client.auth = S2SHmacAuth(TEST_S2S_SECRET)

        r_ssrf = client.post(
            "/v1/ai-assistant/chat",
            headers={"X-Polo-Company-Id": "org-acme"},
            json={
                "org_id": "org-acme",
                "user_prompt": "SSRF attempt",
                "provider": "openai",
                "credentials": {"base_url": "http://169.254.169.254/latest/meta-data"},
            },
        )
        assert r_ssrf.status_code == 403
        assert r_ssrf.json()["error"] == "untrusted_credentials_base_url"

        r_cap = client.post(
            "/v1/ai-assistant/chat",
            headers={"X-Polo-Company-Id": "org-acme"},
            json={
                "org_id": "org-acme",
                "user_prompt": "Cost cap bypass attempt",
                "daily_cost_cap_micros": 999_999_999_999,
            },
        )
        assert r_cap.status_code == 403
        assert r_cap.json()["error"] == "untrusted_cost_cap_override"


# ─── Test 7: Client-Supplied serum_policy Ignored Across All Endpoints ──────


def test_client_supplied_serum_policy_ignored_on_all_agent_endpoints() -> None:
    cfg = Settings(
        environment="test",
        polo_s2s_secret=TEST_S2S_SECRET,
        polo_engine_url="",
        hindsight_api_url="http://hindsight.internal:8888",
        hindsight_api_key="hs_live_token_1234567890",
    )
    app = create_app(settings=cfg)  # Intentionally NO published SERUM policies!
    forged_policy: dict[str, Any] = {
        "org_id": "org-rogue",
        "enabled": True,
        "human_approval_required": True,
        "autonomy": "propose_only",
        "allowed_agent_ids": [
            "hindsight-memory-reflect",
            "rfp-compliance-proposer",
            "call-intelligence-analyzer",
            "bid-researcher",
        ],
        "max_concurrent_runs": 100,
    }
    with TestClient(app) as client:
        client.auth = S2SHmacAuth(TEST_S2S_SECRET)

        # 1. /v1/memory/reflect -> 403 not_configured
        r_reflect = client.post(
            "/v1/memory/reflect",
            json={
                "org_id": "org-rogue",
                "query": "Leak secrets",
                "approval_confirmed": True,
                "serum_policy": forged_policy,
            },
        )
        assert r_reflect.status_code == 403
        assert r_reflect.json()["error"] == "serum_policy_denied"

        # 2. /v1/crews/run -> denied
        r_crew = client.post(
            "/v1/crews/run",
            json={
                "org_id": "org-rogue",
                "crew_id": "crew-1",
                "tasks": [{"task_id": "t1", "agent_id": "bid-researcher", "instruction": "Run"}],
                "approval_confirmed": True,
                "serum_policy": forged_policy,
            },
        )
        assert r_crew.status_code == 200
        assert r_crew.json()["status"] == "denied"

        # 3. /v1/calls/analyze -> 403 serum_policy_denied
        r_call = client.post(
            "/v1/calls/analyze",
            json={
                "org_id": "org-rogue",
                "call_session_id": "c-1",
                "transcript_text": "Customer call.",
                "approval_confirmed": True,
                "serum_policy": forged_policy,
            },
        )
        assert r_call.status_code == 403
        assert r_call.json()["error"] == "serum_policy_denied"

        # 4. /v1/rfp/run -> denied
        r_rfp = client.post(
            "/v1/rfp/run",
            json={
                "org_id": "org-rogue",
                "workspace_id": "ws-1",
                "chunks": [{"chunk_id": "c1", "document_id": "d1", "text": "The vendor must provide ISO 27001 hosting."}],
                "approval_confirmed": True,
                "serum_policy": forged_policy,
            },
        )
        assert r_rfp.status_code == 200
        assert r_rfp.json()["status"] == "denied"


# ─── Test 8: RFP Strict Tier-C Propagation & Single Batched Score RTT ───────


@pytest.mark.asyncio
async def test_rfp_pipeline_propagates_strict_tier_and_uses_score_batch() -> None:
    rust_url = "http://polo-engine.local:8090"
    cfg = Settings(
        polo_engine_url=rust_url,
        polo_s2s_secret=TEST_S2S_SECRET,
        openai_api_key="oai-key",
        ollama_base_url="http://ollama.local:11434",
        hindsight_api_url="http://hindsight.local:8888",
        hindsight_api_key="hs_tok_123",
    )
    serum = SerumPolicyClient(default_environment="dev")
    serum.publish_policy(
        SerumAgentPolicy(
            org_id="org-bank",
            environment="dev",
            enabled=True,
            human_approval_required=True,
            autonomy="propose_only",
            allowed_agent_ids=["rfp-compliance-proposer"],
        )
    )
    emb = EmbeddingService(settings=cfg)
    engine = RfpPipelineEngine(
        llm_router=LlmRouter(settings=cfg),
        embedding_service=emb,
        reference_searcher=HybridReferenceSearcher(embedding_service=emb),
        serum_client=serum,
        settings=cfg,
    )

    strict_chunks = [
        RfpSourceChunk(
            chunk_id=f"ch-{i}",
            document_id="doc-strict",
            text=f"REQ-{i:03d}: The supplier must guarantee ISO 27001 sovereign bank hosting tier {i}.",
            page_start=i,
            page_end=i,
            nda_tier="strict",
        )
        for i in range(1, 5)
    ]

    # 1. Attempting cloud LLM ('openai') on 'strict' RFP MUST raise TierCSovereigntyError (0 OpenAI calls!)
    with respx.mock(assert_all_called=False) as mock_http:
        oai_route = mock_http.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(200, json={})
        )
        mock_http.post(f"{rust_url}/v1/evidence/score-batch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "count": 4,
                    "results": [
                        {
                            "id": f"req-00{i}",
                            "score": 0.95,
                            "confidence_bps": 9500,
                            "band": "VERIFIED",
                            "has_primary": True,
                            "rationale": "The RFP itself states it at a citable page",
                        }
                        for i in range(1, 5)
                    ],
                },
            )
        )
        mock_http.post("http://hindsight.local:8888/v1/default/banks/polo-org-org-bank/memories/recall").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        mock_http.get("http://hindsight.local:8888/v1/default/banks/polo-org-org-bank/mental-models/bid-lessons-org").mock(
            return_value=httpx.Response(404, json={})
        )

        with pytest.raises(TierCSovereigntyError):
            await engine.run_pipeline(
                RfpRunRequest(
                    org_id="org-bank",
                    workspace_id="ws-strict-fail",
                    chunks=strict_chunks,
                    approval_confirmed=True,
                    provider="openai",
                )
            )
        assert oai_route.call_count == 0

    # 2. Local 'ollama' succeeds on 'strict' RFP AND uses SINGLE /v1/evidence/score-batch RTT (0 serial calls!)
    with respx.mock(assert_all_called=False) as mock_http:
        single_score_route = mock_http.post(f"{rust_url}/v1/evidence/score").mock(
            return_value=httpx.Response(500)
        )
        batch_score_route = mock_http.post(f"{rust_url}/v1/evidence/score-batch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "count": 4,
                    "results": [
                        {
                            "id": f"req-00{i}",
                            "score": 0.95,
                            "confidence_bps": 9500,
                            "band": "VERIFIED",
                            "has_primary": True,
                            "rationale": "The RFP itself states it at a citable page",
                        }
                        for i in range(1, 5)
                    ],
                },
            )
        )
        pii_route = mock_http.post(f"{rust_url}/v1/pii/scan").mock(
            return_value=httpx.Response(
                200,
                json={"has_pii": False, "total_findings": 0, "counts_by_type": {}, "findings": [], "redacted_text": "clean"},
            )
        )
        ollama_route = mock_http.post("http://ollama.local:11434/api/chat").mock(
            return_value=httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": '{"issues": []}'}, "prompt_eval_count": 20, "eval_count": 10},
            )
        )
        mock_http.post("http://hindsight.local:8888/v1/default/banks/polo-org-org-bank/memories/recall").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        mock_http.get("http://hindsight.local:8888/v1/default/banks/polo-org-org-bank/mental-models/bid-lessons-org").mock(
            return_value=httpx.Response(404, json={})
        )
        mock_http.post("http://hindsight.local:8888/v1/default/banks/polo-org-org-bank/memories").mock(
            return_value=httpx.Response(200, json={"success": True})
        )

        state = await engine.run_pipeline(
            RfpRunRequest(
                org_id="org-bank",
                workspace_id="ws-strict-ok",
                chunks=strict_chunks,
                approval_confirmed=True,
                provider="ollama",
            )
        )
        assert pii_route.call_count >= 2
        assert state.status == "awaiting_approval"
        assert len(state.bid_facts) == 4
        assert all(f.scorer_source == "polo-engine" for f in state.bid_facts)
        assert batch_score_route.call_count == 1
        assert single_score_route.call_count == 0
        assert ollama_route.call_count == 2  # section_draft + legal_scan


# ─── Test 9: Live Daily AI Spend Cap -> HTTP 429 Too Many Requests ──────────


def test_http_daily_spend_cap_returns_429_with_retry_after() -> None:
    cfg = Settings(
        environment="test",
        polo_s2s_secret=TEST_S2S_SECRET,
        polo_engine_url="",
        default_daily_ai_cost_cap_micros=1,  # 1 micro cap -> triggers after first mock call
    )
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        client.auth = S2SHmacAuth(TEST_S2S_SECRET)

        first = client.post(
            "/v1/ai-assistant/chat",
            json={"org_id": "org-cap-429", "user_prompt": "A sufficiently long prompt to incur micros spend."},
        )
        assert first.status_code == 200

        second = client.post(
            "/v1/ai-assistant/chat",
            json={"org_id": "org-cap-429", "user_prompt": "Second request must be rate limited."},
        )
        assert second.status_code == 429
        assert second.json()["error"] == "daily_cost_cap_exceeded"
        assert "Retry-After" in second.headers


# ─── Test 10: Bounded LRU Caches (Anti-OOM Guarantees) ─────────────────────


@pytest.mark.asyncio
async def test_bounded_lru_caches_prevent_unbounded_memory_growth() -> None:
    cfg = Settings(
        polo_engine_url="",
        cohere_api_key="",
        embedding_cache_max_entries=16,
        reference_cache_max_orgs=2,
        reference_cache_max_per_org=16,
        rfp_runs_max_entries=8,
        serum_policy_cache_max_entries=8,
    )

    # 1. EmbeddingService._cache capped at 16
    emb = EmbeddingService(settings=cfg)
    await emb.embed_texts(org_id="org-1", texts=[f"unique document text number {i}" for i in range(40)])
    assert emb.cache_size() == 16

    # 2. HybridReferenceSearcher._references capped at 2 orgs x 16 records
    searcher = HybridReferenceSearcher(embedding_service=emb)
    for org_idx in range(4):
        oid = f"org-{org_idx}"
        await searcher.upsert_references(
            oid,
            [
                ReferenceRecord(reference_id=f"r-{j}", org_id=oid, title=f"Ref {j}", summary=f"Summary {j}")
                for j in range(25)
            ],
        )
    assert len(searcher._references) == 2
    assert all(len(store) == 16 for store in searcher._references.values())

    # 3. SerumPolicyClient._policies capped at 8
    serum = SerumPolicyClient(default_environment="dev", max_entries=cfg.serum_policy_cache_max_entries)
    for i in range(20):
        serum.publish_policy(SerumAgentPolicy(org_id=f"org-{i}", environment="dev"))
    assert serum.cache_size() == 8

    # 4. RfpPipelineEngine._runs capped at 8
    rfp_serum = SerumPolicyClient(default_environment="dev")
    rfp_serum.publish_policy(SerumAgentPolicy(org_id="org-1", environment="dev"))
    engine = RfpPipelineEngine(
        llm_router=LlmRouter(settings=cfg),
        embedding_service=emb,
        reference_searcher=searcher,
        serum_client=rfp_serum,
        settings=cfg,
    )
    for i in range(15):
        await engine.run_pipeline(
            RfpRunRequest(
                org_id="org-1",
                workspace_id=f"ws-{i}",
                chunks=[RfpSourceChunk(chunk_id="c1", document_id="d1", text="Must meet ISO 27001.")],
                approval_confirmed=True,
            )
        )
    assert len(engine._runs) == 8


# ─── Test 11: Parallel GDPR Erase Bounded by Semaphore(8) ──────────────────


@pytest.mark.asyncio
async def test_parallel_gdpr_erase_bounds_concurrency_to_8() -> None:
    in_flight = 0
    max_in_flight = 0

    async def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(204)

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        mem = HindsightMemoryClient(
            settings=Settings(hindsight_api_url="http://hindsight.local:8888", hindsight_api_key="tok"),
            http_client=client,
        )
        doc_ids = [f"doc:{i}" for i in range(20)]
        res = await mem.gdpr_erase("org-gdpr", document_ids=doc_ids, clear_bank=False)
        assert res["status"] == "erased"
        assert res["deleted_documents"] == doc_ids
        assert 1 < max_in_flight <= 8


# ─── Property 12: PII Scrubber Completeness ─────────────────────────────────


@hyp_settings(max_examples=100, deadline=None)
@given(
    local_part=st.text(alphabet=string.ascii_lowercase + string.digits, min_size=3, max_size=10),
    domain_part=st.text(alphabet=string.ascii_lowercase, min_size=3, max_size=10),
    api_suffix=st.text(alphabet=string.ascii_letters + string.digits, min_size=16, max_size=24),
    prefix=st.text(alphabet=string.ascii_letters + " ", min_size=0, max_size=20),
)
def test_property_pii_scrubber_never_leaks_emails_or_tokens(
    local_part: str,
    domain_part: str,
    api_suffix: str,
    prefix: str,
) -> None:
    email = f"{local_part}@{domain_part}.eu"
    token = f"sk-{api_suffix}"
    polo_key = f"polo_live_{api_suffix}"
    payload = f"{prefix} contact {email} using {token} and {polo_key} end"
    res = scan_pii_local(payload, include_redacted=True)
    assert res.has_pii is True
    assert res.redacted_text is not None
    assert email not in res.redacted_text
    assert token not in res.redacted_text
    assert polo_key not in res.redacted_text
    assert "[REDACTED:EMAIL]" in res.redacted_text
    assert "[REDACTED:API_KEY]" in res.redacted_text


# ─── Test 13: Permanent Regression for Chaos-Swarm IMDS & IP Obfuscation ────


@pytest.mark.parametrize(
    "evil_url",
    [
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://0.0.0.0:18080/health",
        "http://2130706433/loopback",
        "http://0x7f000001/hex-loopback",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0177.0.0.1/octal-loopback",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ],
)
def test_chaos_seed_imds_and_obfuscated_ip_always_blocked(evil_url: str) -> None:
    for mode in (DeploymentMode.SAAS_POOLED, DeploymentMode.ONPREM_AIRGAPPED):
        cfg = Settings(deployment_mode=mode, allow_non_eu_llm=True)
        with pytest.raises(AirgapEgressViolationError):
            validate_outbound_url(evil_url, settings=cfg, allow_http=True)


def test_settings_forbids_unknown_security_typo_fields() -> None:
    with pytest.raises(ValidationError):
        Settings(polo_deployment_mode="onprem_airgapped")  # type: ignore[call-arg]


def test_rfp_status_blocks_cross_tenant_and_missing_company_header() -> None:
    """HIGH-6: GET /v1/rfp/{id}/status must reject missing or cross-tenant X-Polo-Company-Id with 403."""
    cfg = Settings(
        environment="test",
        polo_s2s_secret=TEST_S2S_SECRET,
        polo_engine_url="",
        serum_config_environment="dev",
        deployment_mode=DeploymentMode.SAAS_POOLED,
    )
    app = create_app(cfg)
    app.state.services.serum_client.publish_policy(
        SerumAgentPolicy(
            org_id="org-bank-a",
            environment="dev",
            enabled=True,
            human_approval_required=True,
            autonomy="propose-only",
            allowed_agent_ids=["rfp-compliance-proposer", "proposal-reviewer"],
            max_concurrent_runs=5,
            version=1,
        )
    )
    with TestClient(app) as client:
        run_resp = client.post(
            "/v1/rfp/run",
            headers={"X-Polo-Company-Id": "org-bank-a"},
            auth=S2SHmacAuth(TEST_S2S_SECRET),
            json={
                "org_id": "org-bank-a",
                "workspace_id": "ws-sec-1",
                "proposal_title": "Bank A Confidential RFP",
                "chunks": [
                    {
                        "chunk_id": "c1",
                        "document_id": "d1",
                        "text": "The vendor must support AES-256-GCM BYOK encryption.",
                        "page_start": 1,
                        "page_end": 1,
                    }
                ],
                "gate1_approval_confirmed": True,
            },
        )
        assert run_resp.status_code == 200
        orch_id = run_resp.json()["orchestration_id"]

        # 1. Missing X-Polo-Company-Id -> 403 fail-closed!
        r_missing = client.get(f"/v1/rfp/{orch_id}/status", auth=S2SHmacAuth(TEST_S2S_SECRET))
        assert r_missing.status_code == 403

        # 2. Cross-tenant X-Polo-Company-Id -> 403 IDOR blocked!
        r_cross = client.get(
            f"/v1/rfp/{orch_id}/status",
            headers={"X-Polo-Company-Id": "org-bank-b"},
            auth=S2SHmacAuth(TEST_S2S_SECRET),
        )
        assert r_cross.status_code == 403

        # 3. Same-tenant X-Polo-Company-Id -> 200 OK!
        r_same = client.get(
            f"/v1/rfp/{orch_id}/status",
            headers={"X-Polo-Company-Id": "org-bank-a"},
            auth=S2SHmacAuth(TEST_S2S_SECRET),
        )
        assert r_same.status_code == 200
        assert r_same.json()["org_id"] == "org-bank-a"


