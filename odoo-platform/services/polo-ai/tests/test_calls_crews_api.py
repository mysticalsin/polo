"""Tests for Deepgram Call Analysis, all 6 AI Assistant actions, Crews, Competitor Research & Health."""

from __future__ import annotations

import asyncio
import json
import socket
import time

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.calls_ai import CallAnalyzeRequest, CallIntelligenceService, DeepgramClient
from app.config import Settings
from app.crews import (
    ASSISTANT_SYSTEM_PROMPTS,
    CompetitorResearchRequest,
    CompetitorResearchService,
    CompetitorSourceDocument,
    CrewRunner,
    CrewRunRequest,
    CrewTaskSpec,
)
from app.llm_router import LlmRouter
from app.main import create_app
from app.security import (
    NdaTierDViolationError,
    SerumAgentPolicy,
    SerumPolicyClient,
    SerumPolicyDeniedError,
    build_s2s_headers,
)
from tests.conftest import TEST_S2S_SECRET


@pytest.mark.asyncio
async def test_deepgram_nova3_and_serum_routed_call_analysis_outputs_pending_insights(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    cfg = Settings(polo_engine_url="", deepgram_api_key="dg-secret")
    router = LlmRouter(settings=cfg)
    serum = SerumPolicyClient(default_environment="dev")
    serum.publish_policy(published_serum_policy)
    dg = DeepgramClient(settings=cfg)
    svc = CallIntelligenceService(llm_router=router, serum_client=serum, deepgram_client=dg)

    with respx.mock() as mock_http:
        dg_route = mock_http.post("https://api.deepgram.com/v1/listen").mock(
            return_value=httpx.Response(
                200,
                json={
                    "metadata": {"duration": 185.5},
                    "results": {
                        "channels": [
                            {
                                "detected_language": "en",
                                "alternatives": [
                                    {
                                        "transcript": "We need ISO 27001 certification and CFO pricing sign-off next week."
                                    }
                                ],
                            }
                        ],
                        "utterances": [
                            {
                                "speaker": 0,
                                "start": 0.0,
                                "end": 4.2,
                                "transcript": "We need ISO 27001 certification.",
                            }
                        ],
                    },
                },
            )
        )

        result = await svc.analyze_call(
            CallAnalyzeRequest(
                org_id="org-acme",
                call_session_id="call-77",
                opportunity_id="opp-101",
                audio_url="https://recordings.example.com/call-77.wav",
                approval_confirmed=True,
                provider="mock",
            )
        )
        assert dg_route.call_count == 1
        assert result.status == "ok"
        assert result.transcription.provider == "deepgram-nova-3"
        assert "ISO 27001" in result.transcription.transcript_text
        assert len(result.key_points) >= 1
        assert len(result.objections) >= 1
        assert len(result.next_steps) >= 1
        assert result.sentiment == "positive"

        # CRITICAL: Routed strictly through llm_router (EU AI Act Art. 50 audit recorded!)
        assert len(router.invocations) == 1
        assert router.invocations[0].action == "call_analysis"
        assert result.invocation_audit.invocation_id == router.invocations[0].invocation_id

        # CRITICAL: Every emitted AiInsight MUST have status == 'pending'!
        assert len(result.ai_insights) >= 1
        assert all(ins.status == "pending" for ins in result.ai_insights)

    # NDA Tier-D call recording blocks before Deepgram or LLM!
    with pytest.raises(NdaTierDViolationError):
        await svc.analyze_call(
            CallAnalyzeRequest(
                org_id="org-acme",
                call_session_id="call-secret",
                transcript_text="Classified board discussion",
                nda_tier="tier_d_no_ai",
                approval_confirmed=True,
            )
        )


def test_all_six_ai_assistant_actions_and_sse_streaming(api_client: TestClient) -> None:
    expected_actions = [
        "email-draft",
        "sentiment",
        "meeting-prep",
        "enrich",
        "account-intel",
        "bid-defense",
        "chat",
    ]
    assert sorted(ASSISTANT_SYSTEM_PROMPTS.keys()) == sorted(expected_actions)

    for action in expected_actions:
        resp = api_client.post(
            f"/v1/ai-assistant/{action}",
            json={
                "org_id": "org-acme",
                "context_items": [
                    {
                        "id": "note-1",
                        "source": "Opportunity 360",
                        "text": "Client requires EU cloud residency and ISO 27001 attestation.",
                    }
                ],
                "user_prompt": f"Run {action} for Acme Corp",
                "provider": "mock",
            },
        )
        assert resp.status_code == 200, f"action={action} failed: {resp.text}"
        body = resp.json()
        assert body["action"] == action
        assert body["status"] == "ok"
        assert len(body["citations"]) == 1
        assert body["citations"][0]["source_id"] == "note-1"
        assert len(body["invocation_audit"]["prompt_sha256"]) == 64

    # SSE streaming mode
    sse_resp = api_client.post(
        "/v1/ai-assistant/bid-defense",
        json={
            "org_id": "org-acme",
            "context_items": [{"id": "c-1", "source": "BidMatrix", "text": "Bid score 82/100"}],
            "stream": True,
        },
    )
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert "event: delta" in sse_resp.text
    assert "event: done" in sse_resp.text

    # NDA Tier-D returns HTTP 403 fail-closed
    tier_d_resp = api_client.post(
        "/v1/ai-assistant/email-draft",
        json={
            "org_id": "org-acme",
            "nda_tier": "tier_d_no_ai",
            "user_prompt": "Draft email on restricted deal",
        },
    )
    assert tier_d_resp.status_code == 403
    assert tier_d_resp.json()["error"] == "nda_tier_d_blocked"


@pytest.mark.asyncio
async def test_crew_runner_sequential_parallel_serum_gate_and_cancellation(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    cfg = Settings(polo_engine_url="")
    router = LlmRouter(settings=cfg)
    serum = SerumPolicyClient(default_environment="dev")
    serum.publish_policy(published_serum_policy)
    runner = CrewRunner(llm_router=router, serum_client=serum)

    tasks = [
        CrewTaskSpec(task_id="t1", agent_id="bid-researcher", instruction="Gather account context"),
        CrewTaskSpec(task_id="t2", agent_id="proposal-reviewer", instruction="Audit proposal risks"),
    ]

    # Denied when approval_confirmed=False
    denied = await runner.run_crew(
        CrewRunRequest(
            org_id="org-acme",
            crew_id="crew-bid",
            mode="sequential",
            tasks=tasks,
            approval_confirmed=False,
        )
    )
    assert denied.status == "denied"
    assert len(denied.task_results) == 0

    # Allowed sequential execution
    seq_res = await runner.run_crew(
        CrewRunRequest(
            org_id="org-acme",
            crew_id="crew-bid",
            mode="sequential",
            tasks=tasks,
            approval_confirmed=True,
        )
    )
    assert seq_res.status == "completed"
    assert len(seq_res.task_results) == 2
    assert all(r.status == "completed" for r in seq_res.task_results)

    # Allowed parallel execution
    par_res = await runner.run_crew(
        CrewRunRequest(
            org_id="org-acme",
            crew_id="crew-bid",
            mode="parallel",
            tasks=tasks,
            approval_confirmed=True,
        )
    )
    assert par_res.status == "completed"
    assert len(par_res.task_results) == 2

    # Cooperative cancellation before start cancels all tasks cleanly
    cancel_ev = asyncio.Event()
    cancel_ev.set()
    cancelled = await runner.run_crew(
        CrewRunRequest(
            org_id="org-acme",
            crew_id="crew-bid",
            mode="sequential",
            tasks=tasks,
            approval_confirmed=True,
        ),
        cancel_event=cancel_ev,
    )
    assert cancelled.status == "cancelled"
    assert all(r.status == "cancelled" for r in cancelled.task_results)


@pytest.mark.asyncio
async def test_competitor_research_ssrf_guard_and_cite_or_omit_url_filter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    cfg = Settings(polo_engine_url="")
    router = LlmRouter(settings=cfg)
    svc = CompetitorResearchService(llm_router=router, settings=cfg)

    verified_url = "https://www.usaspending.gov/award/CONT_AWD_12345"
    hallucinated_url = "https://fake-hallucinated.example.com/invented-report"

    mock_payload = json.dumps(
        {
            "insights": [
                {
                    "title": "Verified public federal cloud contract",
                    "summary": "Won $12M cloud modernization award in Q2.",
                    "category": "public_awards",
                    "source_url": verified_url,
                },
                {
                    "title": "Hallucinated unverified rumor",
                    "summary": "Invented pricing discount claim.",
                    "category": "pricing",
                    "source_url": hallucinated_url,
                },
                {
                    "title": "Uncited claim without URL",
                    "summary": "Missing citation entirely.",
                    "category": "general",
                    "source_url": "",
                },
            ]
        }
    )

    result = await svc.research(
        CompetitorResearchRequest(
            org_id="org-acme",
            competitor_name="RivalCloud Inc",
            seed_urls=[
                "http://169.254.169.254/latest/meta-data/",  # SSRF metadata blocked
                "https://127.0.0.1/internal",  # SSRF loopback blocked
                "https://10.0.0.8/private",  # SSRF RFC1918 blocked
            ],
            fetched_documents=[
                CompetitorSourceDocument(
                    url=verified_url,
                    title="USAspending Award",
                    content="RivalCloud Inc won a $12M federal cloud modernization contract.",
                )
            ],
            provider="mock",
            mock_llm_response=mock_payload,
        )
    )

    assert result.verified_source_urls == [verified_url]
    assert len(result.rejected_urls) == 3
    # Cite-or-Omit guard MUST keep ONLY the verified URL insight and drop the 2 unverified ones!
    assert len(result.insights) == 1
    assert result.insights[0].source_url == verified_url
    assert result.dropped_unverified_insights == 2


def test_health_livez_metrics_and_remaining_http_endpoints(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    assert api_client.get("/livez").status_code == 200
    assert api_client.get("/health").status_code == 200
    assert api_client.get("/healthz").status_code == 200

    # Call analysis via HTTP returns pending insights
    call_resp = api_client.post(
        "/v1/calls/analyze",
        json={
            "org_id": "org-acme",
            "call_session_id": "call-http-1",
            "transcript_text": "We need ISO 27001 certification and EU data residency by Q3.",
            "approval_confirmed": True,
        },
    )
    assert call_resp.status_code == 200
    call_data = call_resp.json()
    assert all(ins["status"] == "pending" for ins in call_data["ai_insights"])

    # Crews run via HTTP
    crew_resp = api_client.post(
        "/v1/crews/run",
        json={
            "org_id": "org-acme",
            "crew_id": "crew-http",
            "mode": "parallel",
            "tasks": [
                {"task_id": "t1", "agent_id": "bid-researcher", "instruction": "Research client"}
            ],
            "approval_confirmed": True,
        },
    )
    assert crew_resp.status_code == 200
    assert crew_resp.json()["status"] == "completed"

    # Competitor research via HTTP
    comp_resp = api_client.post(
        "/v1/competitors/research",
        json={
            "org_id": "org-acme",
            "competitor_name": "RivalCloud",
            "fetched_documents": [
                {
                    "url": "https://www.usaspending.gov/award/1",
                    "title": "Award",
                    "content": "Awarded cloud deal.",
                }
            ],
        },
    )
    assert comp_resp.status_code == 200
    assert len(comp_resp.json()["insights"]) == 1

    # Embeddings & references search via HTTP
    emb_resp = api_client.post(
        "/v1/embeddings/embed",
        json={"org_id": "org-acme", "texts": ["EU sovereign cloud"]},
    )
    assert emb_resp.status_code == 200
    assert emb_resp.json()["items"][0]["dimensions"] == 1024

    ref_resp = api_client.post(
        "/v1/references/search",
        json={
            "org_id": "org-acme",
            "query": "EU sovereign cloud ISO 27001",
            "candidates": [
                {
                    "reference_id": "r1",
                    "org_id": "org-acme",
                    "title": "EU Sovereign Cloud",
                    "summary": "ISO 27001 EU cloud",
                    "tags": ["iso27001"],
                    "status": "validated",
                }
            ],
        },
    )
    assert ref_resp.status_code == 200
    assert ref_resp.json()["hits"][0]["reference_id"] == "r1"

    # Prometheus metrics endpoint
    m_resp = api_client.get("/metrics")
    assert m_resp.status_code == 200
    assert "polo_ai_uptime_seconds" in m_resp.text
    assert "polo_ai_requests_total" in m_resp.text

    # Call analysis denied by SERUM when approval_confirmed=False -> HTTP 403
    denied_call = api_client.post(
        "/v1/calls/analyze",
        json={
            "org_id": "org-acme",
            "call_session_id": "call-denied-1",
            "transcript_text": "Customer discussion.",
            "approval_confirmed": False,
        },
    )
    assert denied_call.status_code == 403
    assert denied_call.json()["error"] == "serum_policy_denied"


def test_production_metrics_bearer_token_enforcement() -> None:
    from app.main import create_app

    s2s_secret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    metrics_tok = "3c9e7b1d4a2f8065e1c3b7a9d0f2e4c6b8a0d2f4e6c8a0b2d4f6e8a0c2e4f6a8"

    # Production without METRICS_BEARER_TOKEN returns 404
    app_no_tok = create_app(
        settings=Settings(
            environment="production",
            polo_internal_s2s_secret=s2s_secret,
            metrics_bearer_token="",
            polo_engine_url="",
        )
    )
    with TestClient(app_no_tok) as client:
        assert client.get("/metrics").status_code == 404

    # Production with METRICS_BEARER_TOKEN enforces Bearer auth
    app_with_tok = create_app(
        settings=Settings(
            environment="production",
            polo_internal_s2s_secret=s2s_secret,
            metrics_bearer_token=metrics_tok,
            polo_engine_url="",
        )
    )
    with TestClient(app_with_tok) as client:
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        ok = client.get("/metrics", headers={"Authorization": f"Bearer {metrics_tok}"})
        assert ok.status_code == 200
        assert "polo_ai_uptime_seconds" in ok.text


def test_s2s_auth_middleware_enforces_401_on_v1_and_allows_hmac_or_bearer(
    unauth_api_client: TestClient,
) -> None:
    # 1. Health probes remain open without auth
    assert unauth_api_client.get("/healthz").status_code == 200
    assert unauth_api_client.get("/health").status_code == 200
    assert unauth_api_client.get("/livez").status_code == 200

    # 2. Unauthenticated /v1/* requests MUST return 401 Unauthorized
    rfp_unauth = unauth_api_client.post(
        "/v1/rfp/run",
        json={
            "org_id": "org-acme",
            "workspace_id": "ws-1",
            "chunks": [{"chunk_id": "c1", "document_id": "d1", "text": "Must support ISO 27001."}],
            "approval_confirmed": True,
        },
    )
    assert rfp_unauth.status_code == 401
    assert rfp_unauth.json()["error"] == "s2s_unauthorized"

    chat_unauth = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        json={"org_id": "org-acme", "user_prompt": "Summarize our EU cloud references."},
    )
    assert chat_unauth.status_code == 401
    assert chat_unauth.json()["error"] == "s2s_unauthorized"

    calls_unauth = unauth_api_client.post(
        "/v1/calls/analyze",
        json={
            "org_id": "org-acme",
            "call_session_id": "call-unauth",
            "transcript_text": "We need ISO 27001.",
            "approval_confirmed": True,
        },
    )
    assert calls_unauth.status_code == 401
    assert calls_unauth.json()["error"] == "s2s_unauthorized"

    # 3. Expired HMAC timestamp (>300s skew) -> 401 Unauthorized
    chat_body = json.dumps({"org_id": "org-acme", "user_prompt": "Hello chat"}).encode("utf-8")
    expired_headers = build_s2s_headers(
        TEST_S2S_SECRET, "POST", "/v1/ai-assistant/chat", chat_body, timestamp=int(time.time()) - 400
    )
    expired_resp = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        content=chat_body,
        headers={"Content-Type": "application/json", **expired_headers},
    )
    assert expired_resp.status_code == 401

    # 4. Tampered body with otherwise fresh HMAC -> 401 Unauthorized
    fresh_headers = build_s2s_headers(TEST_S2S_SECRET, "POST", "/v1/ai-assistant/chat", chat_body)
    tampered_resp = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        content=b'{"org_id":"org-evil","user_prompt":"tampered"}',
        headers={"Content-Type": "application/json", **fresh_headers},
    )
    assert tampered_resp.status_code == 401

    # 5. Wrong Bearer token -> 401 Unauthorized
    bad_bearer = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        json={"org_id": "org-acme", "user_prompt": "Hello"},
        headers={"Authorization": "Bearer wrong-secret"},
    )
    assert bad_bearer.status_code == 401

    # 6. Valid canonical S2S HMAC -> 200 OK on /v1/ai-assistant/chat
    hmac_ok = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        content=chat_body,
        headers={"Content-Type": "application/json", **fresh_headers},
    )
    assert hmac_ok.status_code == 200
    assert hmac_ok.json()["action"] == "chat"
    assert hmac_ok.json()["status"] == "ok"

    # 7. Valid constant-time Authorization: Bearer <s2s_secret> -> 200 OK on /v1/ai-assistant/chat
    bearer_ok = unauth_api_client.post(
        "/v1/ai-assistant/chat",
        json={"org_id": "org-acme", "message": "Summarize bid risks"},
        headers={"Authorization": f"Bearer {TEST_S2S_SECRET}"},
    )
    assert bearer_ok.status_code == 200
    assert bearer_ok.json()["action"] == "chat"
    assert bearer_ok.json()["status"] == "ok"

    # 8. Server with missing/weak S2S secret fails closed with 401 even when auth header sent
    app_no_secret = create_app(settings=Settings(environment="development", polo_s2s_secret="", polo_engine_url=""))
    with TestClient(app_no_secret) as closed_client:
        resp_closed = closed_client.post(
            "/v1/ai-assistant/chat",
            json={"org_id": "org-acme", "user_prompt": "Hi"},
            headers={"Authorization": f"Bearer {TEST_S2S_SECRET}"},
        )
        assert resp_closed.status_code == 401


@pytest.mark.asyncio
async def test_calls_ai_fails_closed_when_serum_policy_none_or_unapproved(
    api_client: TestClient,
) -> None:
    # Default approval_confirmed MUST be False!
    default_req = CallAnalyzeRequest(
        org_id="org-no-policy",
        call_session_id="call-default",
        transcript_text="Customer call",
    )
    assert default_req.approval_confirmed is False

    # Service-level fail-closed check: serum_policy=None and unconfigured org -> NEVER calls Deepgram or LLM!
    cfg = Settings(polo_engine_url="", deepgram_api_key="dg-secret")
    router = LlmRouter(settings=cfg)
    serum = SerumPolicyClient(default_environment="dev")  # Empty: NO policy published!
    dg = DeepgramClient(settings=cfg)
    svc = CallIntelligenceService(llm_router=router, serum_client=serum, deepgram_client=dg)

    with respx.mock(assert_all_called=False) as mock_http:
        dg_route = mock_http.post("https://api.deepgram.com/v1/listen").mock(
            return_value=httpx.Response(200, json={})
        )
        with pytest.raises(SerumPolicyDeniedError) as exc_info:
            await svc.analyze_call(
                CallAnalyzeRequest(
                    org_id="org-no-policy",
                    call_session_id="call-blocked",
                    audio_url="https://recordings.example.com/blocked.wav",
                    approval_confirmed=True,
                    serum_policy=None,
                )
            )
        assert exc_info.value.decision.status == "denied"
        assert dg_route.call_count == 0
        assert len(router.invocations) == 0

    # HTTP-level fail-closed check when org has NO SERUM policy -> 403 status='denied'
    http_no_policy = api_client.post(
        "/v1/calls/analyze",
        json={
            "org_id": "org-without-serum-policy",
            "call_session_id": "call-http-unconfigured",
            "transcript_text": "Should be blocked before LLM.",
            "approval_confirmed": True,
        },
    )
    assert http_no_policy.status_code == 403
    assert http_no_policy.json()["error"] == "serum_policy_denied"
    assert http_no_policy.json()["status"] == "denied"

    # HTTP-level fail-closed check when approval_confirmed is omitted (defaults to False) -> 403
    http_default_unapproved = api_client.post(
        "/v1/calls/analyze",
        json={
            "org_id": "org-acme",
            "call_session_id": "call-http-default-false",
            "transcript_text": "Missing approval_confirmed flag.",
        },
    )
    assert http_default_unapproved.status_code == 403
    assert http_default_unapproved.json()["status"] == "denied"


@pytest.mark.asyncio
async def test_competitor_research_defaults_resolve_dns_true_and_pins_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req = CompetitorResearchRequest(org_id="org-acme", competitor_name="RivalCloud")
    assert req.resolve_dns is True

    def _fake_dns(host: str, port: int, *_args, **_kwargs):
        if host == "loopback-rebind.example.org":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        if host == "metadata-rebind.example.org":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        if host == "public-intel.example.org":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        raise OSError(f"unmocked host {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns)

    cfg = Settings(polo_engine_url="")
    router = LlmRouter(settings=cfg)
    svc = CompetitorResearchService(llm_router=router, settings=cfg)

    with respx.mock() as mock_http:
        pinned_route = mock_http.get("https://93.184.216.34/profile").mock(
            return_value=httpx.Response(200, text="<html><body>RivalCloud public profile</body></html>")
        )
        result = await svc.research(
            CompetitorResearchRequest(
                org_id="org-acme",
                competitor_name="RivalCloud",
                seed_urls=[
                    "https://loopback-rebind.example.org/secret",
                    "https://metadata-rebind.example.org/latest/meta-data/",
                    "https://public-intel.example.org/profile",
                ],
                fetch_seed_urls=True,
                provider="mock",
            )
        )
        assert pinned_route.call_count == 1
        sent = pinned_route.calls.last.request
        assert str(sent.url) == "https://93.184.216.34/profile"
        assert sent.headers["Host"] == "public-intel.example.org"
        assert sent.extensions.get("sni_hostname") == "public-intel.example.org"
        assert result.verified_source_urls == ["https://public-intel.example.org/profile"]
        assert "https://loopback-rebind.example.org/secret" in result.rejected_urls
        assert "https://metadata-rebind.example.org/latest/meta-data/" in result.rejected_urls
        assert len(result.insights) == 1
        assert result.insights[0].source_url == "https://public-intel.example.org/profile"

