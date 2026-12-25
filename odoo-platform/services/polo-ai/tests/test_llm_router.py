"""Tests for all 5 Direct LLM Providers + Dust + Mock + EU AI Act Art. 50 Audit."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.config import Settings
from app.llm_router import (
    LlmRequest,
    LlmRouter,
    ProviderCredentials,
    build_provider_request,
)
from app.security import AirgapEgressViolationError, DailyCostCapExceededError


def test_build_provider_requests_all_five_direct_providers_and_dust() -> None:
    cfg = Settings(
        anthropic_api_key="ant-key",
        openai_api_key="oai-key",
        kimi_api_key="kimi-key",
        nvidia_nim_api_key="nim-key",
        ollama_base_url="http://ollama.local:11434",
        dust_api_key="dust-key",
        dust_workspace_id="ws-polo-42",
    )

    # 1. Claude (/v1/messages)
    claude_req = build_provider_request(
        provider="claude", system_prompt="sys", user_prompt="usr", settings=cfg
    )
    assert claude_req.url == "https://api.anthropic.com/v1/messages"
    assert claude_req.headers["x-api-key"] == "ant-key"
    assert claude_req.headers["anthropic-version"] == "2023-06-01"
    assert claude_req.json_body["system"] == "sys"
    assert claude_req.json_body["messages"][0] == {"role": "user", "content": "usr"}

    # 2. OpenAI (/v1/chat/completions)
    openai_req = build_provider_request(
        provider="openai", system_prompt="sys", user_prompt="usr", settings=cfg
    )
    assert openai_req.url == "https://api.openai.com/v1/chat/completions"
    assert openai_req.headers["Authorization"] == "Bearer oai-key"
    assert openai_req.json_body["messages"][0]["role"] == "system"

    # 3. Kimi / Moonshot (/v1/chat/completions)
    kimi_req = build_provider_request(
        provider="kimi", system_prompt="sys", user_prompt="usr", settings=cfg
    )
    assert kimi_req.url == "https://api.moonshot.cn/v1/chat/completions"
    assert kimi_req.headers["Authorization"] == "Bearer kimi-key"
    assert "moonshot" in kimi_req.model

    # 4. NVIDIA NIM (/v1/chat/completions)
    nim_req = build_provider_request(
        provider="nvidia_nim", system_prompt="sys", user_prompt="usr", settings=cfg
    )
    assert nim_req.url == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert nim_req.headers["Authorization"] == "Bearer nim-key"
    assert nim_req.json_body["messages"][1]["content"] == "usr"

    # 5a. Gemma via local Ollama (/api/chat)
    gemma_ollama = build_provider_request(
        provider="gemma", system_prompt="sys", user_prompt="usr", settings=cfg
    )
    assert gemma_ollama.url == "http://ollama.local:11434/api/chat"
    assert gemma_ollama.json_body["stream"] is False
    assert "gemma" in gemma_ollama.model

    # 5b. Gemma via OpenAI-compat endpoint (/v1/chat/completions)
    gemma_oai = build_provider_request(
        provider="gemma",
        system_prompt="sys",
        user_prompt="usr",
        settings=cfg,
        credentials=ProviderCredentials(gemma_openai_compat=True),
    )
    assert gemma_oai.url == "http://ollama.local:11434/v1/chat/completions"

    # 6. Dust Workspace API
    dust_req = build_provider_request(
        provider="dust", system_prompt="sys", user_prompt="usr", settings=cfg, action="bid-defense"
    )
    assert dust_req.url == "https://dust.tt/api/v1/w/ws-polo-42/assistant/conversations"
    assert dust_req.headers["Authorization"] == "Bearer dust-key"
    assert dust_req.json_body["blocking"] is True
    assert dust_req.json_body["message"]["mentions"][0]["configurationId"] == dust_req.model


@pytest.mark.asyncio
async def test_llm_router_executes_all_providers_with_pii_scrub_and_art50_audit() -> None:
    # By default allow_non_eu_llm=False blocks Moonshot China (api.moonshot.cn)
    eu_router = LlmRouter(settings=Settings(polo_engine_url="", kimi_api_key="kimi-key"))
    with pytest.raises(AirgapEgressViolationError):
        await eu_router.complete(
            LlmRequest(
                org_id="org-acme",
                action="test_route",
                provider="kimi",
                system_instruction="Respond concisely",
                untrusted_user_input="Check compliance",
            )
        )

    cfg = Settings(
        polo_engine_url="",
        allow_non_eu_llm=True,
        anthropic_api_key="ant-key",
        openai_api_key="oai-key",
        kimi_api_key="kimi-key",
        nvidia_nim_api_key="nim-key",
        ollama_base_url="http://ollama.local:11434",
        dust_api_key="dust-key",
        dust_workspace_id="ws-1",
    )
    router = LlmRouter(settings=cfg)

    with respx.mock() as mock_http:
        mock_http.post("https://api.anthropic.com/v1/messages").mock(
            return_value=httpx.Response(
                200,
                json={
                    "content": [{"type": "text", "text": "Claude answer for contact ceo@buyer.eu"}],
                    "usage": {"input_tokens": 120, "output_tokens": 40},
                },
            )
        )
        mock_http.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "OpenAI grounded response"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                },
            )
        )
        mock_http.post("https://api.moonshot.cn/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "Kimi grounded response"}}],
                    "usage": {"prompt_tokens": 90, "completion_tokens": 25},
                },
            )
        )
        mock_http.post("https://integrate.api.nvidia.com/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "NIM grounded response"}}],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 20},
                },
            )
        )
        mock_http.post("http://ollama.local:11434/api/chat").mock(
            return_value=httpx.Response(
                200,
                json={
                    "message": {"role": "assistant", "content": "Gemma local response"},
                    "prompt_eval_count": 70,
                    "eval_count": 15,
                },
            )
        )
        mock_http.post("https://dust.tt/api/v1/w/ws-1/assistant/conversations").mock(
            return_value=httpx.Response(
                200,
                json={
                    "conversation": {
                        "content": [[{"type": "agent_message", "content": "Dust agent synthesis"}]]
                    }
                },
            )
        )

        # Verify PII in prompt is scrubbed BEFORE leaving polo-ai AND scrubbed in Art. 50 audit!
        claude_resp = await router.complete(
            LlmRequest(
                org_id="org-acme",
                action="bid_summary",
                provider="claude",
                system_instruction="Summarize bid",
                untrusted_user_input="Email ciso@secret-client.com with key sk-secretToken1234567890",
            )
        )
        assert claude_resp.status == "ok"
        assert len(claude_resp.audit.prompt_sha256) == 64
        assert len(claude_resp.audit.response_sha256) == 64
        assert claude_resp.audit.pii_redacted_count >= 2
        assert "ciso@secret-client.com" not in claude_resp.audit.prompt_preview_scrubbed
        assert "sk-secretToken1234567890" not in claude_resp.audit.prompt_preview_scrubbed
        assert "ceo@buyer.eu" not in claude_resp.audit.response_preview_scrubbed
        assert "[REDACTED:EMAIL]" in claude_resp.audit.response_preview_scrubbed
        assert claude_resp.audit.cost_micros > 0
        assert claude_resp.audit.input_tokens == 120
        assert claude_resp.audit.output_tokens == 40

        for provider_name, expected_fragment in (
            ("openai", "OpenAI"),
            ("kimi", "Kimi"),
            ("nvidia_nim", "NIM"),
            ("gemma", "Gemma"),
            ("dust", "Dust"),
        ):
            r = await router.complete(
                LlmRequest(
                    org_id="org-acme",
                    action="test_route",
                    provider=provider_name,  # type: ignore[arg-type]
                    system_instruction="Respond concisely",
                    untrusted_user_input="Check compliance",
                )
            )
            assert r.status == "ok"
            assert expected_fragment in r.text
            assert len(r.audit.prompt_sha256) == 64
            assert len(r.audit.response_sha256) == 64


@pytest.mark.asyncio
async def test_llm_router_returns_unavailable_on_outage_and_enforces_cost_cap() -> None:
    cfg = Settings(polo_engine_url="", openai_api_key="oai-key")
    router = LlmRouter(settings=cfg)

    with respx.mock() as mock_http:
        mock_http.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(503, text="Upstream down")
        )
        resp = await router.complete(
            LlmRequest(
                org_id="org-acme",
                action="draft",
                provider="openai",
                system_instruction="Draft",
                untrusted_user_input="Hello",
            )
        )
        assert resp.status == "UNAVAILABLE"
        assert resp.audit.status == "UNAVAILABLE"
        assert resp.text == ""

    # Daily cost cap enforcement raises DailyCostCapExceededError (HTTP 429 on API surface)
    router._daily_spend_micros[("org-capped", router.invocations[0].created_at[:10])] = 1_000_000
    with pytest.raises(DailyCostCapExceededError) as exc_info:
        await router.complete(
            LlmRequest(
                org_id="org-capped",
                action="draft",
                provider="mock",
                system_instruction="Draft",
                untrusted_user_input="Hello",
                daily_cost_cap_micros=500_000,
            )
        )
    assert exc_info.value.org_id == "org-capped"
    assert router.invocations[-1].status == "blocked"
    assert router.invocations[-1].error_reason == "daily_cost_cap_exceeded"
