"""Vendor-independent 5-provider Direct LLM Router + Dust Executor + EU AI Act Art. 50 Audit."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.security import (
    AirgapEgressViolationError,
    DailyCostCapExceededError,
    NdaTier,
    NdaTierDViolationError,
    ProviderTrustClass,
    TierCSovereigntyError,
    assert_document_ai_safe,
    assert_documents_ai_safe,
    assert_provider_allowed_for_tier,
    build_safe_prompt,
    scan_and_redact_pii,
    scan_pii_local,
    strictest_nda_tier,
)

ProviderName = Literal[
    "claude",
    "openai",
    "kimi",
    "nvidia_nim",
    "gemma",
    "ollama",
    "vllm",
    "local",
    "dust",
    "mock",
]
SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "claude",
    "openai",
    "kimi",
    "nvidia_nim",
    "gemma",
    "ollama",
    "vllm",
    "local",
    "dust",
    "mock",
)

DEFAULT_MODELS: dict[str, str] = {
    "claude": "claude-3-5-sonnet-20241022",
    "openai": "gpt-4o-mini",
    "kimi": "moonshot-v1-32k",
    "nvidia_nim": "meta/llama-3.3-70b-instruct",
    "gemma": "gemma3:12b",
    "ollama": "gemma3:12b",
    "vllm": "meta/llama-3.3-70b-instruct",
    "local": "gemma3:12b",
    "dust": "polo-bid-assistant",
    "mock": "polo-deterministic-mock-v1",
}

# Pricing in integer USD micros per 1,000 tokens (input_micros, output_micros).
PROVIDER_PRICING_MICROS_PER_1K: dict[str, tuple[int, int]] = {
    "claude": (3_000, 15_000),
    "openai": (150, 600),
    "kimi": (1_200, 3_600),
    "nvidia_nim": (400, 1_200),
    "gemma": (0, 0),  # Local Ollama
    "ollama": (0, 0),  # Local Ollama
    "vllm": (0, 0),  # Local vLLM
    "local": (0, 0),  # Local on-prem LLM
    "dust": (2_000, 6_000),
    "mock": (100, 200),
}


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _compute_cost_micros(provider: str, input_tokens: int, output_tokens: int) -> int:
    in_rate, out_rate = PROVIDER_PRICING_MICROS_PER_1K.get(provider, (500, 1_500))
    return (input_tokens * in_rate + output_tokens * out_rate) // 1000


def _scrubbed_preview(text: str, max_chars: int = 200) -> str:
    if not text:
        return ""
    scrubbed = scan_pii_local(text, include_redacted=True).redacted_text or text
    compact = " ".join(scrubbed.split())
    if len(compact) <= max_chars:
        return compact
    return compact[: max_chars - 1] + "…"


class ProviderCredentials(BaseModel):
    """Optional per-org credential/endpoint override (resolved from encrypted Odoo vault)."""

    api_key: str = ""
    base_url: str = ""
    model: str = ""
    workspace_id: str = ""
    gemma_openai_compat: bool | None = None


class ProviderHttpRequest(BaseModel):
    """Exact wire HTTP payload generated for an external LLM/Dust provider."""

    provider: ProviderName
    method: str = "POST"
    url: str
    headers: dict[str, str]
    json_body: dict[str, Any]
    model: str


class AiInvocationAudit(BaseModel):
    """EU AI Act Art. 50 structured audit record emitted on every LLM invocation."""

    invocation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    provider: ProviderName
    model: str
    action: str
    status: Literal["ok", "UNAVAILABLE", "blocked"]
    prompt_sha256: str
    response_sha256: str
    prompt_preview_scrubbed: str
    response_preview_scrubbed: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    cost_micros: int = 0
    pii_redacted_count: int = 0
    pii_source: str = "local-fallback"
    error_reason: str | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class LlmRequest(BaseModel):
    """Input to the vendor-independent LLM router."""

    org_id: str
    action: str = "general"
    provider: ProviderName = "mock"
    model: str | None = None
    system_instruction: str
    task_instruction: str | None = None
    untrusted_documents: list[dict[str, Any]] | list[str] = Field(default_factory=list)
    untrusted_user_input: str | None = None
    nda_tier: str | None = "standard"
    document_nda_tiers: list[str | None] = Field(default_factory=list)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=1, le=32768)
    credentials: ProviderCredentials | None = None
    mock_response: str | None = None
    daily_cost_cap_micros: int | None = None


class LlmResponse(BaseModel):
    """Normalized completion response paired with EU AI Act Art. 50 invocation metadata."""

    status: Literal["ok", "UNAVAILABLE"]
    provider: ProviderName
    model: str
    text: str
    audit: AiInvocationAudit
    error: str | None = None


def build_provider_request(
    *,
    provider: ProviderName,
    system_prompt: str,
    user_prompt: str,
    model: str | None = None,
    temperature: float = 0.2,
    max_tokens: int = 1024,
    settings: Settings | None = None,
    credentials: ProviderCredentials | None = None,
    action: str = "polo-ai",
) -> ProviderHttpRequest:
    """Build exact wire HTTP request (URL, headers, JSON body) for all 5 direct LLMs + Dust."""
    cfg = settings or get_settings()
    creds = credentials or ProviderCredentials()
    resolved_model = model or creds.model or DEFAULT_MODELS[provider]

    if provider == "claude":
        base = (creds.base_url or cfg.anthropic_base_url).rstrip("/")
        api_key = creds.api_key or cfg.anthropic_api_key
        return ProviderHttpRequest(
            provider="claude",
            url=f"{base}/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json_body={
                "model": resolved_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            },
            model=resolved_model,
        )

    if provider == "openai":
        base = (creds.base_url or cfg.openai_base_url).rstrip("/")
        api_key = creds.api_key or cfg.openai_api_key
        return ProviderHttpRequest(
            provider="openai",
            url=f"{base}/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json_body={
                "model": resolved_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            model=resolved_model,
        )

    if provider == "kimi":
        base = (creds.base_url or cfg.kimi_base_url).rstrip("/")
        api_key = creds.api_key or cfg.kimi_api_key
        return ProviderHttpRequest(
            provider="kimi",
            url=f"{base}/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json_body={
                "model": resolved_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            model=resolved_model,
        )

    if provider == "nvidia_nim":
        base = (creds.base_url or cfg.nvidia_nim_base_url).rstrip("/")
        api_key = creds.api_key or cfg.nvidia_nim_api_key
        return ProviderHttpRequest(
            provider="nvidia_nim",
            url=f"{base}/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json_body={
                "model": resolved_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            model=resolved_model,
        )

    if provider in ("gemma", "ollama", "local"):
        default_base = cfg.local_llm_base_url if provider == "local" else cfg.ollama_base_url
        base = (creds.base_url or default_base).rstrip("/")
        use_openai_compat = (
            creds.gemma_openai_compat
            if creds.gemma_openai_compat is not None
            else cfg.gemma_openai_compat
        )
        headers = {"Content-Type": "application/json"}
        if creds.api_key:
            headers["Authorization"] = f"Bearer {creds.api_key}"
        if use_openai_compat:
            return ProviderHttpRequest(
                provider=provider,
                url=f"{base}/v1/chat/completions",
                headers=headers,
                json_body={
                    "model": resolved_model,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                model=resolved_model,
            )
        return ProviderHttpRequest(
            provider=provider,
            url=f"{base}/api/chat",
            headers=headers,
            json_body={
                "model": resolved_model,
                "stream": False,
                "options": {
                    "temperature": temperature,
                    "num_predict": max_tokens,
                },
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            model=resolved_model,
        )

    if provider == "vllm":
        base = (creds.base_url or cfg.vllm_base_url).rstrip("/")
        headers = {"Content-Type": "application/json"}
        if creds.api_key:
            headers["Authorization"] = f"Bearer {creds.api_key}"
        return ProviderHttpRequest(
            provider="vllm",
            url=f"{base}/v1/chat/completions",
            headers=headers,
            json_body={
                "model": resolved_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            model=resolved_model,
        )

    if provider == "dust":
        base = (creds.base_url or cfg.dust_base_url).rstrip("/")
        workspace_id = creds.workspace_id or cfg.dust_workspace_id or "default"
        api_key = creds.api_key or cfg.dust_api_key
        combined_message = f"{system_prompt}\n\n{user_prompt}"
        return ProviderHttpRequest(
            provider="dust",
            url=f"{base}/api/v1/w/{workspace_id}/assistant/conversations",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json_body={
                "visibility": "unlisted",
                "title": f"polo-ai:{action}",
                "blocking": True,
                "message": {
                    "content": combined_message,
                    "mentions": [{"configurationId": resolved_model}],
                    "context": {
                        "username": "polo-ai",
                        "timezone": "UTC",
                        "origin": "api",
                    },
                },
            },
            model=resolved_model,
        )

    raise ValueError(f"Provider '{provider}' does not use an external HTTP request payload.")


def parse_provider_response(provider: ProviderName, payload: dict[str, Any]) -> tuple[str, int, int]:
    """Extract (text, input_tokens, output_tokens) from any supported provider response."""
    if provider == "claude":
        blocks = payload.get("content", [])
        text_parts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        text = "\n".join(p for p in text_parts if p)
        usage = payload.get("usage", {})
        return (
            text,
            int(usage.get("input_tokens", 0)),
            int(usage.get("output_tokens", 0)),
        )

    if provider in ("openai", "kimi", "nvidia_nim", "vllm"):
        choices = payload.get("choices", [])
        text = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message", {})
            text = str(msg.get("content", ""))
        usage = payload.get("usage", {})
        return (
            text,
            int(usage.get("prompt_tokens", 0)),
            int(usage.get("completion_tokens", 0)),
        )

    if provider in ("gemma", "ollama", "local"):
        # Supports both native Ollama /api/chat and OpenAI-compat /v1/chat/completions
        if "choices" in payload:
            choices = payload.get("choices", [])
            text = str(choices[0].get("message", {}).get("content", "")) if choices else ""
            usage = payload.get("usage", {})
            return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
        msg = payload.get("message", {})
        text = str(msg.get("content", ""))
        return (
            text,
            int(payload.get("prompt_eval_count", 0)),
            int(payload.get("eval_count", 0)),
        )

    if provider == "dust":
        conv = payload.get("conversation", payload)
        content_groups = conv.get("content", [])
        agent_texts: list[str] = []
        for group in content_groups:
            items = group if isinstance(group, list) else [group]
            for item in items:
                if isinstance(item, dict) and item.get("type") == "agent_message" and item.get("content"):
                    agent_texts.append(str(item["content"]))
        text = agent_texts[-1] if agent_texts else str(payload.get("content", ""))
        usage = payload.get("usage", {})
        return (
            text,
            int(usage.get("input_tokens", _estimate_tokens(json.dumps(payload)))),
            int(usage.get("output_tokens", _estimate_tokens(text))),
        )

    raise ValueError(f"Unsupported provider '{provider}'")


def _deterministic_mock_completion(action: str, user_prompt: str) -> str:
    """Produce deterministic structured output for hermetic CI and offline unit tests."""
    if action == "call_analysis":
        return json.dumps(
            {
                "key_points": [
                    "Client confirmed Q3 deployment window for European regions.",
                    "Security team requested ISO 27001 attestation and EU data residency.",
                ],
                "objections": [
                    "Pricing cadence on multi-year enterprise tier needs CFO sign-off."
                ],
                "next_steps": [
                    "Send ISO 27001 certificate and revised pricing schedule by Friday.",
                    "Schedule technical architecture workshop with CISO.",
                ],
                "sentiment": "positive",
                "sentiment_score": 0.78,
                "deal_signals": [
                    {
                        "signal_type": "budget_authority",
                        "summary": "CFO review scheduled next week for commercial sign-off.",
                        "recommended_action": "Prepare executive ROI one-pager for CFO review.",
                    },
                    {
                        "signal_type": "compliance_gate",
                        "summary": "ISO 27001 and EU hosting required before contract execution.",
                        "recommended_action": "Attach verified security evidence pack.",
                    },
                ],
            }
        )

    if action == "section_draft":
        return (
            "## Executive Solution Response\n\n"
            "Our proposed architecture meets all mandatory security, data-residency, and SLA "
            "requirements grounded in the RFP documentation and validated delivery references. "
            "All processing occurs inside EU-West regions with ISO 27001 certified controls and "
            "99.9% contractual availability."
        )

    if action == "legal_scan":
        return json.dumps(
            {
                "issues": [],
                "summary": "No blocking legal, financial, or delivery exceptions detected.",
            }
        )

    if action == "competitor_research":
        return json.dumps(
            {
                "insights": [
                    {
                        "title": "Public sector cloud modernization footprint",
                        "summary": "Recent public filings and awards show expansion in regulated EU tenders.",
                        "category": "market_position",
                        "source_url": "",
                    }
                ]
            }
        )

    return (
        f"[mock:{action}] Grounded synthesis completed over {len(user_prompt)} chars of "
        f"XML-enveloped context."
    )


class LlmRouter:
    """Unified SERUM-ready multi-provider LLM router with 4-tier NDA lattice, air-gap guard, PII gate & Art. 50."""

    def __init__(
        self,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._http_client = http_client
        self.invocations: deque[AiInvocationAudit] = deque(
            maxlen=self.settings.invocation_audit_max_entries
        )
        self._daily_spend_micros: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._max_spend_keys = 4096

    def daily_spend_micros(self, org_id: str) -> int:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self._daily_spend_micros.get((org_id, day), 0)

    def _add_spend_micros(self, day_key: tuple[str, str], delta: int) -> None:
        cur = self._daily_spend_micros.get(day_key, 0) + max(0, int(delta))
        if day_key in self._daily_spend_micros:
            self._daily_spend_micros.move_to_end(day_key)
        self._daily_spend_micros[day_key] = cur
        while len(self._daily_spend_micros) > self._max_spend_keys:
            self._daily_spend_micros.popitem(last=False)

    async def complete(self, req: LlmRequest) -> LlmResponse:
        """Execute a gated completion across direct/local providers, Dust, or mock."""
        # 1. Fail-closed 4-tier NDA Gate BEFORE PII scanning, cost checks, or any external egress!
        req_tier = assert_document_ai_safe(req.nda_tier, context=f"llm:{req.action}")
        all_tiers: list[NdaTier] = [req_tier]
        if req.document_nda_tiers:
            all_tiers.append(
                assert_documents_ai_safe(req.document_nda_tiers, context=f"llm:{req.action}")
            )
        effective_tier = strictest_nda_tier(all_tiers)

        resolved_model = (
            req.model
            or (req.credentials.model if req.credentials else "")
            or DEFAULT_MODELS[req.provider]
        )

        # 2. Enforce Tier-C ONPREM_LOCAL lock, EU residency & onprem_airgapped egress BEFORE any HTTP call!
        target_url: str | None = None
        if req.provider != "mock":
            probe_req = build_provider_request(
                provider=req.provider,
                system_prompt="",
                user_prompt="",
                model=resolved_model,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                settings=self.settings,
                credentials=req.credentials,
                action=req.action,
            )
            target_url = probe_req.url

        assert_provider_allowed_for_tier(
            req.provider,
            effective_tier,
            target_url=target_url,
            settings=self.settings,
            context=f"llm:{req.action}",
        )

        # 3. Enforce live tenant daily AI spend cap (raises DailyCostCapExceededError -> HTTP 429).
        day_key = (req.org_id, datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        cap = (
            req.daily_cost_cap_micros
            if req.daily_cost_cap_micros is not None
            else self.settings.default_daily_ai_cost_cap_micros
        )
        current_spend = self._daily_spend_micros.get(day_key, 0)
        if cap > 0 and current_spend >= cap:
            audit = AiInvocationAudit(
                org_id=req.org_id,
                provider=req.provider,
                model=resolved_model,
                action=req.action,
                status="blocked",
                prompt_sha256=_sha256_hex(""),
                response_sha256=_sha256_hex(""),
                prompt_preview_scrubbed="",
                response_preview_scrubbed="",
                error_reason="daily_cost_cap_exceeded",
            )
            self.invocations.append(audit)
            raise DailyCostCapExceededError(req.org_id, current_spend, cap)

        # 4. Wrap untrusted inputs in neutralized XML safety envelope.
        envelope = build_safe_prompt(
            system_instruction=req.system_instruction,
            untrusted_documents=req.untrusted_documents,
            untrusted_user_input=req.untrusted_user_input,
            task_instruction=req.task_instruction,
        )

        # 5. Run Pre-LLM PII Gate (Rust polo-engine /v1/pii/scan with local regex fallback).
        pii_result = await scan_and_redact_pii(
            envelope.user_prompt,
            polo_engine_url=self.settings.polo_engine_url,
            http_client=self._http_client,
            fail_closed_on_engine_error=self.settings.strict_pii_engine,
            s2s_secret=self.settings.s2s_secret,
        )
        safe_user_prompt = pii_result.redacted_text if pii_result.redacted_text is not None else envelope.user_prompt
        full_prompt_for_hash = f"{envelope.system_prompt}\n---\n{safe_user_prompt}"
        prompt_sha = _sha256_hex(full_prompt_for_hash)
        prompt_preview = _scrubbed_preview(safe_user_prompt, max_chars=200)

        t0 = time.perf_counter()

        # 6. Execute provider (mock or external/local HTTP).
        if req.provider == "mock":
            response_text = (
                req.mock_response
                if req.mock_response is not None
                else _deterministic_mock_completion(req.action, safe_user_prompt)
            )
            in_tokens = _estimate_tokens(full_prompt_for_hash)
            out_tokens = _estimate_tokens(response_text)
            latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
            cost_micros = _compute_cost_micros("mock", in_tokens, out_tokens)
            self._add_spend_micros(day_key, cost_micros)
            audit = AiInvocationAudit(
                org_id=req.org_id,
                provider="mock",
                model=resolved_model,
                action=req.action,
                status="ok",
                prompt_sha256=prompt_sha,
                response_sha256=_sha256_hex(response_text),
                prompt_preview_scrubbed=prompt_preview,
                response_preview_scrubbed=_scrubbed_preview(response_text, max_chars=200),
                input_tokens=in_tokens,
                output_tokens=out_tokens,
                latency_ms=latency_ms,
                cost_micros=cost_micros,
                pii_redacted_count=pii_result.total_findings,
                pii_source=pii_result.source,
            )
            self.invocations.append(audit)
            return LlmResponse(
                status="ok",
                provider="mock",
                model=resolved_model,
                text=response_text,
                audit=audit,
            )

        wire_req = build_provider_request(
            provider=req.provider,
            system_prompt=envelope.system_prompt,
            user_prompt=safe_user_prompt,
            model=resolved_model,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
            settings=self.settings,
            credentials=req.credentials,
            action=req.action,
        )

        try:
            if self._http_client is not None:
                resp = await self._http_client.request(
                    wire_req.method,
                    wire_req.url,
                    headers=wire_req.headers,
                    json=wire_req.json_body,
                    timeout=self.settings.http_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(timeout=self.settings.http_timeout_seconds) as client:
                    resp = await client.request(
                        wire_req.method,
                        wire_req.url,
                        headers=wire_req.headers,
                        json=wire_req.json_body,
                    )
            latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

            if resp.status_code < 200 or resp.status_code >= 300:
                err_msg = f"Provider {req.provider} returned HTTP {resp.status_code}"
                audit = AiInvocationAudit(
                    org_id=req.org_id,
                    provider=req.provider,
                    model=wire_req.model,
                    action=req.action,
                    status="UNAVAILABLE",
                    prompt_sha256=prompt_sha,
                    response_sha256=_sha256_hex(""),
                    prompt_preview_scrubbed=prompt_preview,
                    response_preview_scrubbed="",
                    latency_ms=latency_ms,
                    pii_redacted_count=pii_result.total_findings,
                    pii_source=pii_result.source,
                    error_reason=err_msg,
                )
                self.invocations.append(audit)
                return LlmResponse(
                    status="UNAVAILABLE",
                    provider=req.provider,
                    model=wire_req.model,
                    text="",
                    audit=audit,
                    error=err_msg,
                )

            payload = resp.json()
            text, in_tokens, out_tokens = parse_provider_response(req.provider, payload)
            if in_tokens == 0:
                in_tokens = _estimate_tokens(full_prompt_for_hash)
            if out_tokens == 0 and text:
                out_tokens = _estimate_tokens(text)
            cost_micros = _compute_cost_micros(req.provider, in_tokens, out_tokens)
            self._add_spend_micros(day_key, cost_micros)

            audit = AiInvocationAudit(
                org_id=req.org_id,
                provider=req.provider,
                model=wire_req.model,
                action=req.action,
                status="ok",
                prompt_sha256=prompt_sha,
                response_sha256=_sha256_hex(text),
                prompt_preview_scrubbed=prompt_preview,
                response_preview_scrubbed=_scrubbed_preview(text, max_chars=200),
                input_tokens=in_tokens,
                output_tokens=out_tokens,
                latency_ms=latency_ms,
                cost_micros=cost_micros,
                pii_redacted_count=pii_result.total_findings,
                pii_source=pii_result.source,
            )
            self.invocations.append(audit)
            return LlmResponse(
                status="ok",
                provider=req.provider,
                model=wire_req.model,
                text=text,
                audit=audit,
            )
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
            err_msg = f"Provider {req.provider} unavailable: {exc}"
            audit = AiInvocationAudit(
                org_id=req.org_id,
                provider=req.provider,
                model=wire_req.model,
                action=req.action,
                status="UNAVAILABLE",
                prompt_sha256=prompt_sha,
                response_sha256=_sha256_hex(""),
                prompt_preview_scrubbed=prompt_preview,
                response_preview_scrubbed="",
                latency_ms=latency_ms,
                pii_redacted_count=pii_result.total_findings,
                pii_source=pii_result.source,
                error_reason=err_msg,
            )
            self.invocations.append(audit)
            return LlmResponse(
                status="UNAVAILABLE",
                provider=req.provider,
                model=wire_req.model,
                text="",
                audit=audit,
                error=err_msg,
            )


__all__ = [
    "AiInvocationAudit",
    "DEFAULT_MODELS",
    "LlmRequest",
    "LlmResponse",
    "LlmRouter",
    "NdaTierDViolationError",
    "ProviderCredentials",
    "ProviderHttpRequest",
    "ProviderName",
    "SUPPORTED_PROVIDERS",
    "build_provider_request",
    "parse_provider_response",
]
