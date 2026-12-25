"""Hindsight (hindsightai/hindsight) per-tenant AI Agent Memory & Learning Engine client.

Enforces Polo PreSales security & governance invariants BEFORE any outbound HTTP call:
1. Strict per-tenant memory bank isolation (`polo-org-{org_id}`) with path-traversal rejection.
2. Deterministic opaque identity-scoping tags (`account:`, `opp:`, `user:`, `workspace:`, `module:`)
   with raw email PII (`@`) and unsafe character rejection.
3. Fail-closed NDA Tier-D (`tier_d_no_ai`, `tier_d`, `d`) and `ai_opt_out=True` guard (`403`).
4. Pre-retain PII scrubbing delegating to `scrub_pii_before_llm` (Rust `polo-engine /v1/pii/scan`
   with local regex fallback) so raw PII never reaches Hindsight.
5. SERUM ADR-0003 fail-closed runtime policy guard on `/reflect`.
6. GDPR Art. 17 erasure for individual documents and full tenant memory banks.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Iterable
from urllib.parse import quote, urlparse

import httpx

from app.config import Settings, get_settings
from app.security import (
    NdaTier,
    SerumAgentPolicy,
    SerumPolicyClient,
    SerumPolicyDecision,
    SerumPolicyDeniedError,
    TierCSovereigntyError,
    coerce_nda_tier,
    is_document_ai_safe,
    is_local_or_private_host,
    scan_pii_local,
    scrub_pii_before_llm,
    validate_outbound_url,
)

logger = logging.getLogger(__name__)

# ─── Validation Constants ───────────────────────────────────────────────────

_SAFE_ID_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,96}\Z")
_SAFE_TAG_VALUE_RE = re.compile(r"\A[a-zA-Z0-9_.:-]{1,128}\Z")
_SAFE_RAW_TAG_RE = re.compile(r"\A[a-zA-Z0-9_.:-]{1,160}\Z")
_SAFE_DOC_ID_RE = re.compile(r"\A[a-zA-Z0-9_.:-]{1,192}\Z")

_VALID_TAGS_MATCH = frozenset({"any", "all", "any_strict", "all_strict", "exact"})
_VALID_BUDGETS = frozenset({"low", "mid", "high"})
_VALID_FACT_TYPES = frozenset({"world", "experience", "observation"})

DEFAULT_ORG_MENTAL_MODEL_ID = "bid-lessons-org"
MEMORY_REFLECT_AGENT_ID = "hindsight-memory-reflect"

_TIER_D_EXACT_VALUES = frozenset({"d", "tier_d", "tier-d", "tier_d_no_ai", "no_ai"})


# ─── Exceptions ─────────────────────────────────────────────────────────────


class MemoryPolicyViolationError(PermissionError):
    """Raised (403) when NDA Tier-D or ai_opt_out forbids AI memory access."""

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        nda_tier: str | None = None,
        ai_opt_out: bool = False,
    ) -> None:
        self.reason = reason
        self.nda_tier = nda_tier
        self.ai_opt_out = ai_opt_out
        super().__init__(message)


class HindsightApiError(RuntimeError):
    """Raised when the upstream Hindsight REST API returns an unexpected error."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(message)


# ─── Pure Security & Naming Helpers ─────────────────────────────────────────


def build_tenant_bank_id(org_id: str) -> str:
    """Validate `org_id` strictly against `^[a-zA-Z0-9_-]{1,96}$` and return `polo-org-{org_id}`."""
    if not isinstance(org_id, str) or not _SAFE_ID_RE.fullmatch(org_id):
        raise ValueError(
            "Invalid org_id for Hindsight bank: must match ^[a-zA-Z0-9_-]{1,96}$ "
            "(no '/', '..', whitespace, or control characters)."
        )
    return f"polo-org-{org_id}"


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
        raise ValueError(
            f"Invalid {field_name}: must match ^[a-zA-Z0-9_-]{{1,96}}$ "
            "(no '/', '..', whitespace, or control characters)."
        )
    return value


def _validate_document_id(doc_id: str) -> str:
    if not isinstance(doc_id, str) or ".." in doc_id or not _SAFE_DOC_ID_RE.fullmatch(doc_id):
        raise ValueError(
            "Invalid document_id: must match ^[a-zA-Z0-9_.:-]{1,192}$ without '..' or path separators."
        )
    return doc_id


def _validate_tag_component(raw_value: str | int, label: str) -> str:
    if isinstance(raw_value, bool):
        raise ValueError(f"Invalid {label} tag value: boolean is not allowed.")
    value = str(raw_value)
    if "@" in value:
        raise ValueError(
            f"Forbidden PII in {label} tag: email addresses ('@') must never be stored in memory tags."
        )
    if ".." in value or not _SAFE_TAG_VALUE_RE.fullmatch(value):
        raise ValueError(
            f"Invalid {label} tag value: must be an opaque identifier matching ^[a-zA-Z0-9_.:-]{{1,128}}$."
        )
    return value


def build_polo_tags(
    account_id: str | int | None = None,
    opportunity_id: str | int | None = None,
    user_id: str | int | None = None,
    workspace_id: str | int | None = None,
    module: str | None = None,
) -> list[str]:
    """Build deterministic opaque Polo identity-scoping tags, rejecting email PII ('@') and unsafe chars."""
    tags: list[str] = []
    specs: tuple[tuple[str, str | int | None], ...] = (
        ("account", account_id),
        ("opp", opportunity_id),
        ("user", user_id),
        ("workspace", workspace_id),
        ("module", module),
    )
    for prefix, raw_val in specs:
        if raw_val is None:
            continue
        cleaned = _validate_tag_component(raw_val, prefix)
        tags.append(f"{prefix}:{cleaned}")
    return tags


def validate_memory_tags(tags: Iterable[str] | None) -> list[str] | None:
    """Validate arbitrary caller-supplied tags against email PII ('@') and unsafe characters."""
    if tags is None:
        return None
    validated: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        if not isinstance(raw, str):
            raise ValueError("Memory tags must be strings.")
        if "@" in raw:
            raise ValueError(
                "Forbidden PII in memory tag: email addresses ('@') must never be stored in memory tags."
            )
        if ".." in raw or not _SAFE_RAW_TAG_RE.fullmatch(raw):
            raise ValueError(
                f"Invalid memory tag {raw!r}: must match ^[a-zA-Z0-9_.:-]{{1,160}}$ without '..' or whitespace."
            )
        if raw not in seen:
            seen.add(raw)
            validated.append(raw)
    return validated


def assert_memory_allowed(
    nda_tier: str | NdaTier | None = "standard",
    ai_opt_out: bool = False,
) -> NdaTier:
    """Fail-closed guard raising MemoryPolicyViolationError (403) for Tier-D, empty/unknown tier, or ai_opt_out."""
    if ai_opt_out is True:
        raise MemoryPolicyViolationError(
            "AI memory access forbidden: ai_opt_out is enabled for this record or tenant.",
            reason="ai_opt_out",
            nda_tier=nda_tier.value if isinstance(nda_tier, NdaTier) else nda_tier,
            ai_opt_out=True,
        )

    tier = coerce_nda_tier(nda_tier)
    if tier == NdaTier.TIER_D_NO_AI:
        raise MemoryPolicyViolationError(
            f"AI memory access forbidden: nda_tier='{nda_tier}' blocks AI/memory egress (fail-closed).",
            reason="nda_tier_d",
            nda_tier=nda_tier.value if isinstance(nda_tier, NdaTier) else nda_tier,
            ai_opt_out=False,
        )
    return tier


# ─── Hindsight REST v1 Client ───────────────────────────────────────────────


class HindsightMemoryClient:
    """Async client for Hindsight REST v1 (`/v1/default/banks/{bank_id}/*`)."""

    def __init__(
        self,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
        serum_client: SerumPolicyClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._http_client = http_client
        self._serum_client = serum_client

    @property
    def enabled(self) -> bool:
        return self.settings.hindsight_enabled

    @property
    def base_url(self) -> str:
        return self.settings.hindsight_api_url.strip().rstrip("/")

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        api_key = self.settings.hindsight_api_key.strip()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        allow_statuses: tuple[int, ...] = (200, 201, 202, 204),
        nda_tier: NdaTier | None = None,
    ) -> httpx.Response:
        url = f"{self.base_url}{path}"
        parsed = urlparse(url)
        allow_http = is_local_or_private_host(parsed.hostname or "", self.settings.airgap_allowed_hosts)
        validate_outbound_url(url, settings=self.settings, allow_http=allow_http, purpose="hindsight_memory")
        if nda_tier == NdaTier.STRICT and not allow_http:
            raise TierCSovereigntyError(
                "hindsight",
                context="hindsight_memory",
                detail=f"Tier-C ('strict') memory requires local/private Hindsight host, got '{parsed.hostname or ''}'.",
            )
        headers = self._build_headers()
        timeout = self.settings.hindsight_timeout_seconds

        if self._http_client is not None:
            resp = await self._http_client.request(
                method,
                url,
                headers=headers,
                json=json_body,
                params=params,
                timeout=timeout,
            )
        else:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    params=params,
                )

        if resp.status_code not in allow_statuses:
            # Never log or echo Authorization headers / API keys.
            detail = resp.text[:300] if resp.text else f"HTTP {resp.status_code}"
            raise HindsightApiError(
                resp.status_code,
                f"Hindsight {method} {path} failed with HTTP {resp.status_code}: {detail}",
            )
        return resp

    @staticmethod
    def _safe_json(resp: httpx.Response) -> dict[str, Any]:
        if not resp.content:
            return {}
        try:
            data = resp.json()
            return data if isinstance(data, dict) else {"data": data}
        except ValueError:
            return {}

    def _resolve_authoritative_reflect_policy(
        self,
        org_id: str,
        serum_environment: str | None,
    ) -> SerumAgentPolicy | None:
        """Resolve SERUM policy EXCLUSIVELY from authoritative SerumPolicyClient (never caller-supplied)."""
        if self._serum_client is None:
            return None
        return self._serum_client.get_policy(org_id, serum_environment)

    async def bootstrap_tenant_bank(
        self,
        org_id: str,
        company_name: str | None = None,
    ) -> dict[str, Any]:
        """Provision a per-tenant Hindsight bank with Polo mission, memory_defense, directives & mental model."""
        bank_id = build_tenant_bank_id(org_id)
        if not self.enabled:
            return {
                "status": "disabled",
                "org_id": org_id,
                "bank_id": bank_id,
            }

        display_name = (company_name or "").strip() or f"Polo PreSales ({org_id})"

        # 1. Create / update bank profile & disposition (PUT /v1/default/banks/{bank_id})
        put_payload: dict[str, Any] = {
            "name": display_name,
            "retain_mission": (
                "Retain verified Polo PreSales facts, RFP compliance decisions, buyer objections, "
                "pricing and technical constraints, delivery proof points, and stakeholder preferences. "
                "Exclude raw secrets, personal contact PII, and unverified speculation."
            ),
            "observations_mission": (
                "Synthesize durable organizational bid lessons, recurring RFP requirements, "
                "win/loss patterns, account preferences, and verified technical capabilities."
            ),
            "disposition": {
                "skepticism": 4,
                "literalism": 4,
                "empathy": 3,
            },
        }
        profile_resp = await self._request(
            "PUT",
            f"/v1/default/banks/{bank_id}",
            json_body=put_payload,
        )

        # 2. Enable Hindsight memory_defense sensitive_data redaction (PATCH /v1/default/banks/{bank_id}/config)
        config_payload: dict[str, Any] = {
            "updates": {
                "memory_defense": {
                    "enabled": True,
                    "rules": [{"on": "sensitive_data", "action": "redact"}],
                }
            }
        }
        config_resp = await self._request(
            "PATCH",
            f"/v1/default/banks/{bank_id}/config",
            json_body=config_payload,
        )

        # 3. Install global compliance directives (POST /v1/default/banks/{bank_id}/directives)
        default_directives = (
            {
                "name": "polo-factual-grounding",
                "content": (
                    "Never fabricate citations, compliance facts, contract clauses, or client claims. "
                    "Ground every statement strictly in verified retained evidence or state explicitly "
                    "that evidence is unavailable."
                ),
                "priority": 100,
                "is_active": True,
                "tags": [],
            },
            {
                "name": "polo-eu-ai-act-serum-governance",
                "content": (
                    "Respect EU AI Act Article 50 transparency and SERUM ADR-0003 propose-only autonomy: "
                    "present outputs strictly as human-reviewable proposals and never assert autonomous "
                    "approval, submission, or binding contractual sign-off."
                ),
                "priority": 95,
                "is_active": True,
                "tags": [],
            },
        )
        created_directives: list[dict[str, Any]] = []
        for directive in default_directives:
            d_resp = await self._request(
                "POST",
                f"/v1/default/banks/{bank_id}/directives",
                json_body=directive,
                allow_statuses=(200, 201, 409),
            )
            created_directives.append(
                self._safe_json(d_resp)
                if d_resp.status_code != 409
                else {"name": directive["name"], "status": "already_exists"}
            )

        # 4. Create default org mental model `bid-lessons-org` (POST /v1/default/banks/{bank_id}/mental-models)
        mental_model_payload: dict[str, Any] = {
            "id": DEFAULT_ORG_MENTAL_MODEL_ID,
            "name": "Organization Bid Lessons",
            "source_query": (
                "Summarize recurring RFP compliance patterns, winning technical themes, "
                "frequent buyer objections, legal and commercial red flags, and lessons learned "
                "across proposals and pre-sales calls."
            ),
            "tags": [],
            "max_tokens": 2048,
            "trigger": {"refresh_after_consolidation": True},
        }
        mm_resp = await self._request(
            "POST",
            f"/v1/default/banks/{bank_id}/mental-models",
            json_body=mental_model_payload,
            allow_statuses=(200, 201, 202, 409),
        )
        mental_model_data = (
            self._safe_json(mm_resp)
            if mm_resp.status_code != 409
            else {"mental_model_id": DEFAULT_ORG_MENTAL_MODEL_ID, "status": "already_exists"}
        )

        return {
            "status": "bootstrapped",
            "org_id": org_id,
            "bank_id": bank_id,
            "profile": self._safe_json(profile_resp),
            "config": self._safe_json(config_resp),
            "directives": created_directives,
            "mental_model": mental_model_data,
        }

    async def retain(
        self,
        org_id: str,
        content: str,
        *,
        document_id: str | None = None,
        context: str = "",
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
        nda_tier: str = "standard",
        ai_opt_out: bool = False,
        async_mode: bool = False,
    ) -> dict[str, Any]:
        """Scrub PII and retain a scoped memory item in the tenant's Hindsight bank."""
        bank_id = build_tenant_bank_id(org_id)
        # Strict security guardrail BEFORE any network call (including polo-engine PII scan!)
        effective_tier = assert_memory_allowed(nda_tier, ai_opt_out)

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Memory content must be a non-empty string.")
        if document_id is not None:
            _validate_document_id(document_id)
        validated_tags = validate_memory_tags(tags)

        # Pre-retain PII scrubbing via Rust polo-engine /v1/pii/scan with local regex fallback
        pii_result = await scrub_pii_before_llm(
            content,
            polo_engine_url=self.settings.polo_engine_url,
            http_client=self._http_client,
            fail_closed_on_engine_error=self.settings.strict_pii_engine,
            s2s_secret=self.settings.s2s_secret,
        )
        scrubbed_content = (
            pii_result.redacted_text if pii_result.redacted_text is not None else content
        )
        safe_context = (
            (scan_pii_local(context, include_redacted=True).redacted_text or context)
            if context
            else ""
        )

        if not self.enabled:
            return {
                "status": "disabled",
                "bank_id": bank_id,
                "scrubbed": True,
                "pii_redacted_count": pii_result.total_findings,
                "pii_source": pii_result.source,
            }

        item: dict[str, Any] = {
            "content": scrubbed_content,
            "context": safe_context,
        }
        if document_id is not None:
            item["document_id"] = document_id
        if validated_tags is not None:
            item["tags"] = validated_tags
        if metadata is not None:
            # Hindsight MemoryItem.metadata requires dict[str, str]
            item["metadata"] = {str(k): str(v) for k, v in metadata.items()}
        if timestamp is not None:
            item["timestamp"] = timestamp

        payload: dict[str, Any] = {
            "items": [item],
            "async": bool(async_mode),
        }
        resp = await self._request(
            "POST",
            f"/v1/default/banks/{bank_id}/memories",
            json_body=payload,
            nda_tier=effective_tier,
        )
        data = self._safe_json(resp)
        return {
            **data,
            "status": "ok",
            "bank_id": bank_id,
            "scrubbed": True,
            "pii_redacted_count": pii_result.total_findings,
            "pii_source": pii_result.source,
        }

    async def recall(
        self,
        org_id: str,
        query: str,
        *,
        tags: list[str] | None = None,
        tags_match: str = "any_strict",
        max_tokens: int | None = None,
        budget: str = "mid",
        types: list[str] | None = None,
        nda_tier: str = "standard",
        ai_opt_out: bool = False,
    ) -> dict[str, Any]:
        """Recall strictly scoped memories from the tenant's Hindsight bank."""
        bank_id = build_tenant_bank_id(org_id)
        # Strict security guardrail BEFORE any network call!
        effective_tier = assert_memory_allowed(nda_tier, ai_opt_out)

        if not isinstance(query, str) or not query.strip():
            raise ValueError("Recall query must be a non-empty string.")
        if tags_match not in _VALID_TAGS_MATCH:
            raise ValueError(f"Invalid tags_match {tags_match!r}; must be one of {sorted(_VALID_TAGS_MATCH)}.")
        if budget not in _VALID_BUDGETS:
            raise ValueError(f"Invalid budget {budget!r}; must be one of {sorted(_VALID_BUDGETS)}.")
        if types is not None:
            invalid_types = [t for t in types if t not in _VALID_FACT_TYPES]
            if invalid_types:
                raise ValueError(
                    f"Invalid recall fact types {invalid_types}; valid types are {sorted(_VALID_FACT_TYPES)}."
                )
        validated_tags = validate_memory_tags(tags)

        if not self.enabled:
            return {
                "status": "disabled",
                "bank_id": bank_id,
                "results": [],
            }

        payload: dict[str, Any] = {
            "query": query,
            "tags_match": tags_match,
            "max_tokens": max_tokens or self.settings.hindsight_default_max_tokens,
            "budget": budget,
        }
        if validated_tags is not None:
            payload["tags"] = validated_tags
        if types is not None:
            payload["types"] = list(types)

        resp = await self._request(
            "POST",
            f"/v1/default/banks/{bank_id}/memories/recall",
            json_body=payload,
            nda_tier=effective_tier,
        )
        data = self._safe_json(resp)
        return {
            **data,
            "status": "ok",
            "bank_id": bank_id,
            "results": data.get("results", []),
        }

    async def reflect(
        self,
        org_id: str,
        query: str,
        *,
        approval_confirmed: bool = False,
        serum_environment: str | None = None,
        agent_id: str = MEMORY_REFLECT_AGENT_ID,
        tags: list[str] | None = None,
        tags_match: str = "any_strict",
        budget: str = "low",
        max_tokens: int = 4096,
        response_schema: dict[str, Any] | None = None,
        nda_tier: str | NdaTier = "standard",
        ai_opt_out: bool = False,
    ) -> dict[str, Any]:
        """Run agentic Hindsight reflect guarded by NDA Tier-D, ai_opt_out & authoritative SERUM policy."""
        bank_id = build_tenant_bank_id(org_id)
        # 1. Fail-closed NDA Tier-D & ai_opt_out guard BEFORE SERUM/network
        effective_tier = assert_memory_allowed(nda_tier, ai_opt_out)

        if not isinstance(query, str) or not query.strip():
            raise ValueError("Reflect query must be a non-empty string.")
        if tags_match not in _VALID_TAGS_MATCH:
            raise ValueError(f"Invalid tags_match {tags_match!r}; must be one of {sorted(_VALID_TAGS_MATCH)}.")
        if budget not in _VALID_BUDGETS:
            raise ValueError(f"Invalid budget {budget!r}; must be one of {sorted(_VALID_BUDGETS)}.")
        validated_tags = validate_memory_tags(tags)

        # 2. Fail-closed authoritative SERUM ADR-0003 guard (NEVER accepts caller-supplied serum_policy!)
        evaluator = self._serum_client or SerumPolicyClient(
            default_environment=self.settings.serum_config_environment
        )
        env = serum_environment or evaluator.default_environment
        resolved_policy = self._resolve_authoritative_reflect_policy(org_id, env)

        if resolved_policy is None:
            raise SerumPolicyDeniedError(
                SerumPolicyDecision(
                    allowed=False,
                    status="not_configured",
                    reason=(
                        "SERUM fail-closed block: no published SERUM Agents policy configured "
                        "in authoritative policy store for Hindsight reflect."
                    ),
                    org_id=org_id,
                    environment=env,
                    agent_id=agent_id,
                )
            )

        if resolved_policy.org_id != org_id:
            raise SerumPolicyDeniedError(
                SerumPolicyDecision(
                    allowed=False,
                    status="denied",
                    reason=(
                        f"SERUM fail-closed block: policy org_id '{resolved_policy.org_id}' "
                        f"does not match requested org_id '{org_id}'."
                    ),
                    org_id=org_id,
                    environment=env,
                    agent_id=agent_id,
                    policy_version=resolved_policy.version,
                )
            )

        async with evaluator.guard_run(
            org_id=org_id,
            agent_id=agent_id,
            approval_confirmed=approval_confirmed,
            environment=env,
            policy=resolved_policy,
            require_propose_only=True,
        ):
            if not self.enabled:
                return {
                    "status": "disabled",
                    "bank_id": bank_id,
                    "text": "",
                }

            payload: dict[str, Any] = {
                "query": query,
                "budget": budget,
                "max_tokens": max_tokens,
                "tags_match": tags_match,
            }
            if validated_tags is not None:
                payload["tags"] = validated_tags
            if response_schema is not None:
                payload["response_schema"] = response_schema

            resp = await self._request(
                "POST",
                f"/v1/default/banks/{bank_id}/reflect",
                json_body=payload,
                nda_tier=effective_tier,
            )
            data = self._safe_json(resp)
            return {
                **data,
                "status": "ok",
                "bank_id": bank_id,
            }

    async def create_mental_model(
        self,
        org_id: str,
        model_id: str,
        name: str,
        source_query: str,
        *,
        tags: list[str] | None = None,
        refresh_after_consolidation: bool = True,
        max_tokens: int = 2048,
        nda_tier: str = "standard",
        ai_opt_out: bool = False,
    ) -> dict[str, Any]:
        """Create a Hindsight mental model in the tenant's memory bank."""
        bank_id = build_tenant_bank_id(org_id)
        effective_tier = assert_memory_allowed(nda_tier, ai_opt_out)
        _validate_identifier(model_id, "model_id")
        if not name.strip() or not source_query.strip():
            raise ValueError("Mental model 'name' and 'source_query' must be non-empty.")
        validated_tags = validate_memory_tags(tags)

        if not self.enabled:
            return {
                "status": "disabled",
                "bank_id": bank_id,
                "mental_model_id": model_id,
            }

        payload: dict[str, Any] = {
            "id": model_id,
            "name": name.strip(),
            "source_query": source_query.strip(),
            "tags": validated_tags or [],
            "max_tokens": max_tokens,
            "trigger": {"refresh_after_consolidation": bool(refresh_after_consolidation)},
        }
        resp = await self._request(
            "POST",
            f"/v1/default/banks/{bank_id}/mental-models",
            json_body=payload,
            nda_tier=effective_tier,
        )
        data = self._safe_json(resp)
        return {
            **data,
            "status": "ok",
            "bank_id": bank_id,
        }

    async def get_mental_model(
        self,
        org_id: str,
        model_id: str,
        *,
        nda_tier: str = "standard",
        ai_opt_out: bool = False,
    ) -> dict[str, Any]:
        """Fast key-value read of a pre-computed Hindsight mental model."""
        bank_id = build_tenant_bank_id(org_id)
        _validate_identifier(model_id, "model_id")
        effective_tier = assert_memory_allowed(nda_tier, ai_opt_out)

        if not self.enabled:
            return {
                "status": "disabled",
                "bank_id": bank_id,
                "id": model_id,
                "content": None,
            }

        resp = await self._request(
            "GET",
            f"/v1/default/banks/{bank_id}/mental-models/{model_id}",
            nda_tier=effective_tier,
        )
        data = self._safe_json(resp)
        return {
            **data,
            "status": "ok",
            "bank_id": bank_id,
        }

    async def gdpr_erase(
        self,
        org_id: str,
        *,
        document_ids: list[str] | None = None,
        clear_bank: bool = False,
    ) -> dict[str, Any]:
        """GDPR Art. 17 erasure for specific Hindsight documents and/or the entire tenant bank."""
        bank_id = build_tenant_bank_id(org_id)
        doc_list = list(document_ids or [])
        if not clear_bank and not doc_list:
            raise ValueError("GDPR erase requires at least one document_id or clear_bank=True.")
        validated_docs = [_validate_document_id(doc_id) for doc_id in doc_list]

        if not self.enabled:
            return {
                "bank_id": bank_id,
                "deleted_documents": [],
                "bank_cleared": False,
                "status": "disabled",
            }

        deleted_documents: list[str] = []
        not_found_documents: list[str] = []
        bank_cleared = False

        # Erase specific documents concurrently with bounded semaphore (8 in-flight max)
        if validated_docs:
            sem = asyncio.Semaphore(8)

            async def _delete_doc(doc_id: str) -> tuple[str, int]:
                encoded_doc = quote(doc_id, safe=":-_.")
                async with sem:
                    resp = await self._request(
                        "DELETE",
                        f"/v1/default/banks/{bank_id}/documents/{encoded_doc}",
                        allow_statuses=(200, 204, 404),
                    )
                return doc_id, resp.status_code

            results = await asyncio.gather(*(_delete_doc(d) for d in validated_docs))
            for doc_id, status_code in results:
                if status_code == 404:
                    not_found_documents.append(doc_id)
                else:
                    deleted_documents.append(doc_id)

        if clear_bank:
            resp = await self._request(
                "DELETE",
                f"/v1/default/banks/{bank_id}",
                allow_statuses=(200, 204, 404),
            )
            bank_cleared = resp.status_code in (200, 204, 404)

        return {
            "bank_id": bank_id,
            "deleted_documents": deleted_documents,
            "not_found_documents": not_found_documents,
            "bank_cleared": bank_cleared,
            "status": "erased",
        }


__all__ = [
    "DEFAULT_ORG_MENTAL_MODEL_ID",
    "HindsightApiError",
    "HindsightMemoryClient",
    "MEMORY_REFLECT_AGENT_ID",
    "MemoryPolicyViolationError",
    "assert_memory_allowed",
    "build_polo_tags",
    "build_tenant_bank_id",
    "validate_memory_tags",
]
