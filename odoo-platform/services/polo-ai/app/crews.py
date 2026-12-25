"""AI Assistant (All 6 Actions w/ SSE), Multi-Agent Crew Runner & SSRF-Safe Competitor Research."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from typing import Any, AsyncIterator, Literal

import httpx
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.hindsight_memory import HindsightMemoryClient, build_polo_tags
from app.llm_router import AiInvocationAudit, LlmRequest, LlmRouter, ProviderCredentials, ProviderName
from app.security import (
    NdaTier,
    SerumPolicyClient,
    SerumPolicyDecision,
    SerumPolicyDeniedError,
    SsrfViolationError,
    assert_document_ai_safe,
    assert_documents_ai_safe,
    assert_provider_allowed_for_tier,
    fetch_pinned_public_url,
    is_document_ai_safe,
    resolve_and_pin_public_url,
    sanitize_untrusted_text,
    strictest_nda_tier,
    validate_outbound_url,
    validate_public_url,
)

logger = logging.getLogger(__name__)

# ─── 1. AI Assistant (All 6 Canonical Actions + Chat) ───────────────────────

AssistantAction = Literal[
    "email-draft",
    "sentiment",
    "meeting-prep",
    "enrich",
    "account-intel",
    "bid-defense",
    "chat",
]

ASSISTANT_SYSTEM_PROMPTS: dict[str, str] = {
    "email-draft": (
        "Draft a crisp, executive B2B follow-up email grounded strictly in the provided account "
        "and opportunity context. Cite source IDs inline where factual claims are made."
    ),
    "sentiment": (
        "Analyze buyer sentiment, champion engagement, and risk indicators across the provided "
        "account interactions. Cite exact evidence snippets."
    ),
    "meeting-prep": (
        "Prepare a structured Pre-Sales meeting brief with agenda, stakeholder profiles, open "
        "questions, and risk mitigations grounded in the provided context."
    ),
    "enrich": (
        "Extract structured firmographic and buying-center enrichment proposals strictly from the "
        "provided sources. Flag missing data as unavailable rather than guessing."
    ),
    "account-intel": (
        "Synthesize an Account 360 executive intelligence dossier covering strategic priorities, "
        "active whitespace, contract posture, and buying signals with grounded citations."
    ),
    "bid-defense": (
        "Prepare a Bid/No-Bid defense brief addressing the 10 evaluation criteria, win themes, "
        "competitor counter-positioning, and delivery risks with grounded citations."
    ),
    "chat": (
        "You are the Polo PreSales AI Assistant. Answer pre-sales, account, RFP, and bid questions "
        "grounded strictly in the provided context. Cite source IDs inline for factual claims and "
        "explicitly state when evidence is unavailable rather than speculating."
    ),
}


class GroundedCitation(BaseModel):
    source_id: str
    label: str
    excerpt: str


class AssistantRequest(BaseModel):
    org_id: str
    context_items: list[dict[str, Any]] = Field(default_factory=list)
    user_prompt: str = ""
    message: str | None = None
    account_id: str | None = None
    opportunity_id: str | None = None
    user_id: str | None = None
    session_id: str | None = None
    nda_tier: str = "standard"
    ai_opt_out: bool = False
    provider: ProviderName = "mock"
    credentials: ProviderCredentials | None = None
    stream: bool = False


class AssistantResponse(BaseModel):
    action: AssistantAction
    org_id: str
    status: Literal["ok", "UNAVAILABLE"]
    content: str
    citations: list[GroundedCitation]
    invocation_audit: AiInvocationAudit
    memory_context_used: bool = False
    memory_retained: bool = False


class AiAssistantService:
    """Executes all 6 AI Assistant actions through llm_router with Hindsight memory, citations & SSE."""

    def __init__(
        self,
        llm_router: LlmRouter,
        memory_client: HindsightMemoryClient | None = None,
    ) -> None:
        self.llm_router = llm_router
        self.memory_client = memory_client or HindsightMemoryClient(
            settings=self.llm_router.settings,
            http_client=self.llm_router._http_client,
        )

    async def execute(self, action: AssistantAction, req: AssistantRequest) -> AssistantResponse:
        if action not in ASSISTANT_SYSTEM_PROMPTS:
            raise ValueError(f"Unsupported AI Assistant action: {action}")

        # Fail-closed NDA Tier-D check on request and every context item BEFORE any memory or LLM egress!
        req_tier = assert_document_ai_safe(req.nda_tier, context=f"ai_assistant:{action}")
        item_tiers = [str(item.get("nda_tier", req_tier.value)) for item in req.context_items]
        effective_tier = req_tier
        if item_tiers:
            effective_tier = strictest_nda_tier(
                [req_tier, assert_documents_ai_safe(item_tiers, context=f"ai_assistant:{action}")]
            )

        untrusted_docs = [
            {
                "id": str(item.get("id", f"ctx-{idx + 1}")),
                "source": str(item.get("source", item.get("label", "crm"))),
                "text": str(item.get("text", item.get("content", ""))),
            }
            for idx, item in enumerate(req.context_items)
        ]

        effective_prompt = req.user_prompt or (req.message or "") or f"Execute {action} synthesis."

        # Hindsight strict-scoped recall (NEVER runs when Tier-D or ai_opt_out=True!)
        memory_allowed = (
            self.memory_client.enabled
            and not req.ai_opt_out
            and effective_tier != NdaTier.TIER_D_NO_AI
        )
        system_prompt = ASSISTANT_SYSTEM_PROMPTS[action]
        memory_context_used = False
        if memory_allowed:
            recall_tags = (
                build_polo_tags(
                    account_id=req.account_id,
                    opportunity_id=req.opportunity_id,
                    user_id=req.user_id,
                )
                if (req.account_id or req.opportunity_id or req.user_id)
                else build_polo_tags(module="assistant")
            )
            try:
                recalled = await self.memory_client.recall(
                    req.org_id,
                    effective_prompt,
                    tags=recall_tags,
                    tags_match="any_strict",
                    budget="mid",
                    nda_tier=effective_tier.value,
                    ai_opt_out=req.ai_opt_out,
                )
                memory_lines = [
                    f"- {sanitize_untrusted_text(str(item.get('text', '')).strip())}"
                    for item in recalled.get("results", [])[:8]
                    if isinstance(item, dict) and str(item.get("text", "")).strip()
                ]
                if memory_lines:
                    memory_context_used = True
                    system_prompt = (
                        f"{system_prompt}\n\n"
                        "Relevant historical organizational memory (advisory context; never fabricate citations):\n"
                        + "\n".join(memory_lines)
                    )
            except Exception as exc:
                logger.warning("Hindsight recall skipped in AI assistant (%s): %s", action, exc)

        llm_resp = await self.llm_router.complete(
            LlmRequest(
                org_id=req.org_id,
                action=f"assistant:{action}",
                provider=req.provider,
                credentials=req.credentials,
                nda_tier=effective_tier.value,
                document_nda_tiers=item_tiers,
                system_instruction=system_prompt,
                untrusted_documents=untrusted_docs,
                untrusted_user_input=effective_prompt,
            )
        )

        memory_retained = False
        if llm_resp.status == "ok" and memory_allowed:
            effective_session_id = req.session_id or uuid.uuid4().hex[:12]
            retain_tags = build_polo_tags(
                account_id=req.account_id,
                opportunity_id=req.opportunity_id,
                user_id=req.user_id,
                module="assistant",
            )
            turn_content = (
                f"Assistant Action: {action}\n"
                f"User Query: {effective_prompt}\n"
                f"Assistant Response: {llm_resp.text}"
            )
            try:
                await self.memory_client.retain(
                    req.org_id,
                    turn_content,
                    document_id=f"assistant:{effective_session_id}",
                    context=f"Polo AI Assistant ({action}) turn",
                    tags=retain_tags,
                    metadata={
                        "action": action,
                        "session_id": effective_session_id,
                        "module": "assistant",
                    },
                    nda_tier=effective_tier.value,
                    ai_opt_out=req.ai_opt_out,
                )
                memory_retained = True
            except Exception as exc:
                logger.warning("Hindsight retain skipped in AI assistant (%s): %s", action, exc)

        citations = [
            GroundedCitation(
                source_id=doc["id"],
                label=doc["source"],
                excerpt=" ".join(doc["text"].split())[:160],
            )
            for doc in untrusted_docs
            if doc["text"].strip()
        ]

        return AssistantResponse(
            action=action,
            org_id=req.org_id,
            status=llm_resp.status,
            content=llm_resp.text,
            citations=citations,
            invocation_audit=llm_resp.audit,
            memory_context_used=memory_context_used,
            memory_retained=memory_retained,
        )

    async def stream_sse(self, action: AssistantAction, req: AssistantRequest) -> AsyncIterator[str]:
        """Yield SSE delta events and final grounded citations + audit payload."""
        result = await self.execute(action, req)
        words = result.content.split(" ")
        chunk_size = max(1, len(words) // 4)
        for i in range(0, len(words), chunk_size):
            piece = " ".join(words[i : i + chunk_size])
            yield f"event: delta\ndata: {json.dumps({'action': action, 'delta': piece})}\n\n"
        done_payload = {
            "action": action,
            "status": result.status,
            "citations": [c.model_dump() for c in result.citations],
            "invocation_id": result.invocation_audit.invocation_id,
            "prompt_sha256": result.invocation_audit.prompt_sha256,
            "response_sha256": result.invocation_audit.response_sha256,
            "memory_context_used": result.memory_context_used,
            "memory_retained": result.memory_retained,
        }
        yield f"event: done\ndata: {json.dumps(done_payload)}\n\n"


async def run_ai_assistant(
    action: AssistantAction,
    req: AssistantRequest | None = None,
    *,
    llm_router: LlmRouter | None = None,
    memory_client: HindsightMemoryClient | None = None,
    org_id: str | None = None,
    user_prompt: str = "",
    message: str | None = None,
    context_items: list[dict[str, Any]] | None = None,
    account_id: str | None = None,
    opportunity_id: str | None = None,
    user_id: str | None = None,
    session_id: str | None = None,
    nda_tier: str = "standard",
    ai_opt_out: bool = False,
    provider: ProviderName = "mock",
    credentials: ProviderCredentials | None = None,
) -> AssistantResponse:
    """Run an AI Assistant action with strict NDA Tier-D, ai_opt_out, and Hindsight memory scoping."""
    router = llm_router or LlmRouter()
    if req is None:
        if not org_id:
            raise ValueError("org_id is required when AssistantRequest is not provided.")
        effective_req = AssistantRequest(
            org_id=org_id,
            context_items=list(context_items or []),
            user_prompt=user_prompt,
            message=message,
            account_id=account_id,
            opportunity_id=opportunity_id,
            user_id=user_id,
            session_id=session_id,
            nda_tier=nda_tier,
            ai_opt_out=ai_opt_out,
            provider=provider,
            credentials=credentials,
        )
    else:
        updates: dict[str, Any] = {}
        if account_id is not None:
            updates["account_id"] = account_id
        if opportunity_id is not None:
            updates["opportunity_id"] = opportunity_id
        if user_id is not None:
            updates["user_id"] = user_id
        if session_id is not None:
            updates["session_id"] = session_id
        if nda_tier != "standard":
            updates["nda_tier"] = nda_tier
        if ai_opt_out is True:
            updates["ai_opt_out"] = True
        effective_req = req.model_copy(update=updates) if updates else req

    service = AiAssistantService(llm_router=router, memory_client=memory_client)
    return await service.execute(action, effective_req)


# ─── 2. Multi-Agent Crew Runner ─────────────────────────────────────────────


class CrewTaskSpec(BaseModel):
    task_id: str
    agent_id: str
    instruction: str
    context_text: str = ""
    nda_tier: str = "standard"
    provider: ProviderName = "mock"
    credentials: ProviderCredentials | None = None


class CrewRunRequest(BaseModel):
    org_id: str
    crew_id: str
    mode: Literal["sequential", "parallel"] = "sequential"
    tasks: list[CrewTaskSpec] = Field(min_length=1)
    approval_confirmed: bool = False
    serum_environment: str | None = None


class CrewTaskResult(BaseModel):
    task_id: str
    agent_id: str
    status: Literal["completed", "cancelled", "UNAVAILABLE"]
    output: str
    invocation_audit: AiInvocationAudit | None = None


class CrewRunResult(BaseModel):
    run_id: str
    org_id: str
    crew_id: str
    mode: Literal["sequential", "parallel"]
    status: Literal["completed", "cancelled", "denied"]
    policy_decisions: list[SerumPolicyDecision] = Field(default_factory=list)
    task_results: list[CrewTaskResult] = Field(default_factory=list)
    error: str | None = None


class CrewRunner:
    """Sequential & parallel multi-agent Crew executor gated by SERUM with cooperative cancellation."""

    def __init__(self, *, llm_router: LlmRouter, serum_client: SerumPolicyClient) -> None:
        self.llm_router = llm_router
        self.serum_client = serum_client
        self._cancel_events: dict[str, asyncio.Event] = {}

    def cancel_run(self, run_id: str) -> bool:
        ev = self._cancel_events.get(run_id)
        if ev is None:
            return False
        ev.set()
        return True

    async def run_crew(
        self,
        req: CrewRunRequest,
        *,
        run_id: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> CrewRunResult:
        effective_run_id = run_id or f"crew-{uuid.uuid4().hex[:12]}"
        ev = cancel_event or asyncio.Event()
        self._cancel_events[effective_run_id] = ev

        try:
            # 1. Fail-closed NDA Tier-D check across all tasks before any agent runs.
            for t in req.tasks:
                assert_document_ai_safe(t.nda_tier, context=f"crew:{req.crew_id}:{t.task_id}")

            # 2. Evaluate authoritative SERUM agents policy for EVERY task agent upfront (fail-closed!).
            decisions: list[SerumPolicyDecision] = []
            for t in req.tasks:
                dec = self.serum_client.evaluate_agent_policy(
                    org_id=req.org_id,
                    agent_id=t.agent_id,
                    approval_confirmed=req.approval_confirmed,
                    environment=req.serum_environment,
                    require_propose_only=True,
                )
                decisions.append(dec)
                if not dec.allowed:
                    return CrewRunResult(
                        run_id=effective_run_id,
                        org_id=req.org_id,
                        crew_id=req.crew_id,
                        mode=req.mode,
                        status="denied",
                        policy_decisions=decisions,
                        error=dec.reason,
                    )

            async def _execute_one(task: CrewTaskSpec, prior_context: str = "") -> CrewTaskResult:
                if ev.is_set():
                    return CrewTaskResult(
                        task_id=task.task_id,
                        agent_id=task.agent_id,
                        status="cancelled",
                        output="",
                    )
                async with self.serum_client.guard_run(
                    org_id=req.org_id,
                    agent_id=task.agent_id,
                    approval_confirmed=req.approval_confirmed,
                    environment=req.serum_environment,
                    require_propose_only=True,
                ):
                    docs: list[dict[str, str]] = []
                    if task.context_text:
                        docs.append({"id": f"{task.task_id}-ctx", "source": "task_context", "text": task.context_text})
                    if prior_context:
                        docs.append({"id": f"{task.task_id}-prior", "source": "previous_agent", "text": prior_context})
                    resp = await self.llm_router.complete(
                        LlmRequest(
                            org_id=req.org_id,
                            action=f"crew:{req.crew_id}:{task.agent_id}",
                            provider=task.provider,
                            credentials=task.credentials,
                            nda_tier=task.nda_tier,
                            system_instruction=(
                                f"You are SERUM propose-only crew agent '{task.agent_id}'. "
                                "Output factual proposals only."
                            ),
                            task_instruction=task.instruction,
                            untrusted_documents=docs,
                        )
                    )
                    if ev.is_set():
                        return CrewTaskResult(
                            task_id=task.task_id,
                            agent_id=task.agent_id,
                            status="cancelled",
                            output="",
                            invocation_audit=resp.audit,
                        )
                    return CrewTaskResult(
                        task_id=task.task_id,
                        agent_id=task.agent_id,
                        status="completed" if resp.status == "ok" else "UNAVAILABLE",
                        output=resp.text,
                        invocation_audit=resp.audit,
                    )

            task_results: list[CrewTaskResult] = []
            if req.mode == "sequential":
                rolling_context = ""
                for task in req.tasks:
                    if ev.is_set():
                        task_results.append(
                            CrewTaskResult(task_id=task.task_id, agent_id=task.agent_id, status="cancelled", output="")
                        )
                        continue
                    res = await _execute_one(task, prior_context=rolling_context)
                    task_results.append(res)
                    if res.status == "completed":
                        rolling_context = f"{rolling_context}\n[{task.agent_id}]: {res.output}".strip()
            else:
                task_results = list(await asyncio.gather(*(_execute_one(t) for t in req.tasks)))

            final_status: Literal["completed", "cancelled", "denied"] = (
                "cancelled" if ev.is_set() or any(r.status == "cancelled" for r in task_results) else "completed"
            )
            return CrewRunResult(
                run_id=effective_run_id,
                org_id=req.org_id,
                crew_id=req.crew_id,
                mode=req.mode,
                status=final_status,
                policy_decisions=decisions,
                task_results=task_results,
            )
        finally:
            self._cancel_events.pop(effective_run_id, None)


# ─── 3. SSRF-Safe Competitor Research with Cite-or-Omit URL Guard ───────────


class CompetitorSourceDocument(BaseModel):
    url: str
    title: str = ""
    content: str


class CompetitorResearchRequest(BaseModel):
    org_id: str
    competitor_name: str
    seed_urls: list[str] = Field(default_factory=list)
    fetched_documents: list[CompetitorSourceDocument] = Field(default_factory=list)
    fetch_seed_urls: bool = False
    resolve_dns: bool = True
    nda_tier: str = "standard"
    provider: ProviderName = "mock"
    credentials: ProviderCredentials | None = None
    mock_llm_response: str | None = None


class CompetitorInsightItem(BaseModel):
    title: str
    summary: str
    category: str = "market_position"
    source_url: str


class CompetitorResearchResult(BaseModel):
    org_id: str
    competitor_name: str
    verified_source_urls: list[str]
    rejected_urls: list[str]
    insights: list[CompetitorInsightItem]
    dropped_unverified_insights: int
    invocation_audit: AiInvocationAudit | None = None


_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(raw: str) -> str:
    return " ".join(_HTML_TAG_RE.sub(" ", raw).split())


class CompetitorResearchService:
    """SSRF-safe competitor intelligence researcher enforcing strict cite-or-omit URL guard."""

    def __init__(
        self,
        *,
        llm_router: LlmRouter,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.llm_router = llm_router
        self.settings = settings or get_settings()
        self._http_client = http_client

    async def research(self, req: CompetitorResearchRequest) -> CompetitorResearchResult:
        """Validate URLs against SSRF, extract insights via llm_router, and drop unfetched URLs."""
        assert_document_ai_safe(req.nda_tier, context="competitor_research")

        verified_urls: set[str] = set()
        rejected_urls: list[str] = []
        corpus: list[dict[str, str]] = []

        # 1. Validate pre-fetched documents against SSRF guard (DNS-resolved by default)
        for idx, doc in enumerate(req.fetched_documents):
            try:
                if req.resolve_dns:
                    safe_url = resolve_and_pin_public_url(doc.url, allow_http=False).original_url
                else:
                    safe_url = validate_public_url(doc.url, allow_http=False, resolve_dns=False)
                verified_urls.add(safe_url)
                corpus.append(
                    {
                        "id": f"src-{idx + 1}",
                        "source": safe_url,
                        "text": f"TITLE: {doc.title}\nURL: {safe_url}\n{doc.content}",
                    }
                )
            except SsrfViolationError:
                rejected_urls.append(doc.url)

        # 2. Validate (and optionally fetch via dial-time IP pinning) seed URLs (max 6 docs)
        for seed in req.seed_urls[:6]:
            if req.fetch_seed_urls:
                assert_provider_allowed_for_tier(
                    "tavily",
                    req.nda_tier,
                    target_url=seed,
                    settings=self.settings,
                    context="competitor_research",
                )
                try:
                    pinned, resp = await fetch_pinned_public_url(
                        seed,
                        allow_http=False,
                        http_client=self._http_client,
                        timeout=8.0,
                        max_redirects=0,
                    )
                    if resp.status_code == 200:
                        verified_urls.add(pinned.original_url)
                        corpus.append(
                            {
                                "id": f"fetched-{len(corpus) + 1}",
                                "source": pinned.original_url,
                                "text": _strip_html(resp.text)[:4000],
                            }
                        )
                    else:
                        rejected_urls.append(pinned.original_url)
                except (SsrfViolationError, httpx.HTTPError):
                    rejected_urls.append(seed)
            else:
                try:
                    if req.resolve_dns:
                        safe_url = resolve_and_pin_public_url(seed, allow_http=False).original_url
                    else:
                        safe_url = validate_public_url(seed, allow_http=False, resolve_dns=False)
                    verified_urls.add(safe_url)
                except SsrfViolationError:
                    rejected_urls.append(seed)

        if not verified_urls:
            return CompetitorResearchResult(
                org_id=req.org_id,
                competitor_name=req.competitor_name,
                verified_source_urls=[],
                rejected_urls=rejected_urls,
                insights=[],
                dropped_unverified_insights=0,
                invocation_audit=None,
            )

        sorted_verified = sorted(verified_urls)
        default_mock = req.mock_llm_response
        if default_mock is None and req.provider == "mock":
            default_mock = json.dumps(
                {
                    "insights": [
                        {
                            "title": f"{req.competitor_name} verified public capability",
                            "summary": "Extracted strictly from fetched public source material.",
                            "category": "market_position",
                            "source_url": sorted_verified[0],
                        }
                    ]
                }
            )

        llm_resp = await self.llm_router.complete(
            LlmRequest(
                org_id=req.org_id,
                action="competitor_research",
                provider=req.provider,
                credentials=req.credentials,
                nda_tier=req.nda_tier,
                system_instruction=(
                    "Extract factual competitor insights strictly from the provided untrusted web documents. "
                    "Return JSON {'insights': [{'title', 'summary', 'category', 'source_url'}]}. "
                    "CITE-OR-OMIT RULE: source_url MUST be copied verbatim from the provided fetched URLs."
                ),
                task_instruction=f"Research competitor '{req.competitor_name}'.",
                untrusted_documents=corpus,
                mock_response=default_mock,
            )
        )

        # 3. CITE-OR-OMIT URL GUARD: Drop EVERY insight whose source_url is NOT in verified_urls!
        kept_insights: list[CompetitorInsightItem] = []
        dropped = 0
        if llm_resp.status == "ok":
            try:
                parsed = json.loads(llm_resp.text)
                raw_insights = parsed.get("insights", [])
                for item in raw_insights:
                    if not isinstance(item, dict):
                        dropped += 1
                        continue
                    cited_url = str(item.get("source_url", "")).strip()
                    if not cited_url or cited_url not in verified_urls:
                        dropped += 1
                        continue
                    kept_insights.append(
                        CompetitorInsightItem(
                            title=str(item.get("title", "")).strip() or "Competitor insight",
                            summary=str(item.get("summary", "")).strip(),
                            category=str(item.get("category", "market_position")),
                            source_url=cited_url,
                        )
                    )
            except (json.JSONDecodeError, ValueError):
                pass

        return CompetitorResearchResult(
            org_id=req.org_id,
            competitor_name=req.competitor_name,
            verified_source_urls=sorted_verified,
            rejected_urls=rejected_urls,
            insights=kept_insights,
            dropped_unverified_insights=dropped,
            invocation_audit=llm_resp.audit,
        )
