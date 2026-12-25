"""10-Stage RFP Automation Engine with Propose-Only BidFact Ledger (ADR-0003 & ADR-0004) & SSE."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import unicodedata
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.embeddings import EmbeddingService, HybridReferenceSearcher, ReferenceRecord, ReferenceSearchHit
from app.hindsight_memory import (
    DEFAULT_ORG_MENTAL_MODEL_ID,
    HindsightMemoryClient,
    build_polo_tags,
)
from app.llm_router import AiInvocationAudit, LlmRequest, LlmRouter, ProviderCredentials, ProviderName
from app.security import (
    NdaTier,
    SerumPolicyClient,
    SerumPolicyDecision,
    SerumPolicyDeniedError,
    assert_document_ai_safe,
    assert_documents_ai_safe,
    is_document_ai_safe,
    post_polo_engine_json,
    sanitize_untrusted_text,
    strictest_nda_tier,
)

logger = logging.getLogger(__name__)

# ─── Exact 10 RFP Pipeline Stages ───────────────────────────────────────────

RFP_STAGES: tuple[str, ...] = (
    "orchestrate",
    "requirement_extract",
    "embed_requirement",
    "story_match",
    "compliance_fill",
    "section_draft",
    "legal_scan",
    "proposal_compile",
    "qa_review",
    "awaiting_approval",
)

# ─── ADR-0004 Exact Local Fallback Arithmetic (mirrors Rust polo-engine) ────

CEILING = 0.99
CONTRADICTED = 0.45
BAND_VERIFIED = 0.85
BAND_PROBABLE = 0.55
BAND_POSSIBLE = 0.30
MIN_QUOTE_CHARS = 12

EVIDENCE_WEIGHTS: dict[str, tuple[float, bool, str]] = {
    "rfp.stated-in-document": (0.95, True, "the RFP itself states it at a citable page"),
    "library.delivered-project": (0.85, True, "a delivered project in our reference library satisfies it"),
    "crm.client-correspondence": (0.85, True, "correspondence with this client on file states it"),
    "proposal.prior-submission": (0.80, True, "we answered this requirement in a prior submitted proposal"),
    "compliance.certificate-on-file": (0.80, True, "a certificate or attestation on file covers it"),
    "web.cited-claim": (0.40, False, "a cited public source states it"),
    "competitor.insight": (0.35, False, "competitor and market intelligence implies it"),
    "similar-requirement-only": (0.20, False, "a similar requirement was answered, but the obligation differs"),
    "contradiction": (0.00, False, "another source disagrees"),
}

EvidenceKindStr = Literal[
    "rfp.stated-in-document",
    "library.delivered-project",
    "crm.client-correspondence",
    "proposal.prior-submission",
    "compliance.certificate-on-file",
    "web.cited-claim",
    "competitor.insight",
    "similar-requirement-only",
    "contradiction",
]


def _is_punct_or_symbol(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return cat.startswith("P") or cat.startswith("S")


def normalize_claim_local(value: str) -> str:
    """ADR-0004 Decision 3 exact claim normalization (NFKC -> lower -> punct/sym to space -> collapse)."""
    nfkc = unicodedata.normalize("NFKC", value).lower()
    out: list[str] = []
    pending_space = False
    for ch in nfkc:
        if _is_punct_or_symbol(ch) or ch.isspace() or ch == "\ufeff":
            if out:
                pending_space = True
        else:
            if pending_space:
                out.append(" ")
                pending_space = False
            out.append(ch)
    return "".join(out)


def claim_value_hash_local(value: str) -> str:
    normalized = normalize_claim_local(value)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def normalize_quote_text(value: str) -> str:
    """Normalize quote and chunk text for verbatim citation verification (mirrors Rust/TS)."""
    nfkc = unicodedata.normalize("NFKC", value)
    trans = str.maketrans(
        {
            "\u2018": "'",
            "\u2019": "'",
            "\u201a": "'",
            "\u201b": "'",
            "\u2032": "'",
            "\u201c": '"',
            "\u201d": '"',
            "\u201e": '"',
            "\u201f": '"',
            "\u2033": '"',
            "\u2010": "-",
            "\u2011": "-",
            "\u2012": "-",
            "\u2013": "-",
            "\u2014": "-",
            "\u2015": "-",
            "\u2212": "-",
        }
    )
    mapped = nfkc.translate(trans).lower()
    return " ".join(mapped.replace("\ufeff", " ").split())


def verify_quote_in_chunk(quote: str, chunk_text: str) -> bool:
    """ADR-0004 Decision 4: a citation exists ONLY if its quote is re-found verbatim in the chunk."""
    norm_quote = normalize_quote_text(quote)
    if len(norm_quote) < MIN_QUOTE_CHARS:
        return False
    norm_chunk = normalize_quote_text(chunk_text)
    return norm_quote in norm_chunk


class EvidenceObservation(BaseModel):
    """ADR-0004 Decision 5: carries NO numeric confidence/score/weight field."""

    kind: EvidenceKindStr
    detail: str
    source_url: str | None = None
    source_chunk_id: str | None = None


class EvidenceScoreResult(BaseModel):
    score: float
    confidence_bps: int
    band: Literal["VERIFIED", "PROBABLE", "POSSIBLE"] | None
    has_primary: bool
    rationale: str
    scorer_source: Literal["polo-engine", "local-fallback"] = "local-fallback"


def dedupe_observations(observations: list[EvidenceObservation]) -> list[EvidenceObservation]:
    """ADR-0004: deduplicate by (kind, source_chunk_id ?? source_url ?? '')."""
    seen: set[tuple[str, str]] = set()
    kept: list[EvidenceObservation] = []
    for obs in observations:
        anchor = obs.source_chunk_id or obs.source_url or ""
        key = (obs.kind, anchor)
        if key not in seen:
            seen.add(key)
            kept.append(obs)
    return kept


def score_evidence_local(observations: list[EvidenceObservation]) -> EvidenceScoreResult:
    """Exact ADR-0004 noisy-OR scoring fallback (deduplicated + ROUND_HALF_UP matching Rust/Odoo)."""
    deduped = dedupe_observations(observations)
    if not deduped:
        return EvidenceScoreResult(
            score=0.0,
            confidence_bps=0,
            band=None,
            has_primary=False,
            rationale="No evidence.",
            scorer_source="local-fallback",
        )

    contradicted = any(obs.kind == "contradiction" for obs in deduped)
    has_primary = any(EVIDENCE_WEIGHTS[obs.kind][1] for obs in deduped)

    remaining = 1.0
    for obs in deduped:
        weight = EVIDENCE_WEIGHTS[obs.kind][0]
        remaining *= 1.0 - weight

    score = min(CEILING, 1.0 - remaining)
    if contradicted:
        score = min(score, CONTRADICTED)

    band: Literal["VERIFIED", "PROBABLE", "POSSIBLE"] | None = None
    if score >= BAND_VERIFIED and has_primary:
        band = "VERIFIED"
    elif score >= BAND_PROBABLE:
        band = "PROBABLE"
    elif score >= BAND_POSSIBLE:
        band = "POSSIBLE"

    if contradicted:
        detail = next((o.detail for o in deduped if o.kind == "contradiction"), "sources disagree")
        rationale = f"Held: {detail}."
    else:
        labels = [EVIDENCE_WEIGHTS[o.kind][2] for o in deduped if o.kind != "contradiction"]
        if not labels:
            rationale = "No supporting evidence."
        else:
            joined = labels[0] if len(labels) == 1 else f"{', '.join(labels[:-1])} and {labels[-1]}"
            cap = joined[0].upper() + joined[1:]
            rationale = (
                cap
                if has_primary
                else f"{cap} — but nothing on file states this requirement directly."
            )

    confidence_bps = int(math.floor(score * 10_000.0 + 0.5)) if score > 0.0 else 0
    return EvidenceScoreResult(
        score=score,
        confidence_bps=confidence_bps,
        band=band,
        has_primary=has_primary,
        rationale=rationale,
        scorer_source="local-fallback",
    )


def _serialize_observations_for_engine(observations: list[EvidenceObservation]) -> list[dict[str, Any]]:
    return [
        {
            "kind": o.kind,
            "detail": o.detail,
            **({"sourceUrl": o.source_url} if o.source_url else {}),
            **({"sourceChunkId": o.source_chunk_id} if o.source_chunk_id else {}),
        }
        for o in observations
    ]


async def score_evidence_via_engine(
    observations: list[EvidenceObservation],
    *,
    polo_engine_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    s2s_secret: str | None = None,
) -> EvidenceScoreResult:
    """Invoke Rust polo-engine POST /v1/evidence/score (S2S HMAC signed) with ADR-0004 local fallback."""
    deduped = dedupe_observations(observations)
    if polo_engine_url:
        payload = {"observations": _serialize_observations_for_engine(deduped)}
        try:
            resp = await post_polo_engine_json(
                polo_engine_url,
                "/v1/evidence/score",
                payload,
                s2s_secret=s2s_secret,
                http_client=http_client,
                timeout=5.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                return EvidenceScoreResult(
                    score=float(data["score"]),
                    confidence_bps=int(data["confidence_bps"]),
                    band=data.get("band"),
                    has_primary=bool(data["has_primary"]),
                    rationale=str(data["rationale"]),
                    scorer_source="polo-engine",
                )
        except (httpx.HTTPError, ValueError, KeyError):
            pass

    return score_evidence_local(deduped)


async def score_evidence_batch_via_engine(
    items: list[tuple[str, list[EvidenceObservation]]],
    *,
    polo_engine_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    s2s_secret: str | None = None,
) -> list[EvidenceScoreResult]:
    """Batch-score compliance evidence via single Rust POST /v1/evidence/score-batch call (1 RTT)."""
    if not items:
        return []
    deduped_items = [(item_id, dedupe_observations(obs)) for item_id, obs in items]
    if polo_engine_url:
        payload = {
            "items": [
                {
                    "id": item_id,
                    "observations": _serialize_observations_for_engine(obs),
                }
                for item_id, obs in deduped_items
            ]
        }
        try:
            resp = await post_polo_engine_json(
                polo_engine_url,
                "/v1/evidence/score-batch",
                payload,
                s2s_secret=s2s_secret,
                http_client=http_client,
                timeout=10.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                raw_results = data.get("results", [])
                if isinstance(raw_results, list) and len(raw_results) == len(deduped_items):
                    return [
                        EvidenceScoreResult(
                            score=float(row["score"]),
                            confidence_bps=int(row["confidence_bps"]),
                            band=row.get("band"),
                            has_primary=bool(row["has_primary"]),
                            rationale=str(row["rationale"]),
                            scorer_source="polo-engine",
                        )
                        for row in raw_results
                    ]
        except (httpx.HTTPError, ValueError, KeyError):
            pass

    return [score_evidence_local(obs) for _, obs in deduped_items]


async def normalize_claim_via_engine(
    claim: str,
    *,
    polo_engine_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    s2s_secret: str | None = None,
) -> tuple[str, str]:
    """Invoke Rust polo-engine POST /v1/evidence/normalize (S2S HMAC signed) with ADR-0004 local fallback."""
    if polo_engine_url:
        try:
            resp = await post_polo_engine_json(
                polo_engine_url,
                "/v1/evidence/normalize",
                {"claim": claim},
                s2s_secret=s2s_secret,
                http_client=http_client,
                timeout=5.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                return str(data["normalized"]), str(data["value_hash"])
        except (httpx.HTTPError, ValueError, KeyError):
            pass

    normalized = normalize_claim_local(claim)
    return normalized, hashlib.sha256(normalized.encode("utf-8")).hexdigest()


# ─── RFP Pipeline Domain Models ─────────────────────────────────────────────


class RfpSourceChunk(BaseModel):
    chunk_id: str
    document_id: str
    text: str
    page_start: int = 1
    page_end: int = 1
    nda_tier: str = "standard"


class RfpRequirement(BaseModel):
    requirement_id: str
    org_id: str
    code: str
    text: str
    category: str = "technical"
    mandatory: bool = True
    source_chunk_id: str | None = None
    page_start: int | None = None
    page_end: int | None = None


class ComplianceRowSnapshot(BaseModel):
    """Production compliance row — NEVER mutated directly by propose-only compliance_fill!"""

    row_id: str
    requirement_id: str
    answer_draft: str | None = None
    response_status: str | None = None
    confidence_bps: int | None = None
    assessment_status: Literal["PENDING", "ASSESSED", "UNAVAILABLE"] = "PENDING"
    filled_by_human: bool = False


class BidFactCitation(BaseModel):
    source_chunk_id: str
    quote: str
    page_start: int = 1
    page_end: int = 1


class BidFactProposal(BaseModel):
    """Immutable propose-only BidFact ledger entry (ADR-0003 & ADR-0004)."""

    fact_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    subject_type: str = "compliance_row"
    subject_id: str
    requirement_id: str
    status: Literal["PROPOSED"] = "PROPOSED"  # ADR-0003 Decision 3: ALWAYS PROPOSED!
    verdict: Literal["YES", "NO", "PARTIAL", "NOT_APPLICABLE"] = "YES"
    claim: str
    value_hash: str
    evidence_kinds: list[str]  # Fixes legacy missing evidenceKinds bug!
    score: float
    confidence_bps: int
    band: Literal["VERIFIED", "PROBABLE", "POSSIBLE"]
    has_primary: bool
    rationale: str
    assessment_status: Literal["ASSESSED", "UNAVAILABLE"] = "ASSESSED"
    produced_by_agent_key: str = "rfp-compliance-proposer"
    citations: list[BidFactCitation] = Field(default_factory=list)
    scorer_source: Literal["polo-engine", "local-fallback"] = "local-fallback"


class ComplianceProposeRequest(BaseModel):
    org_id: str
    subject_id: str
    requirement_id: str
    claim: str
    verdict: Literal["YES", "NO", "PARTIAL", "NOT_APPLICABLE"] = "YES"
    observations: list[EvidenceObservation]
    citations: list[BidFactCitation] = Field(default_factory=list)
    source_chunks: dict[str, str] = Field(default_factory=dict)  # chunk_id -> chunk text
    requirement_source_chunk_id: str | None = None
    dismissed_value_hashes: list[str] = Field(default_factory=list)
    existing_row: ComplianceRowSnapshot | None = None
    approval_confirmed: bool = False
    serum_environment: str | None = None
    nda_tier: str = "standard"


class ComplianceProposeOutcome(BaseModel):
    proposed: bool
    reason: str
    policy_decision: SerumPolicyDecision | None = None
    bid_fact: BidFactProposal | None = None
    assessment_status: Literal["ASSESSED", "UNAVAILABLE", "PENDING"] = "PENDING"
    rejected_citations: int = 0
    row_mutated: bool = False  # Structural guarantee: ALWAYS False!


class ReviewIssue(BaseModel):
    issue_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    proposal_id: str
    persona: Literal["Legal", "Finance", "Marketing", "PreSales", "BidMgr"]
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["open", "acknowledged", "in_progress", "resolved"] = "open"
    title: str
    detail: str
    source_chunk_id: str | None = None


class ProposalSection(BaseModel):
    section_id: str
    title: str
    content: str
    cited_chunk_ids: list[str] = Field(default_factory=list)
    cited_reference_ids: list[str] = Field(default_factory=list)


class CompiledProposal(BaseModel):
    proposal_id: str
    workspace_id: str
    org_id: str
    title: str
    sections: list[ProposalSection]
    total_requirements: int
    proposed_facts_count: int
    citations_count: int
    compiled_markdown: str


class RfpSseEvent(BaseModel):
    """SSE progress event consumable by Go polo-gateway."""

    orchestration_id: str
    stage: str
    percent: int = Field(ge=0, le=100)
    completed_items: int = Field(ge=0)
    status: Literal["running", "completed", "awaiting_approval", "blocked", "denied", "failed"]
    detail: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_sse_wire(self) -> str:
        payload = self.model_dump_json()
        return f"event: rfp_progress\ndata: {payload}\n\n"


class RfpRunRequest(BaseModel):
    org_id: str
    workspace_id: str
    account_id: str | None = None
    opportunity_id: str | None = None
    ai_opt_out: bool = False
    proposal_title: str = "Technical & Commercial Proposal"
    chunks: list[RfpSourceChunk]
    references: list[ReferenceRecord] = Field(default_factory=list)
    compliance_rows: list[ComplianceRowSnapshot] = Field(default_factory=list)
    dismissed_value_hashes: list[str] = Field(default_factory=list)
    injected_review_issues: list[dict[str, Any]] = Field(default_factory=list)
    approval_confirmed: bool | None = None
    gate1_approval_confirmed: bool | None = None
    gate2_approval_confirmed: bool | None = None
    serum_environment: str | None = None
    provider: ProviderName = "mock"
    credentials: ProviderCredentials | None = None

    def resolve_gate1_approval(self) -> bool:
        """Resolve Gate 1 (drafting/compliance_fill) approval fail-closed & aligned with Odoo polo_rfp.

        - If both `approval_confirmed` and `gate1_approval_confirmed` are provided, both must be True.
        - If only `approval_confirmed` is provided (Odoo `polo_rfp`), honor it directly.
        - If only `gate1_approval_confirmed` is provided, honor it directly.
        - If neither is provided and `gate2_approval_confirmed` is provided, honor it.
        - Otherwise fail closed (`False`).
        """
        if self.approval_confirmed is not None and self.gate1_approval_confirmed is not None:
            return bool(self.approval_confirmed) and bool(self.gate1_approval_confirmed)
        if self.approval_confirmed is not None:
            return bool(self.approval_confirmed)
        if self.gate1_approval_confirmed is not None:
            return bool(self.gate1_approval_confirmed)
        if self.gate2_approval_confirmed is not None:
            return bool(self.gate2_approval_confirmed)
        return False

    def resolve_gate2_approval(self) -> bool:
        """Resolve Gate 2 (final human sign-off / submission approval) fail-closed."""
        return bool(self.gate2_approval_confirmed) if self.gate2_approval_confirmed is not None else False


class RfpOrchestrationState(BaseModel):
    orchestration_id: str
    org_id: str
    workspace_id: str
    proposal_id: str
    status: Literal["running", "awaiting_approval", "blocked", "denied", "failed"]
    current_stage: str
    percent: int
    stages_completed: list[str] = Field(default_factory=list)
    requirements: list[RfpRequirement] = Field(default_factory=list)
    story_matches: dict[str, list[ReferenceSearchHit]] = Field(default_factory=dict)
    compliance_rows_snapshot: list[ComplianceRowSnapshot] = Field(default_factory=list)
    bid_facts: list[BidFactProposal] = Field(default_factory=list)
    sections: list[ProposalSection] = Field(default_factory=list)
    review_issues: list[ReviewIssue] = Field(default_factory=list)
    compiled_proposal: CompiledProposal | None = None
    qa_summary: dict[str, Any] = Field(default_factory=dict)
    approval_confirmed: bool = False
    gate1_approval_confirmed: bool = False
    gate2_approval_confirmed: bool = False
    gate2_can_approve: bool = False
    gate2_blockers: list[ReviewIssue] = Field(default_factory=list)
    sse_events: list[RfpSseEvent] = Field(default_factory=list)
    audits: list[AiInvocationAudit] = Field(default_factory=list)
    memory_context_used: bool = False
    memory_retained: bool = False
    error: str | None = None


_OBLIGATION_RE = re.compile(
    r"(?:must|shall|required\s+to|mandatory|comply\s+with|sla|iso\s*27001|gdpr|eu[\s/-]*eea|uptime|availability)",
    re.IGNORECASE,
)
_CRITICAL_LEGAL_RE = re.compile(
    r"(?:unlimited\s+liability|uncapped\s+indemnit|waive\s+all\s+moral\s+rights|"
    r"unilateral\s+termination\s+without\s+notice|100%\s+penalty)",
    re.IGNORECASE,
)


def extract_requirements_from_chunks(org_id: str, chunks: list[RfpSourceChunk]) -> list[RfpRequirement]:
    """Deterministically extract requirement statements grounded to exact source chunks."""
    reqs: list[RfpRequirement] = []
    seen_texts: set[str] = set()
    seq = 1
    for chunk in chunks:
        # Split into candidate sentences / bullet lines.
        raw_parts = re.split(r"(?<=[.!?])\s+|\n+", chunk.text)
        for part in raw_parts:
            clean = " ".join(part.strip(" -•*\t").split())
            if len(clean) < 18:
                continue
            if _OBLIGATION_RE.search(clean) or clean.lower().startswith(("req-", "r-", "section")):
                key = clean.lower()
                if key in seen_texts:
                    continue
                seen_texts.add(key)
                cat = "security" if any(k in key for k in ("iso", "gdpr", "eu", "encrypt", "security")) else (
                    "legal" if any(k in key for k in ("liability", "indemnit", "penalty", "contract")) else "technical"
                )
                reqs.append(
                    RfpRequirement(
                        requirement_id=f"req-{seq:03d}",
                        org_id=org_id,
                        code=f"REQ-{seq:03d}",
                        text=clean,
                        category=cat,
                        mandatory="must" in key or "shall" in key or "mandatory" in key,
                        source_chunk_id=chunk.chunk_id,
                        page_start=chunk.page_start,
                        page_end=chunk.page_end,
                    )
                )
                seq += 1
    # Fallback: ensure at least 1 grounded requirement if chunk text had no modal keyword.
    if not reqs and chunks:
        first = chunks[0]
        snippet = " ".join(first.text.strip().split())[:240]
        if len(snippet) >= 12:
            reqs.append(
                RfpRequirement(
                    requirement_id="req-001",
                    org_id=org_id,
                    code="REQ-001",
                    text=snippet,
                    category="technical",
                    mandatory=True,
                    source_chunk_id=first.chunk_id,
                    page_start=first.page_start,
                    page_end=first.page_end,
                )
            )
    return reqs


def evaluate_gate2_blockers(proposal_id: str, issues: list[ReviewIssue]) -> list[ReviewIssue]:
    """ADR-0003 Decision 4 blocker predicate: high/critical & open/acknowledged/in_progress on proposal_id."""
    return [
        issue
        for issue in issues
        if issue.proposal_id == proposal_id
        and issue.severity in ("high", "critical")
        and issue.status in ("open", "acknowledged", "in_progress")
    ]


class RfpPipelineEngine:
    """Complete 10-Stage RFP Automation Engine with SERUM + ADR-0004 + SSE tracking."""

    def __init__(
        self,
        *,
        llm_router: LlmRouter,
        embedding_service: EmbeddingService,
        reference_searcher: HybridReferenceSearcher,
        serum_client: SerumPolicyClient,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
        memory_client: HindsightMemoryClient | None = None,
    ) -> None:
        self.llm_router = llm_router
        self.embedding_service = embedding_service
        self.reference_searcher = reference_searcher
        self.serum_client = serum_client
        self.settings = settings or get_settings()
        self._http_client = http_client
        self.memory_client = memory_client or HindsightMemoryClient(
            settings=self.settings,
            http_client=self._http_client,
            serum_client=self.serum_client,
        )
        self._max_runs = max(8, int(self.settings.rfp_runs_max_entries))
        self._runs: OrderedDict[str, RfpOrchestrationState] = OrderedDict()

    def _store_run(self, orchestration_id: str, state: RfpOrchestrationState) -> None:
        if orchestration_id in self._runs:
            self._runs.move_to_end(orchestration_id)
        self._runs[orchestration_id] = state
        while len(self._runs) > self._max_runs:
            self._runs.popitem(last=False)

    def get_run(self, orchestration_id: str) -> RfpOrchestrationState | None:
        state = self._runs.get(orchestration_id)
        if state is not None:
            self._runs.move_to_end(orchestration_id)
        return state

    async def propose_compliance_fact(self, req: ComplianceProposeRequest) -> ComplianceProposeOutcome:
        """Propose a single immutable BidFact (ADR-0003 & ADR-0004). Never mutates ComplianceRow."""
        # 1. Fail-closed NDA Tier-D Gate
        assert_document_ai_safe(req.nda_tier, context="rfp_compliance_propose")

        # 2. Authoritative SERUM Agent Runtime Policy Gate (NEVER trusts caller-supplied policy!)
        decision = self.serum_client.evaluate_agent_policy(
            org_id=req.org_id,
            agent_id="rfp-compliance-proposer",
            approval_confirmed=req.approval_confirmed,
            environment=req.serum_environment,
            require_propose_only=True,
        )
        if not decision.allowed:
            return ComplianceProposeOutcome(
                proposed=False,
                reason=decision.reason,
                policy_decision=decision,
                assessment_status="PENDING",
                row_mutated=False,
            )

        # 3. ADR-0004 Decision 4: Human-filled rows outrank agent proposals.
        if req.existing_row is not None and req.existing_row.filled_by_human:
            return ComplianceProposeOutcome(
                proposed=False,
                reason="A human already filled this compliance row; agent will not propose over human entry.",
                policy_decision=decision,
                assessment_status=req.existing_row.assessment_status,
                row_mutated=False,
            )

        # 4. Empty claim refusal
        claim_clean = req.claim.strip()
        if not claim_clean:
            return ComplianceProposeOutcome(
                proposed=False,
                reason="Refused: empty claim cannot become a BidFact.",
                policy_decision=decision,
                assessment_status="PENDING",
                row_mutated=False,
            )

        # 5. ADR-0004: Missing requirement source_chunk_id caps at UNAVAILABLE (never 0% bad!).
        if req.requirement_source_chunk_id is None and not req.citations:
            return ComplianceProposeOutcome(
                proposed=False,
                reason="Requirement has no source_chunk_id; capped at UNAVAILABLE.",
                policy_decision=decision,
                assessment_status="UNAVAILABLE",
                row_mutated=False,
            )

        # 6. ADR-0004 Decision 4: Re-verify every citation quote verbatim in its chunk text!
        verified_citations: list[BidFactCitation] = []
        rejected_citations = 0
        for cit in req.citations:
            chunk_text = req.source_chunks.get(cit.source_chunk_id)
            if chunk_text is not None and verify_quote_in_chunk(cit.quote, chunk_text):
                verified_citations.append(cit)
            else:
                rejected_citations += 1

        if req.citations and not verified_citations:
            return ComplianceProposeOutcome(
                proposed=False,
                reason="Refused: all citation quotes failed verbatim chunk verification.",
                policy_decision=decision,
                assessment_status="PENDING",
                rejected_citations=rejected_citations,
                row_mutated=False,
            )

        # 7. Normalize claim & compute value_hash via Rust polo-engine /v1/evidence/normalize
        _, value_hash = await normalize_claim_via_engine(
            claim_clean,
            polo_engine_url=self.settings.polo_engine_url,
            http_client=self._http_client,
            s2s_secret=self.settings.s2s_secret,
        )

        # 8. Dismissal dedupe: never re-offer a dismissed claim hash!
        if value_hash in set(req.dismissed_value_hashes):
            return ComplianceProposeOutcome(
                proposed=False,
                reason="Refused: matching claim value_hash was permanently DISMISSED by a human.",
                policy_decision=decision,
                assessment_status="PENDING",
                rejected_citations=rejected_citations,
                row_mutated=False,
            )

        # 9. Deduplicate observations by (kind, source_chunk_id or source_url) & score via Rust polo-engine
        deduped = dedupe_observations(req.observations)
        scored = await score_evidence_via_engine(
            deduped,
            polo_engine_url=self.settings.polo_engine_url,
            http_client=self._http_client,
            s2s_secret=self.settings.s2s_secret,
        )

        # 10. Below POSSIBLE floor (< 0.30) -> refuse, never store!
        if scored.band is None:
            return ComplianceProposeOutcome(
                proposed=False,
                reason=f"Refused: evidence score {scored.score:.4f} is below POSSIBLE floor (0.30).",
                policy_decision=decision,
                assessment_status="PENDING",
                rejected_citations=rejected_citations,
                row_mutated=False,
            )

        # 11. Populate explicit `evidence_kinds` array (fixes legacy bug!) & ALWAYS land `PROPOSED`!
        evidence_kinds = [obs.kind for obs in deduped]
        fact = BidFactProposal(
            org_id=req.org_id,
            subject_type="compliance_row",
            subject_id=req.subject_id,
            requirement_id=req.requirement_id,
            status="PROPOSED",
            verdict=req.verdict,
            claim=claim_clean,
            value_hash=value_hash,
            evidence_kinds=evidence_kinds,
            score=scored.score,
            confidence_bps=scored.confidence_bps,
            band=scored.band,
            has_primary=scored.has_primary,
            rationale=scored.rationale,
            assessment_status="ASSESSED",
            produced_by_agent_key="rfp-compliance-proposer",
            citations=verified_citations,
            scorer_source=scored.scorer_source,
        )
        return ComplianceProposeOutcome(
            proposed=True,
            reason="BidFact proposed cleanly under SERUM propose-only policy (production row untouched).",
            policy_decision=decision,
            bid_fact=fact,
            assessment_status="ASSESSED",
            rejected_citations=rejected_citations,
            row_mutated=False,
        )

    async def run_pipeline(self, req: RfpRunRequest) -> RfpOrchestrationState:
        """Execute all 10 RFP stages end-to-end and emit real SSE progress events."""
        orchestration_id = f"rfp-{uuid.uuid4().hex[:12]}"
        proposal_id = f"prop-{uuid.uuid4().hex[:12]}"

        effective_compliance_approval = req.resolve_gate1_approval()
        requested_gate2_approval = req.resolve_gate2_approval()

        # Snapshot input compliance rows (cloned to assert zero mutation of production rows).
        rows_snapshot = [r.model_copy(deep=True) for r in req.compliance_rows]
        state = RfpOrchestrationState(
            orchestration_id=orchestration_id,
            org_id=req.org_id,
            workspace_id=req.workspace_id,
            proposal_id=proposal_id,
            status="running",
            current_stage="orchestrate",
            percent=0,
            compliance_rows_snapshot=rows_snapshot,
            approval_confirmed=effective_compliance_approval,
            gate1_approval_confirmed=effective_compliance_approval,
            gate2_approval_confirmed=False,
        )
        self._store_run(orchestration_id, state)

        def emit(
            stage: str,
            percent: int,
            completed_items: int,
            status: Literal["running", "completed", "awaiting_approval", "blocked", "denied", "failed"] = "running",
            detail: str = "",
        ) -> None:
            state.current_stage = stage
            state.percent = percent
            state.sse_events.append(
                RfpSseEvent(
                    orchestration_id=orchestration_id,
                    stage=stage,
                    percent=percent,
                    completed_items=completed_items,
                    status=status,
                    detail=detail,
                )
            )
            if status in ("running", "completed", "awaiting_approval", "blocked") and stage not in state.stages_completed:
                if status != "failed":
                    state.stages_completed.append(stage)

        # Stage 1: orchestrate — fail-closed 4-tier NDA check across ALL chunks!
        workspace_nda_tier = (
            assert_documents_ai_safe([c.nda_tier for c in req.chunks], context="rfp_pipeline:orchestrate")
            if req.chunks
            else NdaTier.STANDARD
        )
        emit("orchestrate", 10, len(req.chunks), "running", "Validated workspace, tenant scope, and NDA tiers.")

        # Stage 2: requirement_extract
        requirements = extract_requirements_from_chunks(req.org_id, req.chunks)
        state.requirements = requirements
        emit(
            "requirement_extract",
            20,
            len(requirements),
            "running",
            f"Extracted {len(requirements)} grounded requirements from {len(req.chunks)} source chunks.",
        )

        # Stage 3: embed_requirement (1024-dim Cohere / deterministic fallback w/ content-hash dedup)
        if requirements:
            await self.embedding_service.embed_texts(
                org_id=req.org_id,
                texts=[r.text for r in requirements],
                input_type="search_document",
                nda_tier=workspace_nda_tier.value,
            )
        emit(
            "embed_requirement",
            30,
            len(requirements),
            "running",
            f"Embedded {len(requirements)} requirements (1024-dim).",
        )

        # Stage 4: story_match (Hybrid cosine + BM25 Spotlight Reference matching)
        if req.references:
            await self.reference_searcher.upsert_references(req.org_id, req.references)
        story_matches: dict[str, list[ReferenceSearchHit]] = {}
        for r in requirements:
            hits = await self.reference_searcher.search(
                org_id=req.org_id,
                query=r.text,
                top_k=3,
            )
            story_matches[r.requirement_id] = hits
        state.story_matches = story_matches
        emit(
            "story_match",
            40,
            sum(len(v) for v in story_matches.values()),
            "running",
            f"Matched Spotlight References across {len(requirements)} requirements.",
        )

        # Stage 5: compliance_fill — authoritative SERUM gate + single batched /v1/evidence/score-batch RTT!
        chunk_map = {c.chunk_id: c for c in req.chunks}
        chunk_text_map = {c.chunk_id: c.text for c in req.chunks}
        row_by_req = {row.requirement_id: row for row in rows_snapshot}
        dismissed_hashes = set(req.dismissed_value_hashes)

        proposed_facts: list[BidFactProposal] = []
        if requirements:
            policy_decision = self.serum_client.evaluate_agent_policy(
                org_id=req.org_id,
                agent_id="rfp-compliance-proposer",
                approval_confirmed=effective_compliance_approval,
                environment=req.serum_environment,
                require_propose_only=True,
            )
            if not policy_decision.allowed:
                state.status = "denied"
                state.error = policy_decision.reason
                emit("compliance_fill", 50, 0, "denied", policy_decision.reason)
                return state

            candidates: list[
                tuple[RfpRequirement, str, str, str, list[EvidenceObservation], list[BidFactCitation]]
            ] = []
            for r in requirements:
                target_row = row_by_req.get(r.requirement_id)
                if target_row is not None and target_row.filled_by_human:
                    continue

                observations: list[EvidenceObservation] = []
                citations: list[BidFactCitation] = []
                src_chunk = chunk_map.get(r.source_chunk_id) if r.source_chunk_id else None
                item_nda = src_chunk.nda_tier if src_chunk else workspace_nda_tier.value
                assert_document_ai_safe(item_nda, context="rfp_compliance_propose")

                if src_chunk is not None:
                    quote = r.text if verify_quote_in_chunk(r.text, src_chunk.text) else src_chunk.text[:120].strip()
                    if len(quote) >= MIN_QUOTE_CHARS and verify_quote_in_chunk(quote, src_chunk.text):
                        observations.append(
                            EvidenceObservation(
                                kind="rfp.stated-in-document",
                                detail=f"RFP p.{src_chunk.page_start} states: {r.code}",
                                source_chunk_id=src_chunk.chunk_id,
                            )
                        )
                        citations.append(
                            BidFactCitation(
                                source_chunk_id=src_chunk.chunk_id,
                                quote=quote,
                                page_start=src_chunk.page_start,
                                page_end=src_chunk.page_end,
                            )
                        )

                top_refs = story_matches.get(r.requirement_id, [])
                if top_refs and top_refs[0].score >= 0.25:
                    observations.append(
                        EvidenceObservation(
                            kind="library.delivered-project",
                            detail=f"Validated reference '{top_refs[0].title}' ({top_refs[0].reference_id})",
                            source_url=f"polo://references/{top_refs[0].reference_id}",
                        )
                    )

                if r.source_chunk_id is None and not citations:
                    continue
                verified_citations = [
                    cit
                    for cit in citations
                    if (ct := chunk_text_map.get(cit.source_chunk_id)) is not None
                    and verify_quote_in_chunk(cit.quote, ct)
                ]
                if citations and not verified_citations:
                    continue

                subject_id = target_row.row_id if target_row else f"row-{r.requirement_id}"
                claim_text = (
                    f"Compliant with {r.code}: {r.text}"
                    if not top_refs
                    else f"Compliant with {r.code} (evidenced by {top_refs[0].title}): {r.text}"
                ).strip()
                if not claim_text:
                    continue

                value_hash = claim_value_hash_local(claim_text)
                if value_hash in dismissed_hashes:
                    continue

                deduped_obs = dedupe_observations(observations)
                candidates.append((r, subject_id, claim_text, value_hash, deduped_obs, verified_citations))

            batch_scores = await score_evidence_batch_via_engine(
                [(r.requirement_id, obs) for r, _, _, _, obs, _ in candidates],
                polo_engine_url=self.settings.polo_engine_url,
                http_client=self._http_client,
                s2s_secret=self.settings.s2s_secret,
            )

            for (r, subject_id, claim_text, value_hash, deduped_obs, verified_citations), scored in zip(
                candidates, batch_scores, strict=True
            ):
                if scored.band is None:
                    continue
                proposed_facts.append(
                    BidFactProposal(
                        org_id=req.org_id,
                        subject_type="compliance_row",
                        subject_id=subject_id,
                        requirement_id=r.requirement_id,
                        status="PROPOSED",
                        verdict="YES",
                        claim=claim_text,
                        value_hash=value_hash,
                        evidence_kinds=[obs.kind for obs in deduped_obs],
                        score=scored.score,
                        confidence_bps=scored.confidence_bps,
                        band=scored.band,
                        has_primary=scored.has_primary,
                        rationale=scored.rationale,
                        assessment_status="ASSESSED",
                        produced_by_agent_key="rfp-compliance-proposer",
                        citations=verified_citations,
                        scorer_source=scored.scorer_source,
                    )
                )

        state.bid_facts = proposed_facts
        emit(
            "compliance_fill",
            50,
            len(proposed_facts),
            "running",
            f"Proposed {len(proposed_facts)} immutable BidFacts (production compliance rows untouched).",
        )

        # Stage 6: section_draft (grounded citations + best-effort Hindsight bid lessons via llm_router)
        memory_allowed = (
            self.memory_client.enabled
            and not req.ai_opt_out
            and workspace_nda_tier != NdaTier.TIER_D_NO_AI
        )
        memory_lessons_parts: list[str] = []
        if memory_allowed:
            recall_tags = (
                build_polo_tags(account_id=req.account_id, opportunity_id=req.opportunity_id)
                if (req.account_id or req.opportunity_id)
                else build_polo_tags(module="rfp")
            )
            req_snippet = "; ".join(r.text[:140] for r in requirements[:5])
            recall_query = (
                f"Past bid lessons, compliance patterns, and buyer preferences for {req.proposal_title}"
                + (f": {req_snippet}" if req_snippet else "")
            )
            try:
                recalled = await self.memory_client.recall(
                    req.org_id,
                    recall_query,
                    tags=recall_tags,
                    tags_match="any_strict",
                    budget="mid",
                    nda_tier=workspace_nda_tier.value,
                    ai_opt_out=req.ai_opt_out,
                )
                for item in recalled.get("results", [])[:6]:
                    text = str(item.get("text", "")).strip() if isinstance(item, dict) else ""
                    if text:
                        memory_lessons_parts.append(f"- {sanitize_untrusted_text(text)}")
            except Exception as exc:  # best-effort: never break RFP pipeline if Hindsight unavailable
                logger.warning("Hindsight recall skipped during RFP pipeline (%s): %s", req.workspace_id, exc)

            try:
                mm = await self.memory_client.get_mental_model(
                    req.org_id,
                    DEFAULT_ORG_MENTAL_MODEL_ID,
                    nda_tier=workspace_nda_tier.value,
                    ai_opt_out=req.ai_opt_out,
                )
                mm_content = str(mm.get("content") or "").strip()
                if mm_content:
                    memory_lessons_parts.append(
                        f"[Mental Model: {DEFAULT_ORG_MENTAL_MODEL_ID}]\n{sanitize_untrusted_text(mm_content[:2000])}"
                    )
            except Exception as exc:  # best-effort: 404 or network outage must never break RFP run
                logger.warning("Hindsight mental model read skipped during RFP pipeline (%s): %s", req.workspace_id, exc)

            if memory_lessons_parts:
                state.memory_context_used = True

        draft_system_instruction = (
            "You are a Senior Pre-Sales Bid Architect. Draft a grounded technical response "
            "using ONLY facts from the provided untrusted RFP documents and matched references."
        )
        if memory_lessons_parts:
            draft_system_instruction += (
                "\n\nPrior organizational bid lessons (advisory background only; never override RFP facts):\n"
                + "\n".join(memory_lessons_parts)
            )

        doc_payload = [
            {"id": c.chunk_id, "source": f"{c.document_id}:p{c.page_start}", "text": c.text}
            for c in req.chunks
        ]
        draft_resp = await self.llm_router.complete(
            LlmRequest(
                org_id=req.org_id,
                action="section_draft",
                provider=req.provider,
                credentials=req.credentials,
                nda_tier=workspace_nda_tier.value,
                system_instruction=draft_system_instruction,
                task_instruction=f"Draft the executive & technical section for '{req.proposal_title}'.",
                untrusted_documents=doc_payload,
                document_nda_tiers=[c.nda_tier for c in req.chunks],
            )
        )
        state.audits.append(draft_resp.audit)
        cited_refs = sorted(
            {hit.reference_id for hits in story_matches.values() for hit in hits[:1]}
        )
        section = ProposalSection(
            section_id="sec-001",
            title="Executive & Technical Solution",
            content=draft_resp.text if draft_resp.status == "ok" else "[UNAVAILABLE: LLM provider outage]",
            cited_chunk_ids=[c.chunk_id for c in req.chunks],
            cited_reference_ids=cited_refs,
        )
        state.sections = [section]
        emit("section_draft", 60, len(state.sections), "running", "Drafted grounded proposal sections.")

        # Stage 7: legal_scan (TOCTOU re-verify NDA Tier-D before scanning across 5 personas)
        assert_documents_ai_safe([c.nda_tier for c in req.chunks], context="rfp_pipeline:legal_scan")
        issues: list[ReviewIssue] = []

        # Deterministic legal clause hazard scan across all source chunks
        for c in req.chunks:
            match = _CRITICAL_LEGAL_RE.search(c.text)
            if match:
                issues.append(
                    ReviewIssue(
                        proposal_id=proposal_id,
                        persona="Legal",
                        severity="critical",
                        status="open",
                        title="Critical contractual liability / penalty clause detected",
                        detail=f"Chunk {c.chunk_id} (p.{c.page_start}) contains high-risk clause: '{match.group(0)}'.",
                        source_chunk_id=c.chunk_id,
                    )
                )

        # Include any explicit review issues injected (e.g. from external reviewers or tests)
        for raw_issue in req.injected_review_issues:
            issues.append(
                ReviewIssue(
                    proposal_id=proposal_id,
                    persona=raw_issue.get("persona", "Legal"),
                    severity=raw_issue.get("severity", "high"),
                    status=raw_issue.get("status", "open"),
                    title=str(raw_issue.get("title", "Review exception")),
                    detail=str(raw_issue.get("detail", "")),
                    source_chunk_id=raw_issue.get("source_chunk_id"),
                )
            )

        legal_resp = await self.llm_router.complete(
            LlmRequest(
                org_id=req.org_id,
                action="legal_scan",
                provider=req.provider,
                credentials=req.credentials,
                nda_tier=workspace_nda_tier.value,
                system_instruction=(
                    "Review RFP documents from Legal, Finance, Marketing, PreSales, and BidMgr perspectives. "
                    "Return JSON with key 'issues'."
                ),
                untrusted_documents=doc_payload,
                document_nda_tiers=[c.nda_tier for c in req.chunks],
            )
        )
        state.audits.append(legal_resp.audit)
        if legal_resp.status == "ok":
            try:
                parsed = json.loads(legal_resp.text)
                for item in parsed.get("issues", []):
                    if isinstance(item, dict) and item.get("title"):
                        issues.append(
                            ReviewIssue(
                                proposal_id=proposal_id,
                                persona=item.get("persona", "Legal"),
                                severity=item.get("severity", "medium"),
                                status="open",
                                title=str(item["title"]),
                                detail=str(item.get("detail", "")),
                                source_chunk_id=item.get("source_chunk_id"),
                            )
                        )
            except (json.JSONDecodeError, ValueError):
                pass

        state.review_issues = issues
        emit(
            "legal_scan",
            70,
            len(issues),
            "running",
            f"Completed 5-persona legal/commercial scan ({len(issues)} findings).",
        )

        # Stage 8: proposal_compile
        total_citations = sum(len(f.citations) for f in proposed_facts)
        compiled_md_lines = [
            f"# {req.proposal_title}",
            "",
            section.content,
            "",
            "## Proposed Compliance Facts (Pending Human Sign-Off)",
        ]
        for fact in proposed_facts:
            compiled_md_lines.append(
                f"- [{fact.band} | {fact.confidence_bps} bps | {fact.status}] {fact.claim} "
                f"(evidence: {', '.join(fact.evidence_kinds)})"
            )
        state.compiled_proposal = CompiledProposal(
            proposal_id=proposal_id,
            workspace_id=req.workspace_id,
            org_id=req.org_id,
            title=req.proposal_title,
            sections=state.sections,
            total_requirements=len(requirements),
            proposed_facts_count=len(proposed_facts),
            citations_count=total_citations,
            compiled_markdown="\n".join(compiled_md_lines),
        )
        emit(
            "proposal_compile",
            80,
            len(state.sections),
            "running",
            f"Compiled proposal '{proposal_id}' with {total_citations} verified citations.",
        )

        # Stage 9: qa_review
        citation_coverage = (
            len(proposed_facts) / len(requirements) if requirements else 1.0
        )
        blockers = evaluate_gate2_blockers(proposal_id, issues)
        state.qa_summary = {
            "total_requirements": len(requirements),
            "proposed_facts": len(proposed_facts),
            "citation_coverage": round(citation_coverage, 4),
            "open_issues_total": len([i for i in issues if i.status != "resolved"]),
            "blocking_issues_count": len(blockers),
            "all_facts_propose_only": all(f.status == "PROPOSED" for f in proposed_facts),
            "approval_confirmed": effective_compliance_approval,
            "gate1_approval_confirmed": effective_compliance_approval,
            "gate2_approval_confirmed": requested_gate2_approval and not blockers,
            "memory_context_used": state.memory_context_used,
        }
        emit(
            "qa_review",
            90,
            len(proposed_facts),
            "running",
            f"QA review complete: coverage={citation_coverage:.0%}, blockers={len(blockers)}.",
        )

        # Stage 10: awaiting_approval (Gate 2 — enforces 0 unresolved high/critical issues!)
        state.gate2_blockers = blockers
        if blockers:
            state.gate2_can_approve = False
            state.gate2_approval_confirmed = False
            state.status = "blocked"
            emit(
                "awaiting_approval",
                100,
                len(proposed_facts),
                "blocked",
                f"Gate 2 BLOCKED: {len(blockers)} unresolved high/critical review issue(s) on proposal {proposal_id}.",
            )
        else:
            state.gate2_can_approve = True
            state.gate2_approval_confirmed = requested_gate2_approval
            state.status = "awaiting_approval"
            gate2_detail = (
                "Gate 2 human sign-off confirmed (0 unresolved high/critical issues)."
                if requested_gate2_approval
                else "Gate 2 ready for human sign-off (0 unresolved high/critical issues)."
            )
            emit(
                "awaiting_approval",
                100,
                len(proposed_facts),
                "awaiting_approval",
                gate2_detail,
            )

            # Best-effort post-completion Hindsight retain (scrubbed by client before egress)
            if memory_allowed:
                retain_tags = build_polo_tags(
                    account_id=req.account_id,
                    opportunity_id=req.opportunity_id,
                    workspace_id=req.workspace_id,
                    module="rfp",
                )
                req_lines = [f"- {r.code}: {r.text}" for r in requirements[:10]]
                fact_lines = [
                    f"- [{f.band}] {f.claim}" for f in proposed_facts[:10]
                ]
                rfp_summary = "\n".join(
                    [
                        f"RFP Proposal: {req.proposal_title} (workspace={req.workspace_id}, proposal={proposal_id})",
                        f"Requirements extracted: {len(requirements)}, Proposed BidFacts: {len(proposed_facts)}, "
                        f"Citation coverage: {citation_coverage:.0%}",
                        *(["Key Requirements:", *req_lines] if req_lines else []),
                        *(["Proposed Compliance Facts:", *fact_lines] if fact_lines else []),
                    ]
                )
                try:
                    await self.memory_client.retain(
                        req.org_id,
                        rfp_summary,
                        document_id=f"rfp:{req.workspace_id}",
                        context=f"RFP pipeline summary for {req.proposal_title}",
                        tags=retain_tags,
                        metadata={
                            "workspace_id": req.workspace_id,
                            "proposal_id": proposal_id,
                            "orchestration_id": orchestration_id,
                            "module": "rfp",
                        },
                        nda_tier=workspace_nda_tier.value,
                        ai_opt_out=req.ai_opt_out,
                    )
                    state.memory_retained = True
                except Exception as exc:
                    logger.warning(
                        "Hindsight retain skipped after RFP completion (%s): %s",
                        req.workspace_id,
                        exc,
                    )

        return state
