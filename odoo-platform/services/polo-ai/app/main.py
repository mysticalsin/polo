"""FastAPI application for polo-ai (AI, OCR, Embeddings, 10-Stage RFP Pipeline & Predictive ML)."""

from __future__ import annotations

import hmac
import json
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Literal

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.calls_ai import CallAnalysisResult, CallAnalyzeRequest, CallIntelligenceService, DeepgramClient
from app.config import Settings, get_settings, is_valid_s2s_secret
from app.crews import (
    ASSISTANT_SYSTEM_PROMPTS,
    AiAssistantService,
    AssistantAction,
    AssistantRequest,
    AssistantResponse,
    CompetitorResearchRequest,
    CompetitorResearchResult,
    CompetitorResearchService,
    CrewRunner,
    CrewRunRequest,
    CrewRunResult,
)
from app.embeddings import (
    COHERE_EMBED_MODEL,
    DEFAULT_TOP_K,
    EmbeddingItem,
    EmbeddingService,
    HybridReferenceSearcher,
    ReferenceRecord,
    ReferenceSearchHit,
)
from app.extractor import (
    DEFAULT_MAX_CHARS,
    DEFAULT_OVERLAP_CHARS,
    DocumentExtractionError,
    ExtractedPage,
    ExtractionResult,
    MsaContractExtraction,
    extract_document,
    parse_msa_rate_card_pages,
)
from app.hindsight_memory import (
    MEMORY_REFLECT_AGENT_ID,
    HindsightApiError,
    HindsightMemoryClient,
    MemoryPolicyViolationError,
    assert_memory_allowed,
    build_polo_tags,
)
from app.llm_router import LlmRouter
from app.metrics import MetricsRegistry
from app.ml_scoring import (
    PredictiveScoringService,
    PredictRequest,
    PredictResponse,
    TrainedModelMetadata,
    TrainModelRequest,
)
from app.rfp_pipeline import (
    ComplianceProposeOutcome,
    ComplianceProposeRequest,
    RfpOrchestrationState,
    RfpPipelineEngine,
    RfpRunRequest,
)
from app.security import (
    S2S_MAX_CLOCK_SKEW_SECONDS,
    AirgapEgressViolationError,
    DailyCostCapExceededError,
    NdaTierDViolationError,
    PiiGateUnavailableError,
    SerumAgentPolicy,
    SerumPolicyClient,
    SerumPolicyDeniedError,
    SsrfViolationError,
    TenantPinningError,
    TierCSovereigntyError,
    verify_s2s_bearer,
    verify_s2s_signature,
)


# ─── S2S Authentication & Tenant-Pinning ASGI Middleware (protects ALL /v1/*) ─


def _check_body_security_invariants(header_company_id: str | None, raw_body: bytes) -> tuple[int, dict[str, Any]] | None:
    """Enforce X-Polo-Company-Id == body.org_id pinning and reject untrusted SSRF/cap overrides."""
    if not raw_body:
        return None
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None

    # 1. Tenant pinning: X-Polo-Company-Id MUST match JSON body org_id when both are present
    body_org = parsed.get("org_id")
    if header_company_id and body_org is not None:
        body_org_str = str(body_org).strip()
        if body_org_str and body_org_str != header_company_id:
            return (
                403,
                {
                    "error": "tenant_header_body_mismatch",
                    "header_company_id": header_company_id,
                    "body_org_id": body_org_str,
                    "detail": "X-Polo-Company-Id header does not match request body org_id.",
                },
            )

    # 2. Block client-supplied credentials.base_url SSRF override
    creds = parsed.get("credentials")
    if isinstance(creds, dict) and creds.get("base_url"):
        return (
            403,
            {
                "error": "untrusted_credentials_base_url",
                "detail": "Client-supplied credentials.base_url is forbidden; provider endpoints are server-pinned.",
            },
        )

    # 3. Block client-supplied daily_cost_cap_micros override
    if "daily_cost_cap_micros" in parsed and parsed["daily_cost_cap_micros"] is not None:
        return (
            403,
            {
                "error": "untrusted_cost_cap_override",
                "detail": "Client-supplied daily_cost_cap_micros override is forbidden; spend caps are server-governed.",
            },
        )

    return None


class S2SAuthMiddleware:
    """Fail-closed S2S authentication & tenant-pinning middleware protecting all /v1/* endpoints.

    Leaves liveness/readiness probes (/livez, /health, /healthz) and /metrics
    (which enforces METRICS_BEARER_TOKEN separately) open.
    """

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not (path == "/v1" or path.startswith("/v1/")):
            await self.app(scope, receive, send)
            return

        header_map: dict[bytes, bytes] = {}
        for k, v in scope.get("headers", ()):
            header_map[k.lower()] = v

        authorization = header_map.get(b"authorization", b"").decode("latin-1").strip() or None
        ts_header = header_map.get(b"x-polo-s2s-timestamp", b"").decode("latin-1").strip() or None
        sig_header = header_map.get(b"x-polo-s2s-signature", b"").decode("latin-1").strip() or None
        company_header = header_map.get(b"x-polo-company-id", b"").decode("latin-1").strip() or None

        async def _send_unauthorized(detail: str) -> None:
            resp = JSONResponse(
                status_code=401,
                content={"error": "s2s_unauthorized", "detail": detail},
            )
            await resp(scope, receive, send)

        has_hmac_headers = bool(ts_header or sig_header)
        if not has_hmac_headers and not authorization:
            await _send_unauthorized(
                "Missing S2S authentication (X-Polo-S2S-Timestamp + X-Polo-S2S-Signature or Authorization: Bearer)."
            )
            return

        secret = self.settings.s2s_secret
        if not is_valid_s2s_secret(secret):
            await _send_unauthorized(
                "S2S authentication fail-closed: POLO_S2S_SECRET is not configured or fails minimum entropy (>=32 chars)."
            )
            return

        async def _read_body_bounded() -> bytes | None:
            max_body = max(self.settings.max_document_bytes * 2, 64 * 1024 * 1024)
            chunks: list[bytes] = []
            total_bytes = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return None
                if message["type"] == "http.request":
                    chunk = message.get("body", b"")
                    if chunk:
                        total_bytes += len(chunk)
                        if total_bytes > max_body:
                            resp = JSONResponse(
                                status_code=413,
                                content={
                                    "error": "payload_too_large",
                                    "detail": "Request body exceeds maximum allowed size.",
                                },
                            )
                            await resp(scope, receive, send)
                            return None
                        chunks.append(chunk)
                    if not message.get("more_body", False):
                        break
            return b"".join(chunks)

        async def _forward_with_body_checks(raw_body: bytes) -> None:
            violation = _check_body_security_invariants(company_header, raw_body)
            if violation is not None:
                status_code, content = violation
                resp = JSONResponse(status_code=status_code, content=content)
                await resp(scope, receive, send)
                return

            body_sent = False

            async def replay_receive() -> Message:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": raw_body, "more_body": False}
                return await receive()

            await self.app(scope, replay_receive, send)

        # 1. Constant-time Authorization: Bearer <s2s_secret>
        if verify_s2s_bearer(secret, authorization):
            raw_body = await _read_body_bounded()
            if raw_body is None:
                return
            await _forward_with_body_checks(raw_body)
            return

        # 2. Canonical S2S HMAC over "<ts>.<METHOD>.<path>.<raw_body>"
        if has_hmac_headers:
            if not ts_header or not sig_header:
                await _send_unauthorized("Both X-Polo-S2S-Timestamp and X-Polo-S2S-Signature are required.")
                return
            try:
                ts_int = int(ts_header)
            except ValueError:
                await _send_unauthorized("Invalid X-Polo-S2S-Timestamp header.")
                return
            if abs(int(time.time()) - ts_int) > S2S_MAX_CLOCK_SKEW_SECONDS:
                await _send_unauthorized("S2S request timestamp outside allowed +/-300s window.")
                return

            raw_body = await _read_body_bounded()
            if raw_body is None:
                return

            method = str(scope.get("method", "GET")).upper()
            ok, err = verify_s2s_signature(secret, ts_header, sig_header, method, path, raw_body)
            if not ok:
                await _send_unauthorized(err or "Invalid S2S HMAC signature.")
                return

            await _forward_with_body_checks(raw_body)
            return

        await _send_unauthorized("Invalid S2S Authorization Bearer token.")


# ─── HTTP Request / Response Schemas ────────────────────────────────────────


class DocumentExtractRequest(BaseModel):
    filename: str
    content_base64: str | None = None
    plain_text: str | None = None
    content_type: str = "application/octet-stream"
    nda_tier: str = "standard"
    allow_external_ocr: bool = False
    chunk: bool = True
    max_chars: int = Field(default=DEFAULT_MAX_CHARS, ge=100, le=20000)
    overlap_chars: int = Field(default=DEFAULT_OVERLAP_CHARS, ge=0, le=5000)


class RateCardExtractRequest(BaseModel):
    filename: str = "msa.txt"
    content_base64: str | None = None
    plain_text: str | None = None
    pages: list[ExtractedPage] | None = None
    content_type: str = "text/plain"
    nda_tier: str = "standard"
    default_currency: str = "EUR"
    allow_external_ocr: bool = False


class EmbedRequest(BaseModel):
    org_id: str
    texts: list[str] = Field(min_length=1)
    input_type: Literal["search_document", "search_query"] = "search_document"
    nda_tier: str = "standard"


class EmbedResponse(BaseModel):
    org_id: str
    model: str = COHERE_EMBED_MODEL
    count: int
    deduplicated_count: int
    items: list[EmbeddingItem]


class ReferenceSearchRequest(BaseModel):
    org_id: str
    query: str = Field(min_length=1)
    tags: list[str] = Field(default_factory=list)
    statuses: list[str] | None = None
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=50)
    candidates: list[ReferenceRecord] | None = None


class ReferenceSearchResponse(BaseModel):
    org_id: str
    query: str
    total_hits: int
    hits: list[ReferenceSearchHit]


class MemoryBankBootstrapRequest(BaseModel):
    org_id: str
    company_name: str | None = None


class MemoryRetainRequest(BaseModel):
    org_id: str
    content: str
    document_id: str | None = None
    context: str = ""
    tags: list[str] | None = None
    account_id: str | None = None
    opportunity_id: str | None = None
    user_id: str | None = None
    workspace_id: str | None = None
    module: str | None = None
    metadata: dict[str, Any] | None = None
    timestamp: str | None = None
    nda_tier: str = "standard"
    ai_opt_out: bool = False
    async_mode: bool = False


class MemoryRecallRequest(BaseModel):
    org_id: str
    query: str
    tags: list[str] | None = None
    tags_match: Literal["any", "all", "any_strict", "all_strict", "exact"] = "any_strict"
    max_tokens: int | None = Field(default=None, ge=1)
    budget: Literal["low", "mid", "high"] = "mid"
    types: list[str] | None = None
    nda_tier: str = "standard"
    ai_opt_out: bool = False


class MemoryReflectRequest(BaseModel):
    org_id: str
    query: str
    approval_confirmed: bool = False
    serum_environment: str | None = None
    agent_id: str = MEMORY_REFLECT_AGENT_ID
    tags: list[str] | None = None
    tags_match: Literal["any", "all", "any_strict", "all_strict", "exact"] = "any_strict"
    budget: Literal["low", "mid", "high"] = "low"
    max_tokens: int = Field(default=4096, ge=1)
    response_schema: dict[str, Any] | None = None
    nda_tier: str = "standard"
    ai_opt_out: bool = False


class MemoryMentalModelCreateRequest(BaseModel):
    org_id: str
    model_id: str
    name: str
    source_query: str
    tags: list[str] | None = None
    refresh_after_consolidation: bool = True
    max_tokens: int = Field(default=2048, ge=256, le=8192)
    nda_tier: str = "standard"
    ai_opt_out: bool = False


class MemoryGdprEraseRequest(BaseModel):
    org_id: str
    document_ids: list[str] | None = None
    clear_bank: bool = False


# ─── Service Container ──────────────────────────────────────────────────────


@dataclass
class ServiceContainer:
    settings: Settings
    metrics: MetricsRegistry
    serum_client: SerumPolicyClient
    memory_client: HindsightMemoryClient
    llm_router: LlmRouter
    embedding_service: EmbeddingService
    reference_searcher: HybridReferenceSearcher
    rfp_engine: RfpPipelineEngine
    ml_service: PredictiveScoringService
    call_service: CallIntelligenceService
    assistant_service: AiAssistantService
    crew_runner: CrewRunner
    competitor_service: CompetitorResearchService
    http_client: httpx.AsyncClient | None = None


def build_services(
    settings: Settings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ServiceContainer:
    cfg = settings or get_settings()
    metrics = MetricsRegistry()
    serum_client = SerumPolicyClient(
        default_environment=cfg.serum_config_environment,
        max_entries=cfg.serum_policy_cache_max_entries,
    )
    memory_client = HindsightMemoryClient(
        settings=cfg,
        http_client=http_client,
        serum_client=serum_client,
    )
    llm_router = LlmRouter(settings=cfg, http_client=http_client)
    embedding_service = EmbeddingService(settings=cfg, http_client=http_client)
    reference_searcher = HybridReferenceSearcher(embedding_service=embedding_service)
    rfp_engine = RfpPipelineEngine(
        llm_router=llm_router,
        embedding_service=embedding_service,
        reference_searcher=reference_searcher,
        serum_client=serum_client,
        settings=cfg,
        http_client=http_client,
        memory_client=memory_client,
    )
    ml_service = PredictiveScoringService()
    deepgram_client = DeepgramClient(settings=cfg, http_client=http_client)
    call_service = CallIntelligenceService(
        llm_router=llm_router,
        serum_client=serum_client,
        deepgram_client=deepgram_client,
        memory_client=memory_client,
    )
    assistant_service = AiAssistantService(
        llm_router=llm_router,
        memory_client=memory_client,
    )
    crew_runner = CrewRunner(llm_router=llm_router, serum_client=serum_client)
    competitor_service = CompetitorResearchService(
        llm_router=llm_router,
        settings=cfg,
        http_client=http_client,
    )
    return ServiceContainer(
        settings=cfg,
        metrics=metrics,
        serum_client=serum_client,
        memory_client=memory_client,
        llm_router=llm_router,
        embedding_service=embedding_service,
        reference_searcher=reference_searcher,
        rfp_engine=rfp_engine,
        ml_service=ml_service,
        call_service=call_service,
        assistant_service=assistant_service,
        crew_runner=crew_runner,
        competitor_service=competitor_service,
        http_client=http_client,
    )


def create_app(
    settings: Settings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create configured polo-ai FastAPI application."""
    cfg = settings or get_settings()
    cfg.validate_production_secrets()
    services = build_services(settings=cfg, http_client=http_client)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield

    app = FastAPI(
        title="Polo AI Service",
        version=cfg.service_version,
        description=(
            "Polo PreSales Python 3.12 AI, Sandboxed OCR, Cohere Embeddings, "
            "10-Stage RFP Automation, SERUM Crews & Predictive ML Service"
        ),
        lifespan=lifespan,
    )
    app.state.services = services
    app.add_middleware(S2SAuthMiddleware, settings=cfg)

    # ─── Exception Handlers ─────────────────────────────────────────────────

    @app.exception_handler(NdaTierDViolationError)
    async def _handle_nda_tier_d(_req: Request, exc: NdaTierDViolationError) -> JSONResponse:
        services.metrics.inc("polo_ai_nda_tier_d_blocks_total")
        return JSONResponse(
            status_code=403,
            content={
                "error": "nda_tier_d_blocked",
                "nda_tier": exc.nda_tier,
                "context": exc.context,
                "detail": str(exc),
            },
        )

    @app.exception_handler(SerumPolicyDeniedError)
    async def _handle_serum_denied(_req: Request, exc: SerumPolicyDeniedError) -> JSONResponse:
        services.metrics.inc("polo_ai_serum_denials_total")
        return JSONResponse(
            status_code=403,
            content={
                "error": "serum_policy_denied",
                "status": exc.decision.status,
                "detail": exc.decision.reason,
                "decision": exc.decision.model_dump(),
            },
        )

    @app.exception_handler(PiiGateUnavailableError)
    async def _handle_pii_unavailable(_req: Request, exc: PiiGateUnavailableError) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"error": "pii_gate_unavailable", "detail": str(exc)},
        )

    @app.exception_handler(SsrfViolationError)
    async def _handle_ssrf(_req: Request, exc: SsrfViolationError) -> JSONResponse:
        services.metrics.inc("polo_ai_ssrf_blocks_total")
        return JSONResponse(
            status_code=400,
            content={"error": "ssrf_blocked", "detail": str(exc)},
        )

    @app.exception_handler(DocumentExtractionError)
    async def _handle_extraction_error(_req: Request, exc: DocumentExtractionError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": "document_extraction_error", "detail": str(exc)},
        )

    @app.exception_handler(LookupError)
    async def _handle_lookup(_req: Request, exc: LookupError) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"error": "not_found", "detail": str(exc)},
        )

    @app.exception_handler(MemoryPolicyViolationError)
    async def _handle_memory_policy_violation(_req: Request, exc: MemoryPolicyViolationError) -> JSONResponse:
        services.metrics.inc("polo_ai_memory_policy_blocks_total")
        return JSONResponse(
            status_code=403,
            content={
                "error": "memory_policy_blocked",
                "reason": exc.reason,
                "nda_tier": exc.nda_tier,
                "ai_opt_out": exc.ai_opt_out,
                "detail": str(exc),
            },
        )

    @app.exception_handler(HindsightApiError)
    async def _handle_hindsight_api_error(_req: Request, exc: HindsightApiError) -> JSONResponse:
        mapped = 404 if exc.status_code == 404 else (400 if exc.status_code in (400, 422) else 502)
        return JSONResponse(
            status_code=mapped,
            content={
                "error": "hindsight_api_error",
                "upstream_status": exc.status_code,
                "detail": str(exc),
            },
        )

    @app.exception_handler(TierCSovereigntyError)
    async def _handle_tier_c(_req: Request, exc: TierCSovereigntyError) -> JSONResponse:
        services.metrics.inc("polo_ai_tier_c_blocks_total")
        return JSONResponse(
            status_code=403,
            content={"error": "tier_c_sovereignty_violation", "detail": str(exc)},
        )

    @app.exception_handler(AirgapEgressViolationError)
    async def _handle_airgap(_req: Request, exc: AirgapEgressViolationError) -> JSONResponse:
        services.metrics.inc("polo_ai_airgap_blocks_total")
        return JSONResponse(
            status_code=403,
            content={"error": "airgap_egress_blocked", "detail": str(exc)},
        )

    @app.exception_handler(TenantPinningError)
    async def _handle_tenant_pin(_req: Request, exc: TenantPinningError) -> JSONResponse:
        services.metrics.inc("polo_ai_tenant_pin_blocks_total")
        return JSONResponse(
            status_code=403,
            content={"error": "tenant_header_body_mismatch", "detail": str(exc)},
        )

    @app.exception_handler(DailyCostCapExceededError)
    async def _handle_cost_cap(_req: Request, exc: DailyCostCapExceededError) -> JSONResponse:
        services.metrics.inc("polo_ai_cost_cap_blocks_total")
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": "3600"},
            content={"error": "daily_cost_cap_exceeded", "detail": str(exc)},
        )

    @app.exception_handler(ValueError)
    async def _handle_value_error(_req: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": "validation_error", "detail": str(exc)},
        )

    # ─── Health & Metrics ───────────────────────────────────────────────────

    @app.get("/livez")
    async def livez() -> dict[str, str]:
        return {
            "status": "alive",
            "service": cfg.service_name,
            "version": cfg.service_version,
        }

    @app.get("/health")
    @app.get("/healthz")
    async def health() -> dict[str, object]:
        return {
            "status": "ok",
            "service": cfg.service_name,
            "version": cfg.service_version,
            "environment": cfg.environment,
            "deployment_mode": cfg.deployment_mode.value,
            "serum_environment": cfg.serum_config_environment,
            "polo_engine_url": cfg.polo_engine_url,
            "hindsight_enabled": cfg.hindsight_enabled,
            "uptime_seconds": services.metrics.uptime_seconds(),
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics(authorization: str | None = Header(default=None)) -> PlainTextResponse:
        token = cfg.metrics_bearer_token
        if cfg.environment.lower() == "production" and not token:
            raise HTTPException(status_code=404, detail="Metrics endpoint disabled.")
        if token:
            expected = f"Bearer {token}"
            if not authorization or not hmac.compare_digest(authorization, expected):
                raise HTTPException(status_code=401, detail="Invalid metrics bearer token.")
        return PlainTextResponse(
            content=services.metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    # ─── Document Extraction & MSA Rate-Card Parsing ────────────────────────

    @app.post("/v1/documents/extract", response_model=ExtractionResult)
    async def documents_extract(body: DocumentExtractRequest) -> ExtractionResult:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "documents_extract"})
        return await extract_document(
            filename=body.filename,
            content_base64=body.content_base64,
            plain_text=body.plain_text,
            content_type=body.content_type,
            nda_tier=body.nda_tier,
            allow_external_ocr=body.allow_external_ocr,
            chunk=body.chunk,
            max_chars=body.max_chars,
            overlap_chars=body.overlap_chars,
            settings=cfg,
            http_client=services.http_client,
        )

    @app.post("/v1/contracts/extract-rate-card", response_model=MsaContractExtraction)
    async def contracts_extract_rate_card(body: RateCardExtractRequest) -> MsaContractExtraction:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "contracts_extract_rate_card"})
        if body.pages is not None:
            pages = body.pages
        else:
            extracted = await extract_document(
                filename=body.filename,
                content_base64=body.content_base64,
                plain_text=body.plain_text,
                content_type=body.content_type,
                nda_tier=body.nda_tier,
                allow_external_ocr=body.allow_external_ocr,
                chunk=False,
                settings=cfg,
                http_client=services.http_client,
            )
            pages = extracted.pages
        return parse_msa_rate_card_pages(
            pages,
            nda_tier=body.nda_tier,
            default_currency=body.default_currency,
        )

    # ─── Embeddings & Hybrid Spotlight Reference Search ─────────────────────

    @app.post("/v1/embeddings/embed", response_model=EmbedResponse)
    async def embeddings_embed(body: EmbedRequest) -> EmbedResponse:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "embeddings_embed"})
        items = await services.embedding_service.embed_texts(
            org_id=body.org_id,
            texts=body.texts,
            input_type=body.input_type,
            nda_tier=body.nda_tier,
        )
        dedup_count = sum(1 for item in items if item.deduplicated)
        return EmbedResponse(
            org_id=body.org_id,
            model=COHERE_EMBED_MODEL,
            count=len(items),
            deduplicated_count=dedup_count,
            items=items,
        )

    @app.post("/v1/references/search", response_model=ReferenceSearchResponse)
    async def references_search(body: ReferenceSearchRequest) -> ReferenceSearchResponse:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "references_search"})
        hits = await services.reference_searcher.search(
            org_id=body.org_id,
            query=body.query,
            tags=body.tags,
            statuses=body.statuses,
            top_k=body.top_k,
            candidates=body.candidates,
        )
        return ReferenceSearchResponse(
            org_id=body.org_id,
            query=body.query,
            total_hits=len(hits),
            hits=hits,
        )

    # ─── 10-Stage RFP Automation Engine & Propose-Only BidFact ──────────────

    @app.post("/v1/rfp/run", response_model=RfpOrchestrationState)
    async def rfp_run(body: RfpRunRequest) -> RfpOrchestrationState:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "rfp_run"})
        return await services.rfp_engine.run_pipeline(body)

    @app.get("/v1/rfp/{orchestration_id}/status", response_model=None)
    async def rfp_status(
        orchestration_id: str,
        request: Request,
        stream: bool = Query(default=False),
    ) -> RfpOrchestrationState | StreamingResponse:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "rfp_status"})
        header_org = (request.headers.get("X-Polo-Company-Id") or "").strip()
        if not header_org:
            raise TenantPinningError("<missing>", "<required>")
        state = services.rfp_engine.get_run(orchestration_id)
        if state is None:
            raise LookupError(f"RFP orchestration '{orchestration_id}' not found.")
        if state.org_id and header_org != state.org_id:
            raise TenantPinningError(header_org, state.org_id)

        accept = request.headers.get("accept", "")
        if stream or "text/event-stream" in accept.lower():
            async def _sse_gen() -> AsyncIterator[str]:
                for ev in state.sse_events:
                    yield ev.to_sse_wire()

            return StreamingResponse(_sse_gen(), media_type="text/event-stream")
        return state

    @app.post("/v1/rfp/compliance-propose", response_model=ComplianceProposeOutcome)
    async def rfp_compliance_propose(body: ComplianceProposeRequest) -> ComplianceProposeOutcome:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "rfp_compliance_propose"})
        return await services.rfp_engine.propose_compliance_fact(body)

    # ─── Predictive ML Training & Inference ─────────────────────────────────

    @app.post("/v1/ml/train", response_model=TrainedModelMetadata)
    async def ml_train(body: TrainModelRequest) -> TrainedModelMetadata:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "ml_train"})
        return services.ml_service.train_model(body)

    @app.post("/v1/ml/predict", response_model=PredictResponse)
    async def ml_predict(body: PredictRequest) -> PredictResponse:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "ml_predict"})
        return services.ml_service.predict(body)

    # ─── AI Assistant (All 6 Canonical Actions + Chat w/ SSE) ───────────────

    async def _run_ai_assistant_action(
        action: str,
        body: AssistantRequest,
    ) -> AssistantResponse | StreamingResponse:
        if action not in ASSISTANT_SYSTEM_PROMPTS:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown AI Assistant action '{action}'. Valid actions: {sorted(ASSISTANT_SYSTEM_PROMPTS)}.",
            )
        typed_action: AssistantAction = action  # type: ignore[assignment]
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": f"assistant_{action}"})
        if body.stream:
            return StreamingResponse(
                services.assistant_service.stream_sse(typed_action, body),
                media_type="text/event-stream",
            )
        return await services.assistant_service.execute(typed_action, body)

    @app.post("/v1/ai-assistant/chat", response_model=None)
    async def ai_assistant_chat(
        body: AssistantRequest,
    ) -> AssistantResponse | StreamingResponse:
        return await _run_ai_assistant_action("chat", body)

    @app.post("/v1/ai-assistant/{action}", response_model=None)
    async def ai_assistant(
        action: str,
        body: AssistantRequest,
    ) -> AssistantResponse | StreamingResponse:
        return await _run_ai_assistant_action(action, body)

    # ─── Multi-Agent Crew Runner ────────────────────────────────────────────

    @app.post("/v1/crews/run", response_model=CrewRunResult)
    async def crews_run(body: CrewRunRequest) -> CrewRunResult:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "crews_run"})
        return await services.crew_runner.run_crew(body)

    # ─── Call Intelligence (Deepgram Nova-3 + SERUM LLM Router) ─────────────

    @app.post("/v1/calls/analyze", response_model=CallAnalysisResult)
    async def calls_analyze(body: CallAnalyzeRequest) -> CallAnalysisResult:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "calls_analyze"})
        return await services.call_service.analyze_call(body)

    # ─── SSRF-Safe Competitor Research (Cite-or-Omit URL Guard) ─────────────

    @app.post("/v1/competitors/research", response_model=CompetitorResearchResult)
    async def competitors_research(body: CompetitorResearchRequest) -> CompetitorResearchResult:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "competitors_research"})
        return await services.competitor_service.research(body)

    # ─── Hindsight Per-Tenant AI Agent Memory & Learning Engine ─────────────

    @app.post("/v1/memory/banks/bootstrap")
    async def memory_bootstrap_bank(body: MemoryBankBootstrapRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_bootstrap_bank"})
        return await services.memory_client.bootstrap_tenant_bank(
            org_id=body.org_id,
            company_name=body.company_name,
        )

    @app.post("/v1/memory/retain")
    async def memory_retain(body: MemoryRetainRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_retain"})
        assert_memory_allowed(body.nda_tier, body.ai_opt_out)
        derived_tags = build_polo_tags(
            account_id=body.account_id,
            opportunity_id=body.opportunity_id,
            user_id=body.user_id,
            workspace_id=body.workspace_id,
            module=body.module,
        )
        merged_tags: list[str] | None = None
        if body.tags is not None or derived_tags:
            combined: list[str] = []
            for t in [*(body.tags or []), *derived_tags]:
                if t not in combined:
                    combined.append(t)
            merged_tags = combined
        return await services.memory_client.retain(
            org_id=body.org_id,
            content=body.content,
            document_id=body.document_id,
            context=body.context,
            tags=merged_tags,
            metadata=body.metadata,
            timestamp=body.timestamp,
            nda_tier=body.nda_tier,
            ai_opt_out=body.ai_opt_out,
            async_mode=body.async_mode,
        )

    @app.post("/v1/memory/recall")
    async def memory_recall(body: MemoryRecallRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_recall"})
        return await services.memory_client.recall(
            org_id=body.org_id,
            query=body.query,
            tags=body.tags,
            tags_match=body.tags_match,
            max_tokens=body.max_tokens,
            budget=body.budget,
            types=body.types,
            nda_tier=body.nda_tier,
            ai_opt_out=body.ai_opt_out,
        )

    @app.post("/v1/memory/reflect")
    async def memory_reflect(body: MemoryReflectRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_reflect"})
        return await services.memory_client.reflect(
            org_id=body.org_id,
            query=body.query,
            approval_confirmed=body.approval_confirmed,
            serum_environment=body.serum_environment,
            agent_id=body.agent_id,
            tags=body.tags,
            tags_match=body.tags_match,
            budget=body.budget,
            max_tokens=body.max_tokens,
            response_schema=body.response_schema,
            nda_tier=body.nda_tier,
            ai_opt_out=body.ai_opt_out,
        )

    @app.post("/v1/memory/mental-models")
    async def memory_create_mental_model(body: MemoryMentalModelCreateRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_create_mental_model"})
        return await services.memory_client.create_mental_model(
            org_id=body.org_id,
            model_id=body.model_id,
            name=body.name,
            source_query=body.source_query,
            tags=body.tags,
            refresh_after_consolidation=body.refresh_after_consolidation,
            max_tokens=body.max_tokens,
            nda_tier=body.nda_tier,
            ai_opt_out=body.ai_opt_out,
        )

    @app.get("/v1/memory/mental-models/{org_id}/{model_id}")
    async def memory_get_mental_model(
        org_id: str,
        model_id: str,
        request: Request,
        nda_tier: str = Query(default="standard"),
        ai_opt_out: bool = Query(default=False),
    ) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_get_mental_model"})
        header_org = (request.headers.get("X-Polo-Company-Id") or "").strip()
        if header_org and header_org != org_id:
            raise TenantPinningError(header_org, org_id)
        return await services.memory_client.get_mental_model(
            org_id=org_id,
            model_id=model_id,
            nda_tier=nda_tier,
            ai_opt_out=ai_opt_out,
        )

    @app.post("/v1/memory/gdpr/erase")
    async def memory_gdpr_erase(body: MemoryGdprEraseRequest) -> dict[str, Any]:
        services.metrics.inc("polo_ai_requests_total", labels={"endpoint": "memory_gdpr_erase"})
        return await services.memory_client.gdpr_erase(
            org_id=body.org_id,
            document_ids=body.document_ids,
            clear_bank=body.clear_bank,
        )

    return app


app = create_app()
