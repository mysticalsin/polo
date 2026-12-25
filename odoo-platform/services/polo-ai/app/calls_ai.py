"""Deepgram Nova-3 Transcription + SERUM-Routed Call Analysis (pending AiInsight proposals only)."""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.hindsight_memory import HindsightMemoryClient, build_polo_tags
from app.llm_router import AiInvocationAudit, LlmRequest, LlmRouter, ProviderCredentials, ProviderName
from app.security import (
    SerumPolicyClient,
    SerumPolicyDecision,
    SerumPolicyDeniedError,
    assert_document_ai_safe,
    assert_provider_allowed_for_tier,
    is_document_ai_safe,
    validate_outbound_url,
    validate_public_url,
)

logger = logging.getLogger(__name__)


class TranscriptUtterance(BaseModel):
    speaker: str
    start_seconds: float = 0.0
    end_seconds: float = 0.0
    text: str


class DeepgramTranscriptionResult(BaseModel):
    transcript_text: str
    detected_language: str = "en"
    duration_seconds: float = 0.0
    utterances: list[TranscriptUtterance] = Field(default_factory=list)
    provider: Literal["deepgram-nova-3", "passthrough"] = "passthrough"


class DealSignal(BaseModel):
    signal_type: str
    summary: str
    recommended_action: str


class AiInsightProposal(BaseModel):
    """Human-gated AI Insight proposal — strictly `status='pending'` (never auto-applied!)."""

    insight_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    call_session_id: str
    opportunity_id: str | None = None
    insight_type: str
    summary: str
    recommended_action: str
    status: Literal["pending"] = "pending"


class CallAnalyzeRequest(BaseModel):
    org_id: str
    call_session_id: str
    account_id: str | None = None
    opportunity_id: str | None = None
    transcript_text: str | None = None
    audio_url: str | None = None
    language: str | None = None  # None -> detect_language=true (FR/EN/multilingual)
    multichannel: bool = False
    nda_tier: str = "standard"
    ai_opt_out: bool = False
    provider: ProviderName = "mock"
    credentials: ProviderCredentials | None = None
    approval_confirmed: bool = False
    serum_environment: str | None = None


class CallAnalysisResult(BaseModel):
    call_session_id: str
    org_id: str
    transcription: DeepgramTranscriptionResult
    key_points: list[str]
    objections: list[str]
    next_steps: list[str]
    sentiment: Literal["positive", "neutral", "negative", "mixed"]
    sentiment_score: float = Field(ge=-1.0, le=1.0)
    deal_signals: list[DealSignal]
    ai_insights: list[AiInsightProposal]
    invocation_audit: AiInvocationAudit
    memory_retained: bool = False
    status: Literal["ok", "UNAVAILABLE"] = "ok"


class DeepgramClient:
    """Deepgram Nova-3 /v1/listen client with PCI/numbers redaction and multilingual detection."""

    def __init__(
        self,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._http_client = http_client

    def build_listen_params(
        self,
        *,
        language: str | None = None,
        multichannel: bool = False,
    ) -> list[tuple[str, str]]:
        params: list[tuple[str, str]] = [
            ("model", "nova-3"),
            ("smart_format", "true"),
            ("diarize", "true"),
            ("utterances", "true"),
            ("redact", "pci"),
            ("redact", "numbers"),
        ]
        if multichannel:
            params.append(("multichannel", "true"))
        if language:
            params.append(("language", language))
        else:
            params.append(("detect_language", "true"))
        return params

    async def transcribe_url(
        self,
        *,
        audio_url: str,
        nda_tier: str = "standard",
        language: str | None = None,
        multichannel: bool = False,
        api_key_override: str | None = None,
    ) -> DeepgramTranscriptionResult:
        """Transcribe an audio URL via Deepgram Nova-3 (blocked for NDA Tier-C/D, air-gap & private URLs)."""
        url = f"{self.settings.deepgram_base_url.rstrip('/')}/v1/listen"
        assert_provider_allowed_for_tier(
            "deepgram",
            nda_tier,
            target_url=url,
            settings=self.settings,
            context="deepgram_transcription",
        )
        safe_url = validate_public_url(audio_url, allow_http=False, resolve_dns=False)
        validate_outbound_url(safe_url, settings=self.settings, allow_http=False, purpose="deepgram_audio_url")

        api_key = api_key_override if api_key_override is not None else self.settings.deepgram_api_key
        if not api_key:
            raise RuntimeError("DEEPGRAM_API_KEY is required for live audio URL transcription.")

        params = self.build_listen_params(language=language, multichannel=multichannel)
        headers = {
            "Authorization": f"Token {api_key}",
            "Content-Type": "application/json",
        }
        if self._http_client is not None:
            resp = await self._http_client.post(
                url, params=params, headers=headers, json={"url": safe_url}, timeout=60.0
            )
        else:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(url, params=params, headers=headers, json={"url": safe_url})
        resp.raise_for_status()
        payload = resp.json()

        results = payload.get("results", {})
        channels = results.get("channels", [])
        alt = channels[0].get("alternatives", [{}])[0] if channels else {}
        transcript = str(alt.get("transcript", "")).strip()
        detected_lang = str(
            channels[0].get("detected_language", language or "en") if channels else (language or "en")
        )
        duration = float(payload.get("metadata", {}).get("duration", 0.0))

        utterances = [
            TranscriptUtterance(
                speaker=f"speaker_{u.get('speaker', 0)}",
                start_seconds=float(u.get("start", 0.0)),
                end_seconds=float(u.get("end", 0.0)),
                text=str(u.get("transcript", "")).strip(),
            )
            for u in results.get("utterances", [])
            if isinstance(u, dict) and u.get("transcript")
        ]
        return DeepgramTranscriptionResult(
            transcript_text=transcript,
            detected_language=detected_lang,
            duration_seconds=duration,
            utterances=utterances,
            provider="deepgram-nova-3",
        )


class CallIntelligenceService:
    """Deepgram Nova-3 + SERUM-gated LLM router call analysis (fixes legacy Anthropic bypass!)."""

    def __init__(
        self,
        *,
        llm_router: LlmRouter,
        serum_client: SerumPolicyClient,
        deepgram_client: DeepgramClient | None = None,
        memory_client: HindsightMemoryClient | None = None,
    ) -> None:
        self.llm_router = llm_router
        self.serum_client = serum_client
        self.deepgram = deepgram_client or DeepgramClient()
        self.memory_client = memory_client or HindsightMemoryClient(
            settings=self.llm_router.settings,
            http_client=self.llm_router._http_client,
            serum_client=self.serum_client,
        )

    async def analyze_call(self, req: CallAnalyzeRequest) -> CallAnalysisResult:
        """Transcribe (if audio_url given) and analyze strictly via llm_router -> pending AiInsights."""
        # 1. Fail-closed NDA Tier-D check BEFORE Deepgram or LLM!
        assert_document_ai_safe(req.nda_tier, context="call_analysis", document_id=req.call_session_id)

        # 2. Fail-closed authoritative SERUM propose_only policy enforcement BEFORE Deepgram or any LLM!
        policy = self.serum_client.get_policy(req.org_id, req.serum_environment)
        if policy is None:
            env = req.serum_environment or self.serum_client.default_environment
            raise SerumPolicyDeniedError(
                SerumPolicyDecision(
                    allowed=False,
                    status="denied",
                    reason=(
                        "SERUM fail-closed block: no published SERUM Agents policy is configured "
                        "for call intelligence analysis."
                    ),
                    org_id=req.org_id,
                    environment=env,
                    agent_id="call-intelligence-analyzer",
                )
            )

        async with self.serum_client.guard_run(
            org_id=req.org_id,
            agent_id="call-intelligence-analyzer",
            approval_confirmed=req.approval_confirmed,
            environment=req.serum_environment,
            policy=policy,
            require_propose_only=True,
        ):
            # 3. Resolve transcript (either provided directly or transcribed via Deepgram Nova-3)
            if req.transcript_text and req.transcript_text.strip():
                transcription = DeepgramTranscriptionResult(
                    transcript_text=req.transcript_text.strip(),
                    detected_language=req.language or "en",
                    provider="passthrough",
                )
            elif req.audio_url:
                transcription = await self.deepgram.transcribe_url(
                    audio_url=req.audio_url,
                    nda_tier=req.nda_tier,
                    language=req.language,
                    multichannel=req.multichannel,
                )
            else:
                raise ValueError("Provide either transcript_text or audio_url.")

            # 4. Route STRICTLY through unified llm_router (fixes legacy direct Anthropic bypass!)
            llm_resp = await self.llm_router.complete(
                LlmRequest(
                    org_id=req.org_id,
                    action="call_analysis",
                    provider=req.provider,
                    credentials=req.credentials,
                    nda_tier=req.nda_tier,
                    system_instruction=(
                        "You are a Pre-Sales Call Intelligence Analyst. Extract ONLY factual observations "
                        "from the call transcript as JSON with keys: key_points (list[str]), "
                        "objections (list[str]), next_steps (list[str]), sentiment (positive|neutral|negative|mixed), "
                        "sentiment_score (-1..1), and deal_signals (list[{signal_type, summary, recommended_action}])."
                    ),
                    untrusted_documents=[
                        {
                            "id": req.call_session_id,
                            "source": "call_transcript",
                            "text": transcription.transcript_text,
                        }
                    ],
                )
            )

        if llm_resp.status != "ok":
            return CallAnalysisResult(
                call_session_id=req.call_session_id,
                org_id=req.org_id,
                transcription=transcription,
                key_points=[],
                objections=[],
                next_steps=[],
                sentiment="neutral",
                sentiment_score=0.0,
                deal_signals=[],
                ai_insights=[],
                invocation_audit=llm_resp.audit,
                status="UNAVAILABLE",
            )

        parsed: dict[str, Any] = {}
        try:
            parsed = json.loads(llm_resp.text)
        except json.JSONDecodeError:
            parsed = {
                "key_points": [llm_resp.text[:240]],
                "objections": [],
                "next_steps": [],
                "sentiment": "neutral",
                "sentiment_score": 0.0,
                "deal_signals": [],
            }

        key_points = [str(x) for x in parsed.get("key_points", []) if str(x).strip()]
        objections = [str(x) for x in parsed.get("objections", []) if str(x).strip()]
        next_steps = [str(x) for x in parsed.get("next_steps", []) if str(x).strip()]
        raw_sent = str(parsed.get("sentiment", "neutral")).lower()
        sentiment: Literal["positive", "neutral", "negative", "mixed"] = (
            raw_sent if raw_sent in ("positive", "neutral", "negative", "mixed") else "neutral"  # type: ignore[assignment]
        )
        sent_score = max(-1.0, min(1.0, float(parsed.get("sentiment_score", 0.0))))

        signals: list[DealSignal] = []
        for s in parsed.get("deal_signals", []):
            if isinstance(s, dict) and s.get("summary"):
                signals.append(
                    DealSignal(
                        signal_type=str(s.get("signal_type", "general")),
                        summary=str(s["summary"]),
                        recommended_action=str(s.get("recommended_action", "Review with account owner")),
                    )
                )

        # Every emitted AiInsight MUST default to status='pending' for human approval!
        insights = [
            AiInsightProposal(
                org_id=req.org_id,
                call_session_id=req.call_session_id,
                opportunity_id=req.opportunity_id,
                insight_type=sig.signal_type,
                summary=sig.summary,
                recommended_action=sig.recommended_action,
                status="pending",
            )
            for sig in signals
        ]
        if not insights and next_steps:
            insights.append(
                AiInsightProposal(
                    org_id=req.org_id,
                    call_session_id=req.call_session_id,
                    opportunity_id=req.opportunity_id,
                    insight_type="follow_up",
                    summary=next_steps[0],
                    recommended_action=next_steps[0],
                    status="pending",
                )
            )

        memory_retained = False
        if (
            self.memory_client.enabled
            and not req.ai_opt_out
            and is_document_ai_safe(req.nda_tier)
        ):
            summary_lines = [
                f"Call Session: {req.call_session_id} (sentiment={sentiment}, score={sent_score:.2f})",
            ]
            if key_points:
                summary_lines.append("Key Points:\n" + "\n".join(f"- {p}" for p in key_points))
            if objections:
                summary_lines.append("Objections:\n" + "\n".join(f"- {o}" for o in objections))
            if next_steps:
                summary_lines.append("Action Items / Next Steps:\n" + "\n".join(f"- {s}" for s in next_steps))
            if signals:
                summary_lines.append(
                    "Deal Signals:\n"
                    + "\n".join(f"- [{sig.signal_type}] {sig.summary} -> {sig.recommended_action}" for sig in signals)
                )
            call_tags = build_polo_tags(
                account_id=req.account_id,
                opportunity_id=req.opportunity_id,
                module="calls",
            )
            try:
                await self.memory_client.retain(
                    req.org_id,
                    "\n".join(summary_lines),
                    document_id=f"call:{req.call_session_id}",
                    context="SERUM-approved pre-sales call analysis summary and action items",
                    tags=call_tags,
                    metadata={
                        "call_session_id": req.call_session_id,
                        "module": "calls",
                        **({"opportunity_id": req.opportunity_id} if req.opportunity_id else {}),
                    },
                    nda_tier=req.nda_tier,
                    ai_opt_out=req.ai_opt_out,
                )
                memory_retained = True
            except Exception as exc:
                logger.warning(
                    "Hindsight retain skipped after call analysis (%s): %s",
                    req.call_session_id,
                    exc,
                )

        return CallAnalysisResult(
            call_session_id=req.call_session_id,
            org_id=req.org_id,
            transcription=transcription,
            key_points=key_points,
            objections=objections,
            next_steps=next_steps,
            sentiment=sentiment,
            sentiment_score=sent_score,
            deal_signals=signals,
            ai_insights=insights,
            invocation_audit=llm_resp.audit,
            memory_retained=memory_retained,
            status="ok",
        )
