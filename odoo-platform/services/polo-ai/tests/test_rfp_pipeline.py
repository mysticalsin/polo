"""Tests for 10-stage RFP Automation Engine, ADR-0003/ADR-0004 BidFact ledger, Gate 2 & SSE."""

from __future__ import annotations

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.config import Settings
from app.embeddings import EmbeddingService, HybridReferenceSearcher, ReferenceRecord
from app.llm_router import LlmRouter
from app.rfp_pipeline import (
    RFP_STAGES,
    BidFactCitation,
    ComplianceProposeRequest,
    ComplianceRowSnapshot,
    EvidenceObservation,
    RfpPipelineEngine,
    RfpRunRequest,
    RfpSourceChunk,
    claim_value_hash_local,
)
from app.security import SerumAgentPolicy, SerumPolicyClient, verify_s2s_signature
from tests.conftest import TEST_S2S_SECRET


def _make_engine(
    *,
    polo_engine_url: str = "",
    policy: SerumAgentPolicy | None = None,
) -> RfpPipelineEngine:
    cfg = Settings(
        polo_engine_url=polo_engine_url,
        polo_s2s_secret=TEST_S2S_SECRET,
        cohere_api_key="",
    )
    serum = SerumPolicyClient(default_environment="dev")
    if policy is not None:
        serum.publish_policy(policy)
    emb = EmbeddingService(settings=cfg)
    return RfpPipelineEngine(
        llm_router=LlmRouter(settings=cfg),
        embedding_service=emb,
        reference_searcher=HybridReferenceSearcher(embedding_service=emb),
        serum_client=serum,
        settings=cfg,
    )


@pytest.mark.asyncio
async def test_full_10_stage_rfp_pipeline_end_to_end_and_sse_trace(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    engine = _make_engine(policy=published_serum_policy)

    initial_rows = [
        ComplianceRowSnapshot(
            row_id="row-001",
            requirement_id="req-001",
            answer_draft=None,
            response_status=None,
            confidence_bps=None,
            assessment_status="PENDING",
            filled_by_human=False,
        )
    ]
    req = RfpRunRequest(
        org_id="org-acme",
        workspace_id="ws-rfp-99",
        proposal_title="Sovereign EU Cloud Bid",
        chunks=[
            RfpSourceChunk(
                chunk_id="chunk-p1",
                document_id="doc-rfp-1",
                text=(
                    "The supplier must provide ISO 27001 certified hosting exclusively inside EU/EEA data centers. "
                    "The platform shall maintain 99.9% contractual availability with 24/7 monitoring."
                ),
                page_start=1,
                page_end=1,
                nda_tier="tier_b_confidential",
            )
        ],
        references=[
            ReferenceRecord(
                reference_id="ref-eu-bank",
                org_id="org-acme",
                title="ISO 27001 EU Sovereign Cloud Hosting",
                summary="Delivered ISO 27001 EU/EEA cloud infrastructure with 99.95% uptime SLA.",
                tags=["iso27001", "eu-eea", "sla"],
                status="validated",
                delivered_at="2026-05-01",
            )
        ],
        compliance_rows=initial_rows,
        gate1_approval_confirmed=True,
        provider="mock",
    )

    state = await engine.run_pipeline(req)

    # All 10 stages completed in order and Gate 2 ready for human sign-off!
    assert state.status == "awaiting_approval"
    assert state.percent == 100
    assert state.stages_completed == list(RFP_STAGES)
    assert state.gate2_can_approve is True
    assert state.gate2_blockers == []

    # Propose-only BidFact verification (ADR-0003 & ADR-0004)
    assert len(state.bid_facts) >= 2
    for fact in state.bid_facts:
        assert fact.status == "PROPOSED"
        assert len(fact.evidence_kinds) >= 1
        assert "rfp.stated-in-document" in fact.evidence_kinds
        assert len(fact.value_hash) == 64
        assert fact.band in ("VERIFIED", "PROBABLE", "POSSIBLE")
        assert len(fact.citations) >= 1

    # Production compliance row MUST remain completely untouched!
    assert state.compliance_rows_snapshot[0].answer_draft is None
    assert state.compliance_rows_snapshot[0].response_status is None
    assert state.compliance_rows_snapshot[0].confidence_bps is None
    assert state.compliance_rows_snapshot[0].assessment_status == "PENDING"

    # SSE event trace verification
    assert len(state.sse_events) == 10
    assert [ev.stage for ev in state.sse_events] == list(RFP_STAGES)
    assert state.sse_events[-1].percent == 100
    assert state.sse_events[-1].status == "awaiting_approval"
    wire = state.sse_events[-1].to_sse_wire()
    assert wire.startswith("event: rfp_progress\ndata: ")
    assert wire.endswith("\n\n")


@pytest.mark.asyncio
async def test_rfp_pipeline_gate2_blocks_on_critical_legal_issue(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    engine = _make_engine(policy=published_serum_policy)

    state = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-acme",
            workspace_id="ws-rfp-legal",
            chunks=[
                RfpSourceChunk(
                    chunk_id="chunk-legal-p4",
                    document_id="doc-rfp-legal",
                    text=(
                        "Section 9.4: The vendor must accept unlimited liability for all indirect damages "
                        "and maintain ISO 27001 certification throughout the contract term."
                    ),
                    page_start=4,
                    page_end=4,
                )
            ],
            gate1_approval_confirmed=True,
            provider="mock",
        )
    )

    assert state.status == "blocked"
    assert state.gate2_can_approve is False
    assert len(state.gate2_blockers) >= 1
    assert state.gate2_blockers[0].severity == "critical"
    assert state.gate2_blockers[0].proposal_id == state.proposal_id
    assert state.sse_events[-1].stage == "awaiting_approval"
    assert state.sse_events[-1].status == "blocked"


@pytest.mark.asyncio
async def test_rfp_compliance_fill_denied_without_gate1_approval(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    engine = _make_engine(policy=published_serum_policy)

    state = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-acme",
            workspace_id="ws-unapproved",
            chunks=[
                RfpSourceChunk(
                    chunk_id="chunk-1",
                    document_id="doc-1",
                    text="The platform must provide ISO 27001 certified EU hosting.",
                    page_start=1,
                    page_end=1,
                )
            ],
            gate1_approval_confirmed=False,  # Gate 1 NOT confirmed -> SERUM MUST DENY!
            provider="mock",
        )
    )

    assert state.status == "denied"
    assert len(state.bid_facts) == 0
    assert state.error is not None and "Human approval confirmation" in state.error


@pytest.mark.asyncio
async def test_compliance_propose_calls_rust_engine_and_enforces_adr_0004_laws(
    published_serum_policy: SerumAgentPolicy,
) -> None:
    rust_url = "http://polo-engine.local:8090"
    engine = _make_engine(polo_engine_url=rust_url, policy=published_serum_policy)

    chunk_text = "Section 3.2: All customer workloads are hosted exclusively in EU/EEA regions with ISO 27001."
    claim = "We host workloads exclusively in EU/EEA regions under ISO 27001."

    # 1. Verify integration with Rust polo-engine /v1/evidence/score + /v1/evidence/normalize
    with respx.mock() as mock_http:
        score_route = mock_http.post(f"{rust_url}/v1/evidence/score").mock(
            return_value=httpx.Response(
                200,
                json={
                    "score": 0.96,
                    "confidence_bps": 9600,
                    "band": "VERIFIED",
                    "has_primary": True,
                    "rationale": "We answered this requirement in a prior submitted proposal and a certificate or attestation on file covers it",
                },
            )
        )
        norm_route = mock_http.post(f"{rust_url}/v1/evidence/normalize").mock(
            return_value=httpx.Response(
                200,
                json={
                    "normalized": "we host workloads exclusively in eu eea regions under iso 27001",
                    "value_hash": claim_value_hash_local(claim),
                },
            )
        )

        outcome = await engine.propose_compliance_fact(
            ComplianceProposeRequest(
                org_id="org-acme",
                subject_id="row-42",
                requirement_id="req-42",
                claim=claim,
                observations=[
                    EvidenceObservation(
                        kind="proposal.prior-submission",
                        detail="2025 EU Cloud bid",
                        source_chunk_id="c-1",
                    ),
                    EvidenceObservation(
                        kind="compliance.certificate-on-file",
                        detail="ISO 27001 cert #991",
                        source_url="polo://certs/iso27001",
                    ),
                ],
                citations=[
                    BidFactCitation(
                        source_chunk_id="c-1",
                        quote="hosted exclusively in EU/EEA regions with ISO 27001",
                        page_start=3,
                        page_end=3,
                    )
                ],
                source_chunks={"c-1": chunk_text},
                requirement_source_chunk_id="c-1",
                approval_confirmed=True,
            )
        )
        assert score_route.call_count == 1
        assert norm_route.call_count == 1
        for route, expected_path in (
            (score_route, "/v1/evidence/score"),
            (norm_route, "/v1/evidence/normalize"),
        ):
            sent = route.calls.last.request
            ok, err = verify_s2s_signature(
                TEST_S2S_SECRET,
                sent.headers.get("X-Polo-S2S-Timestamp"),
                sent.headers.get("X-Polo-S2S-Signature"),
                "POST",
                expected_path,
                sent.content,
            )
            assert ok is True, f"Invalid outbound S2S signature for {expected_path}: {err}"
        assert outcome.proposed is True
        assert outcome.row_mutated is False
        assert outcome.bid_fact is not None
        assert outcome.bid_fact.status == "PROPOSED"  # Even VERIFIED lands PROPOSED!
        assert outcome.bid_fact.band == "VERIFIED"
        assert outcome.bid_fact.scorer_source == "polo-engine"
        assert outcome.bid_fact.evidence_kinds == [
            "proposal.prior-submission",
            "compliance.certificate-on-file",
        ]

    # 2. Unverifiable fabricated quote MUST be rejected!
    local_engine = _make_engine(polo_engine_url="", policy=published_serum_policy)
    bad_quote = await local_engine.propose_compliance_fact(
        ComplianceProposeRequest(
            org_id="org-acme",
            subject_id="row-42",
            requirement_id="req-42",
            claim=claim,
            observations=[
                EvidenceObservation(kind="rfp.stated-in-document", detail="p.3", source_chunk_id="c-1")
            ],
            citations=[
                BidFactCitation(
                    source_chunk_id="c-1",
                    quote="This fabricated sentence does not appear anywhere in the chunk",
                )
            ],
            source_chunks={"c-1": chunk_text},
            requirement_source_chunk_id="c-1",
            approval_confirmed=True,
        )
    )
    assert bad_quote.proposed is False
    assert bad_quote.rejected_citations == 1

    # 3. Dismissed value_hash MUST block re-proposal forever (even with different casing/punctuation)!
    dismissed_hash = claim_value_hash_local("We host workloads exclusively in EU EEA regions under ISO 27001!")
    re_offered = await local_engine.propose_compliance_fact(
        ComplianceProposeRequest(
            org_id="org-acme",
            subject_id="row-42",
            requirement_id="req-42",
            claim=claim,
            observations=[
                EvidenceObservation(kind="rfp.stated-in-document", detail="p.3", source_chunk_id="c-1")
            ],
            requirement_source_chunk_id="c-1",
            dismissed_value_hashes=[dismissed_hash],
            approval_confirmed=True,
        )
    )
    assert re_offered.proposed is False
    assert "DISMISSED" in re_offered.reason

    # 4. Contradiction clamps 0.95 primary to 0.45 (POSSIBLE)
    contradicted = await local_engine.propose_compliance_fact(
        ComplianceProposeRequest(
            org_id="org-acme",
            subject_id="row-43",
            requirement_id="req-43",
            claim="EU-only hosting requested",
            observations=[
                EvidenceObservation(kind="rfp.stated-in-document", detail="RFP §3", source_chunk_id="c-1"),
                EvidenceObservation(kind="contradiction", detail="Amendment 2 allows US processing"),
            ],
            requirement_source_chunk_id="c-1",
            approval_confirmed=True,
        )
    )
    assert contradicted.proposed is True
    assert contradicted.bid_fact is not None
    assert contradicted.bid_fact.score == pytest.approx(0.45)
    assert contradicted.bid_fact.band == "POSSIBLE"

    # 5. Below-floor evidence (single similar-requirement-only = 0.20) is REFUSED!
    below_floor = await local_engine.propose_compliance_fact(
        ComplianceProposeRequest(
            org_id="org-acme",
            subject_id="row-44",
            requirement_id="req-44",
            claim="Similar past bid claim",
            observations=[
                EvidenceObservation(kind="similar-requirement-only", detail="related project")
            ],
            requirement_source_chunk_id="c-1",
            approval_confirmed=True,
        )
    )
    assert below_floor.proposed is False

    # 6. Missing source_chunk_id caps at UNAVAILABLE
    unavail = await local_engine.propose_compliance_fact(
        ComplianceProposeRequest(
            org_id="org-acme",
            subject_id="row-45",
            requirement_id="req-45",
            claim="Uncited requirement",
            observations=[EvidenceObservation(kind="rfp.stated-in-document", detail="no chunk")],
            requirement_source_chunk_id=None,
            approval_confirmed=True,
        )
    )
    assert unavail.proposed is False
    assert unavail.assessment_status == "UNAVAILABLE"


def test_rfp_http_run_and_sse_status_endpoint(api_client: TestClient) -> None:
    run_resp = api_client.post(
        "/v1/rfp/run",
        json={
            "org_id": "org-acme",
            "workspace_id": "ws-http-1",
            "proposal_title": "HTTP RFP Test",
            "chunks": [
                {
                    "chunk_id": "ch-1",
                    "document_id": "doc-1",
                    "text": "The vendor must deliver GDPR compliant encryption at rest and in transit.",
                    "page_start": 1,
                    "page_end": 1,
                }
            ],
            "gate1_approval_confirmed": True,
        },
    )
    assert run_resp.status_code == 200
    state = run_resp.json()
    orch_id = state["orchestration_id"]
    assert state["status"] == "awaiting_approval"

    # JSON status check (pinned to owning tenant X-Polo-Company-Id)
    st_json = api_client.get(
        f"/v1/rfp/{orch_id}/status",
        headers={"X-Polo-Company-Id": "org-acme"},
    )
    assert st_json.status_code == 200
    assert st_json.json()["orchestration_id"] == orch_id

    # Real SSE stream check (pinned to owning tenant)
    st_sse = api_client.get(
        f"/v1/rfp/{orch_id}/status?stream=true",
        headers={"X-Polo-Company-Id": "org-acme"},
    )
    assert st_sse.status_code == 200
    assert "text/event-stream" in st_sse.headers["content-type"]
    assert "event: rfp_progress" in st_sse.text
    assert '"stage":"awaiting_approval"' in st_sse.text

    # Direct HTTP /v1/rfp/compliance-propose endpoint check
    prop_resp = api_client.post(
        "/v1/rfp/compliance-propose",
        json={
            "org_id": "org-acme",
            "subject_id": "row-http-1",
            "requirement_id": "req-http-1",
            "claim": "We provide GDPR compliant encryption at rest and in transit.",
            "observations": [
                {
                    "kind": "rfp.stated-in-document",
                    "detail": "RFP page 1 security clause",
                    "source_chunk_id": "ch-1",
                }
            ],
            "citations": [
                {
                    "source_chunk_id": "ch-1",
                    "quote": "GDPR compliant encryption at rest and in transit",
                    "page_start": 1,
                    "page_end": 1,
                }
            ],
            "source_chunks": {
                "ch-1": "The vendor must deliver GDPR compliant encryption at rest and in transit."
            },
            "requirement_source_chunk_id": "ch-1",
            "approval_confirmed": True,
        },
    )
    assert prop_resp.status_code == 200
    prop_data = prop_resp.json()
    assert prop_data["proposed"] is True
    assert prop_data["row_mutated"] is False
    assert prop_data["bid_fact"]["status"] == "PROPOSED"
    assert prop_data["bid_fact"]["evidence_kinds"] == ["rfp.stated-in-document"]

    # NDA Tier-D chunk in RFP run fails closed with HTTP 403!
    tier_d_rfp = api_client.post(
        "/v1/rfp/run",
        json={
            "org_id": "org-acme",
            "workspace_id": "ws-tier-d",
            "chunks": [
                {
                    "chunk_id": "ch-classified",
                    "document_id": "doc-classified",
                    "text": "Defense annex restricted from AI processing.",
                    "nda_tier": "tier_d_no_ai",
                }
            ],
            "gate1_approval_confirmed": True,
        },
    )
    assert tier_d_rfp.status_code == 403
    assert tier_d_rfp.json()["error"] == "nda_tier_d_blocked"


@pytest.mark.asyncio
async def test_rfp_pipeline_odoo_approval_confirmed_and_gate1_gate2_alignment() -> None:
    # Use Odoo/Go underscore autonomy 'propose_only' to confirm end-to-end compatibility!
    odoo_policy = SerumAgentPolicy(
        org_id="org-odoo",
        environment="dev",
        enabled=True,
        human_approval_required=True,
        autonomy="propose_only",
        allowed_agent_ids=["rfp-compliance-proposer"],
        max_concurrent_runs=5,
        version=2,
    )
    engine = _make_engine(policy=odoo_policy)
    clean_chunk = RfpSourceChunk(
        chunk_id="ch-clean",
        document_id="doc-clean",
        text="The vendor must maintain ISO 27001 certification across all EU data centers.",
        page_start=1,
        page_end=1,
    )

    # 1. Omitting all approval flags MUST fail closed (denied by SERUM)!
    default_denied = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-odoo",
            workspace_id="ws-default-deny",
            chunks=[clean_chunk],
        )
    )
    assert default_denied.status == "denied"
    assert default_denied.approval_confirmed is False
    assert default_denied.gate1_approval_confirmed is False
    assert default_denied.gate2_approval_confirmed is False

    # 2. Odoo polo_rfp `approval_confirmed=True` authorizes Gate 1 compliance_fill cleanly!
    odoo_approved = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-odoo",
            workspace_id="ws-odoo-approved",
            chunks=[clean_chunk],
            approval_confirmed=True,
        )
    )
    assert odoo_approved.status == "awaiting_approval"
    assert odoo_approved.approval_confirmed is True
    assert odoo_approved.gate1_approval_confirmed is True
    assert odoo_approved.gate2_can_approve is True
    assert odoo_approved.gate2_approval_confirmed is False
    assert len(odoo_approved.bid_facts) >= 1

    # 3. Gate 1 + Gate 2 sign-off with 0 blockers records gate2_approval_confirmed=True
    both_gates = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-odoo",
            workspace_id="ws-both-gates",
            chunks=[clean_chunk],
            gate1_approval_confirmed=True,
            gate2_approval_confirmed=True,
        )
    )
    assert both_gates.status == "awaiting_approval"
    assert both_gates.gate1_approval_confirmed is True
    assert both_gates.gate2_can_approve is True
    assert both_gates.gate2_approval_confirmed is True

    # 4. Critical legal blocker forces gate2_can_approve=False and gate2_approval_confirmed=False
    blocked_gate2 = await engine.run_pipeline(
        RfpRunRequest(
            org_id="org-odoo",
            workspace_id="ws-blocked-gate2",
            chunks=[
                RfpSourceChunk(
                    chunk_id="ch-risk",
                    document_id="doc-risk",
                    text="The supplier must accept unlimited liability for all damages.",
                    page_start=2,
                    page_end=2,
                )
            ],
            approval_confirmed=True,
            gate2_approval_confirmed=True,
        )
    )
    assert blocked_gate2.status == "blocked"
    assert blocked_gate2.gate2_can_approve is False
    assert blocked_gate2.gate2_approval_confirmed is False
    assert len(blocked_gate2.gate2_blockers) >= 1

