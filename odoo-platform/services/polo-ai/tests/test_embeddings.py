"""Tests for Cohere 1024-dim embeddings, content-hash deduplication & hybrid reference search."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.config import Settings
from app.embeddings import (
    COHERE_EMBED_MODEL,
    EMBEDDING_DIM,
    EmbeddingService,
    HybridReferenceSearcher,
    ReferenceRecord,
)
from app.security import NdaTierDViolationError


@pytest.mark.asyncio
async def test_cohere_embed_1024_and_content_hash_deduplication() -> None:
    cfg = Settings(cohere_api_key="cohere-test-key")
    svc = EmbeddingService(settings=cfg)

    fake_vec_a = [0.1] * EMBEDDING_DIM
    fake_vec_b = [0.2] * EMBEDDING_DIM

    with respx.mock() as mock_http:
        route = mock_http.post("https://api.cohere.com/v2/embed").mock(
            return_value=httpx.Response(
                200,
                json={"embeddings": {"float": [fake_vec_a, fake_vec_b]}},
            )
        )

        first = await svc.embed_texts(
            org_id="org-acme",
            texts=["ISO 27001 EU cloud hosting", "SAP S/4HANA finance transformation"],
            input_type="search_document",
        )
        assert route.call_count == 1
        assert len(first) == 2
        assert all(item.dimensions == 1024 for item in first)
        assert all(item.model == COHERE_EMBED_MODEL for item in first)
        assert all(item.provider == "cohere" for item in first)
        assert all(item.deduplicated is False for item in first)

        # Second call with identical text (even extra whitespace) MUST skip Cohere API!
        second = await svc.embed_texts(
            org_id="org-acme",
            texts=["  ISO 27001   EU cloud hosting  "],
            input_type="search_document",
        )
        assert route.call_count == 1  # ZERO new HTTP calls!
        assert svc.cohere_api_calls == 1
        assert second[0].deduplicated is True
        assert second[0].vector == fake_vec_a

    # Tier-D NDA blocks Cohere API egress fail-closed!
    with pytest.raises(NdaTierDViolationError):
        await svc.embed_texts(
            org_id="org-acme",
            texts=["Top secret defense annex"],
            nda_tier="tier_d_no_ai",
        )


@pytest.mark.asyncio
async def test_hybrid_reference_search_ranks_best_match_and_isolates_tenants() -> None:
    svc = EmbeddingService(settings=Settings(cohere_api_key=""))
    searcher = HybridReferenceSearcher(embedding_service=svc)

    refs = [
        ReferenceRecord(
            reference_id="ref-sec-eu",
            org_id="org-acme",
            title="ISO 27001 Sovereign EU Cloud Platform for BNP",
            summary="Delivered zero-trust Kubernetes cluster in Frankfurt and Paris with GDPR compliance and 99.95% SLA.",
            client_sector="Banking",
            tags=["iso27001", "gdpr", "eu-cloud", "kubernetes"],
            status="validated",
            delivered_at="2026-06-01",
        ),
        ReferenceRecord(
            reference_id="ref-retail-pos",
            org_id="org-acme",
            title="Retail Point-of-Sale Store Rollout",
            summary="In-store barcode terminal hardware upgrade across 120 retail outlets.",
            client_sector="Retail",
            tags=["retail", "pos", "hardware"],
            status="validated",
            delivered_at="2023-01-01",
        ),
        ReferenceRecord(
            reference_id="ref-draft-only",
            org_id="org-acme",
            title="ISO 27001 Draft Unapproved Case Study",
            summary="Unvalidated draft case study on ISO 27001 sovereign cloud.",
            tags=["iso27001"],
            status="draft",
            delivered_at="2026-10-01",
        ),
    ]
    await searcher.upsert_references("org-acme", refs)

    # Another tenant's reference MUST NEVER leak into org-acme search!
    await searcher.upsert_references(
        "org-other",
        [
            ReferenceRecord(
                reference_id="ref-other-tenant",
                org_id="org-other",
                title="ISO 27001 Sovereign EU Cloud Platform Exact Match",
                summary="GDPR EU cloud ISO 27001 hosting.",
                tags=["iso27001", "gdpr"],
                status="validated",
                delivered_at="2026-11-01",
            )
        ],
    )

    hits = await searcher.search(
        org_id="org-acme",
        query="Must provide ISO 27001 certified GDPR sovereign EU cloud hosting with 99.9% SLA",
        tags=["iso27001", "gdpr"],
        statuses=["validated", "dispatched"],
        top_k=5,
    )

    assert len(hits) == 2
    assert hits[0].reference_id == "ref-sec-eu"
    assert hits[0].score > hits[1].score
    assert hits[0].cosine_score > 0.0
    assert hits[0].keyword_score > 0.0
    assert hits[0].tag_score > 0.0
    assert all(h.reference_id != "ref-other-tenant" for h in hits)
    assert all(h.reference_id != "ref-draft-only" for h in hits)
