"""Tests for sandboxed PDF/text/CSV/JSON extraction, Tier-D gate, and MSA Rate-Card parser."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.extractor import (
    DocumentExtractionError,
    extract_document,
    parse_msa_rate_card_pages,
)
from app.security import NdaTierDViolationError
from tests.conftest import build_real_pdf_bytes


@pytest.mark.asyncio
async def test_extract_real_multipage_pdf_and_chunk_page_ranges() -> None:
    pdf_bytes = build_real_pdf_bytes(
        [
            "Master Services Agreement 2026\nClient: Acme Banking Group\nVendor: Polo Consulting SAS\n"
            "Effective Date: 2026-01-15\nExpiration Date: 2028-12-31\nPayment Terms: Net 45 days\n"
            "Global Rebate: 3.5%\nGoverning Law: France\nCountries: FR, DE, BE",
            "Schedule B - Rate Card\n"
            "Senior Cloud Architect | 1,250.00 EUR / day\n"
            "Principal Data Engineer | 1,450 EUR / day\n"
            "Junior DevOps Consultant: 680 EUR / jour",
        ]
    )

    result = await extract_document(
        filename="acme_msa_2026.pdf",
        raw_bytes=pdf_bytes,
        content_type="application/pdf",
        nda_tier="tier_b_confidential",
        chunk=True,
        max_chars=260,
        overlap_chars=40,
        settings=Settings(polo_engine_url=""),
    )

    assert result.page_count == 2
    assert result.ai_safe is True
    assert len(result.sha256) == 64
    assert "Acme Banking Group" in result.pages[0].text
    assert "Senior Cloud Architect" in result.pages[1].text
    assert len(result.chunks) >= 2
    assert result.chunks[0].page_start == 1
    assert result.chunks[-1].page_end == 2

    # Parse MSA fields and rate card with exact source page citations!
    msa = parse_msa_rate_card_pages(result.pages, nda_tier=result.nda_tier)
    assert msa.client_name == "Acme Banking Group"
    assert msa.vendor_name == "Polo Consulting SAS"
    assert msa.effective_date == "2026-01-15"
    assert msa.expiration_date == "2028-12-31"
    assert msa.payment_terms_days == 45
    assert msa.global_rebate_bps == 350
    assert "FR" in msa.countries and "DE" in msa.countries
    assert msa.currency == "EUR"
    assert len(msa.rate_card_lines) == 3

    by_role = {line.role: line for line in msa.rate_card_lines}
    assert by_role["Senior Cloud Architect"].rate == 1250.0
    assert by_role["Senior Cloud Architect"].rate_micros == 1_250_000_000
    assert by_role["Senior Cloud Architect"].unit == "day"
    assert by_role["Senior Cloud Architect"].currency == "EUR"
    assert by_role["Senior Cloud Architect"].source_page == 2
    assert by_role["Junior DevOps Consultant"].unit == "day"
    assert by_role["Junior DevOps Consultant"].seniority == "Junior"


@pytest.mark.asyncio
async def test_extract_csv_markdown_json_and_limits() -> None:
    csv_res = await extract_document(
        filename="rates.csv",
        plain_text="Role,Currency,Rate,Unit\nLead Architect,USD,210,hour\n",
        content_type="text/csv",
        settings=Settings(polo_engine_url=""),
    )
    assert csv_res.page_count == 1
    assert "Lead Architect | USD | 210 | hour" in csv_res.full_text
    msa = parse_msa_rate_card_pages(csv_res.pages)
    assert len(msa.rate_card_lines) == 1
    assert msa.rate_card_lines[0].currency == "USD"
    assert msa.rate_card_lines[0].rate == 210.0
    assert msa.rate_card_lines[0].unit == "hour"

    json_res = await extract_document(
        filename="spec.json",
        plain_text='{"requirement": "EU residency"}',
        content_type="application/json",
        settings=Settings(polo_engine_url=""),
    )
    assert '"requirement": "EU residency"' in json_res.full_text

    # Tier-D blocks external OCR egress fail-closed
    with pytest.raises(NdaTierDViolationError):
        await extract_document(
            filename="secret.pdf",
            raw_bytes=build_real_pdf_bytes(["Restricted"]),
            nda_tier="tier_d_no_ai",
            allow_external_ocr=True,
            settings=Settings(polo_engine_url=""),
        )

    # Max file size cap enforcement
    with pytest.raises(DocumentExtractionError):
        await extract_document(
            filename="huge.txt",
            plain_text="x" * 2048,
            settings=Settings(polo_engine_url="", max_document_bytes=1024),
        )


def test_http_document_and_rate_card_endpoints(api_client: TestClient) -> None:
    pdf_b64 = base64.b64encode(
        build_real_pdf_bytes(
            [
                "Framework Agreement\nClient: Horizon Energy\nPayment Terms: Net 30 days",
                "Rate Card\nStaff Security Engineer | 1,100 EUR / day\n",
            ]
        )
    ).decode("ascii")

    ext_resp = api_client.post(
        "/v1/documents/extract",
        json={
            "filename": "horizon.pdf",
            "content_base64": pdf_b64,
            "content_type": "application/pdf",
            "nda_tier": "standard",
        },
    )
    assert ext_resp.status_code == 200
    data = ext_resp.json()
    assert data["page_count"] == 2
    assert len(data["chunks"]) >= 1

    rc_resp = api_client.post(
        "/v1/contracts/extract-rate-card",
        json={
            "filename": "horizon.pdf",
            "content_base64": pdf_b64,
            "content_type": "application/pdf",
        },
    )
    assert rc_resp.status_code == 200
    rc = rc_resp.json()
    assert rc["client_name"] == "Horizon Energy"
    assert rc["payment_terms_days"] == 30
    assert len(rc["rate_card_lines"]) == 1
    assert rc["rate_card_lines"][0]["source_page"] == 2
    assert rc["rate_card_lines"][0]["rate"] == 1100.0


@pytest.mark.asyncio
async def test_omniparse_ocr_fallback_on_scanned_pdf() -> None:
    import httpx
    import respx

    scanned_pdf = build_real_pdf_bytes(["   "])  # < 50 chars triggers OCR fallback
    omni_url = "http://omniparse.local:8005"

    with respx.mock() as mock_http:
        route = mock_http.post(f"{omni_url}/parse_document/pdf").mock(
            return_value=httpx.Response(
                200,
                json={
                    "text": "Scanned RFP Page 1: Supplier must maintain ISO 27001 certification.",
                    "pages": [
                        {
                            "page_number": 1,
                            "text": "Scanned RFP Page 1: Supplier must maintain ISO 27001 certification.",
                        }
                    ],
                },
            )
        )
        res = await extract_document(
            filename="scanned_rfp.pdf",
            raw_bytes=scanned_pdf,
            content_type="application/pdf",
            nda_tier="standard",
            allow_external_ocr=True,
            settings=Settings(polo_engine_url="", omniparse_base_url=omni_url),
        )
        assert route.call_count == 1
        assert res.ocr_used is True
        assert res.ocr_engine == "omniparse"
        assert "ISO 27001" in res.full_text

