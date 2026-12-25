"""Sandboxed Document Text Extraction (PDF/TXT/MD/CSV/JSON + OCR) & MSA Rate-Card Parser."""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field
from pypdf import PdfReader

from app.config import Settings, get_settings
from app.security import (
    assert_document_ai_safe,
    assert_provider_allowed_for_tier,
    is_document_ai_safe,
    is_document_external_ai_safe,
    post_polo_engine_json,
)

MIN_TEXT_CHARS_BEFORE_OCR = 50
DEFAULT_MAX_CHARS = 1800
DEFAULT_OVERLAP_CHARS = 200
MAX_EXTRACTED_BYTES = 20 * 1024 * 1024  # 20 MiB output cap


class DocumentExtractionError(ValueError):
    """Raised when document parsing fails validation, size cap, or timeout."""


class ExtractedPage(BaseModel):
    page_number: int = Field(ge=1)
    text: str
    char_count: int = Field(ge=0)


class DocumentChunk(BaseModel):
    chunk_index: int = Field(ge=0)
    text: str
    content_hash: str
    char_count: int
    page_start: int | None = None
    page_end: int | None = None


class ExtractionResult(BaseModel):
    filename: str
    content_type: str
    nda_tier: str
    ai_safe: bool
    page_count: int
    total_chars: int
    sha256: str
    ocr_used: bool = False
    ocr_engine: str | None = None
    pages: list[ExtractedPage]
    full_text: str
    chunks: list[DocumentChunk] = Field(default_factory=list)


class RateCardLine(BaseModel):
    role: str
    seniority: str | None = None
    rate: float
    rate_micros: int
    unit: str = "day"
    currency: str = "EUR"
    source_page: int = Field(ge=1)
    source_quote: str


class MsaContractExtraction(BaseModel):
    contract_title: str | None = None
    client_name: str | None = None
    vendor_name: str | None = None
    effective_date: str | None = None
    expiration_date: str | None = None
    currency: str = "EUR"
    payment_terms_days: int | None = None
    global_rebate_bps: int | None = None
    countries: list[str] = Field(default_factory=list)
    governing_law: str | None = None
    rate_card_lines: list[RateCardLine] = Field(default_factory=list)
    source_pages_scanned: int = 0
    nda_tier: str = "standard"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _infer_extension(filename: str, content_type: str | None) -> str:
    ext = Path(filename).suffix.lower()
    if ext:
        return ext
    ct = (content_type or "").lower()
    if "pdf" in ct:
        return ".pdf"
    if "csv" in ct:
        return ".csv"
    if "json" in ct:
        return ".json"
    if "markdown" in ct:
        return ".md"
    return ".txt"


def _extract_pdf_sync(raw_bytes: bytes) -> list[ExtractedPage]:
    reader = PdfReader(io.BytesIO(raw_bytes))
    pages: list[ExtractedPage] = []
    for idx, page in enumerate(reader.pages, start=1):
        text = (page.extract_text() or "").strip()
        pages.append(ExtractedPage(page_number=idx, text=text, char_count=len(text)))
    return pages


def _extract_text_based_sync(raw_bytes: bytes, ext: str) -> list[ExtractedPage]:
    decoded = raw_bytes.decode("utf-8", errors="replace")
    if ext == ".csv":
        reader = csv.reader(io.StringIO(decoded))
        lines = [" | ".join(cell.strip() for cell in row) for row in reader if any(c.strip() for c in row)]
        body = "\n".join(lines)
        return [ExtractedPage(page_number=1, text=body, char_count=len(body))]

    if ext == ".json":
        try:
            parsed = json.loads(decoded)
            body = json.dumps(parsed, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            body = decoded.strip()
        return [ExtractedPage(page_number=1, text=body, char_count=len(body))]

    # Split form-feed delimited text/markdown into 1-based pages when present.
    if "\x0c" in decoded:
        pages: list[ExtractedPage] = []
        for idx, segment in enumerate(decoded.split("\x0c"), start=1):
            clean = segment.strip()
            pages.append(ExtractedPage(page_number=idx, text=clean, char_count=len(clean)))
        return pages

    clean = decoded.strip()
    return [ExtractedPage(page_number=1, text=clean, char_count=len(clean))]


def _set_subprocess_memory_limit() -> None:
    """Apply 512 MiB RLIMIT_AS memory cap inside OCR subprocess on POSIX hosts."""
    try:
        import resource

        limit = 512 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, OSError, ValueError):
        pass


def _run_local_ocr_pdf_sync(raw_bytes: bytes, timeout_seconds: float) -> tuple[list[ExtractedPage], str] | None:
    """Attempt local sandboxed OCR via `ocrmypdf` if installed."""
    ocrmypdf_bin = shutil.which("ocrmypdf")
    if not ocrmypdf_bin:
        return None
    with tempfile.TemporaryDirectory(prefix="polo_ocr_") as tmpdir:
        in_path = os.path.join(tmpdir, "input.pdf")
        out_path = os.path.join(tmpdir, "output.pdf")
        with open(in_path, "wb") as f:
            f.write(raw_bytes)
        try:
            proc = subprocess.run(
                [ocrmypdf_bin, "--skip-text", "--quiet", in_path, out_path],
                check=False,
                capture_output=True,
                timeout=timeout_seconds,
                preexec_fn=_set_subprocess_memory_limit if os.name == "posix" else None,
            )
            if proc.returncode == 0 and os.path.exists(out_path):
                with open(out_path, "rb") as f:
                    ocr_bytes = f.read()
                return _extract_pdf_sync(ocr_bytes), "ocrmypdf"
        except (subprocess.TimeoutExpired, OSError):
            return None
    return None


async def _run_omniparse_ocr(
    raw_bytes: bytes,
    filename: str,
    settings: Settings,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[list[ExtractedPage], str] | None:
    """Call optional OmniParse sidecar when configured (strictly blocked for NDA Tier-D!)."""
    if not settings.omniparse_base_url:
        return None
    url = f"{settings.omniparse_base_url.rstrip('/')}/parse_document/pdf"
    headers: dict[str, str] = {}
    if settings.omniparse_api_key:
        headers["Authorization"] = f"Bearer {settings.omniparse_api_key}"
    files = {"file": (filename, raw_bytes, "application/pdf")}
    try:
        if http_client is not None:
            resp = await http_client.post(url, headers=headers, files=files, timeout=settings.extraction_timeout_seconds)
        else:
            async with httpx.AsyncClient(timeout=settings.extraction_timeout_seconds) as client:
                resp = await client.post(url, headers=headers, files=files)
        if resp.status_code != 200:
            return None
        data = resp.json()
        text = str(data.get("text", "")).strip()
        if not text:
            return None
        raw_pages = data.get("pages")
        if isinstance(raw_pages, list) and raw_pages:
            pages = [
                ExtractedPage(
                    page_number=int(p.get("page_number", idx)),
                    text=str(p.get("text", "")).strip(),
                    char_count=len(str(p.get("text", "")).strip()),
                )
                for idx, p in enumerate(raw_pages, start=1)
            ]
        else:
            pages = [ExtractedPage(page_number=1, text=text, char_count=len(text))]
        return pages, "omniparse"
    except (httpx.HTTPError, ValueError):
        return None


def chunk_pages_local(
    pages: list[ExtractedPage],
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
) -> list[DocumentChunk]:
    """Deterministic sliding-window page-aware chunker preserving page_start & page_end."""
    if max_chars <= 0:
        raise ValueError("max_chars must be > 0")
    if overlap_chars >= max_chars:
        raise ValueError("overlap_chars must be < max_chars")

    non_empty = [p for p in pages if p.text.strip()]
    if not non_empty:
        return []

    combined_parts: list[str] = []
    page_spans: list[tuple[int, int, int]] = []  # (page_number, start, end)
    cursor = 0
    for p in non_empty:
        clean = p.text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if combined_parts:
            combined_parts.append("\n\n")
            cursor += 2
        start = cursor
        combined_parts.append(clean)
        cursor += len(clean)
        page_spans.append((p.page_number, start, cursor))

    combined = "".join(combined_parts)
    chunks: list[DocumentChunk] = []
    pos = 0
    step = max(1, max_chars - overlap_chars)
    idx = 0
    while pos < len(combined):
        end = min(len(combined), pos + max_chars)
        if end < len(combined):
            # Prefer snapping to nearest whitespace/newline in second half of window.
            snap = combined.rfind("\n", pos + max_chars // 2, end)
            if snap == -1:
                snap = combined.rfind(" ", pos + max_chars // 2, end)
            if snap > pos:
                end = snap
        chunk_text = combined[pos:end].strip()
        if chunk_text:
            covered_pages = [
                pn for pn, p_start, p_end in page_spans if not (p_end <= pos or p_start >= end)
            ]
            chunks.append(
                DocumentChunk(
                    chunk_index=idx,
                    text=chunk_text,
                    content_hash=_sha256_text(chunk_text),
                    char_count=len(chunk_text),
                    page_start=min(covered_pages) if covered_pages else None,
                    page_end=max(covered_pages) if covered_pages else None,
                )
            )
            idx += 1
        if end >= len(combined):
            break
        pos = max(pos + 1, end - overlap_chars) if end > pos else pos + step
    return chunks


async def chunk_pages_via_engine(
    pages: list[ExtractedPage],
    *,
    polo_engine_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
    s2s_secret: str | None = None,
) -> list[DocumentChunk]:
    """Call Rust polo-engine /v1/chunker/split (S2S HMAC signed) with automatic local fallback."""
    if polo_engine_url:
        body = {
            "pages": [{"page_number": p.page_number, "text": p.text} for p in pages],
            "max_chars": max_chars,
            "overlap_chars": overlap_chars,
        }
        try:
            resp = await post_polo_engine_json(
                polo_engine_url,
                "/v1/chunker/split",
                body,
                s2s_secret=s2s_secret,
                http_client=http_client,
                timeout=5.0,
            )
            if resp.status_code == 200:
                payload = resp.json()
                return [
                    DocumentChunk(
                        chunk_index=int(c["chunk_index"]),
                        text=str(c["text"]),
                        content_hash=str(c["content_hash"]),
                        char_count=int(c["char_count"]),
                        page_start=c.get("page_start"),
                        page_end=c.get("page_end"),
                    )
                    for c in payload.get("chunks", [])
                ]
        except (httpx.HTTPError, ValueError, KeyError):
            pass

    return chunk_pages_local(pages, max_chars=max_chars, overlap_chars=overlap_chars)


async def extract_document(
    *,
    filename: str,
    raw_bytes: bytes | None = None,
    content_base64: str | None = None,
    plain_text: str | None = None,
    content_type: str = "application/octet-stream",
    nda_tier: str = "standard",
    allow_external_ocr: bool = False,
    chunk: bool = True,
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
    settings: Settings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ExtractionResult:
    """Extract text & page ranges with Tier-D NDA gate, max file size cap, and timeout enforcement."""
    cfg = settings or get_settings()

    # Fail-closed Tier-D, Tier-C ('strict'), and air-gap guard whenever external AI/OmniParse OCR is requested.
    if allow_external_ocr:
        assert_provider_allowed_for_tier(
            "omniparse",
            nda_tier,
            target_url=cfg.omniparse_base_url or None,
            settings=cfg,
            context="document_external_ocr",
        )

    if raw_bytes is None:
        if content_base64 is not None:
            try:
                raw_bytes = base64.b64decode(content_base64, validate=True)
            except Exception as exc:
                raise DocumentExtractionError(f"Invalid base64 document payload: {exc}") from exc
        elif plain_text is not None:
            raw_bytes = plain_text.encode("utf-8")
        else:
            raise DocumentExtractionError("Provide raw_bytes, content_base64, or plain_text.")

    if len(raw_bytes) > cfg.max_document_bytes:
        raise DocumentExtractionError(
            f"Document exceeds maximum allowed size ({len(raw_bytes)} > {cfg.max_document_bytes} bytes)."
        )

    ext = _infer_extension(filename, content_type)
    file_sha = _sha256_bytes(raw_bytes)
    ocr_used = False
    ocr_engine: str | None = None

    try:
        if ext == ".pdf":
            pages = await asyncio.wait_for(
                asyncio.to_thread(_extract_pdf_sync, raw_bytes),
                timeout=cfg.extraction_timeout_seconds,
            )
            total_text_len = sum(p.char_count for p in pages)
            if total_text_len < MIN_TEXT_CHARS_BEFORE_OCR:
                # Try external OmniParse ONLY if allowed AND document permits external AI.
                if allow_external_ocr and is_document_external_ai_safe(nda_tier) and cfg.omniparse_base_url:
                    omni = await _run_omniparse_ocr(raw_bytes, filename, cfg, http_client=http_client)
                    if omni is not None:
                        pages, ocr_engine = omni
                        ocr_used = True
                if not ocr_used:
                    local_ocr = await asyncio.wait_for(
                        asyncio.to_thread(_run_local_ocr_pdf_sync, raw_bytes, cfg.extraction_timeout_seconds),
                        timeout=cfg.extraction_timeout_seconds + 2.0,
                    )
                    if local_ocr is not None:
                        pages, ocr_engine = local_ocr
                        ocr_used = True
        elif ext in (".txt", ".md", ".markdown", ".csv", ".json"):
            pages = await asyncio.wait_for(
                asyncio.to_thread(_extract_text_based_sync, raw_bytes, ext),
                timeout=cfg.extraction_timeout_seconds,
            )
        else:
            raise DocumentExtractionError(
                f"Unsupported document extension '{ext}'. Supported: .pdf, .txt, .md, .csv, .json."
            )
    except asyncio.TimeoutError as exc:
        raise DocumentExtractionError(
            f"Document extraction exceeded timeout of {cfg.extraction_timeout_seconds}s."
        ) from exc

    full_text = "\n\n".join(p.text for p in pages if p.text).strip()
    if len(full_text.encode("utf-8")) > MAX_EXTRACTED_BYTES:
        full_text = full_text.encode("utf-8")[:MAX_EXTRACTED_BYTES].decode("utf-8", errors="ignore")

    chunks: list[DocumentChunk] = []
    if chunk and pages:
        chunks = await chunk_pages_via_engine(
            pages,
            polo_engine_url=cfg.polo_engine_url,
            http_client=http_client,
            max_chars=max_chars,
            overlap_chars=overlap_chars,
            s2s_secret=cfg.s2s_secret,
        )

    return ExtractionResult(
        filename=filename,
        content_type=content_type,
        nda_tier=nda_tier,
        ai_safe=is_document_ai_safe(nda_tier),
        page_count=len(pages),
        total_chars=len(full_text),
        sha256=file_sha,
        ocr_used=ocr_used,
        ocr_engine=ocr_engine,
        pages=pages,
        full_text=full_text,
        chunks=chunks,
    )


# ─── MSA Contract & Rate-Card Parser ────────────────────────────────────────

_CURRENCY_SYMBOLS: dict[str, str] = {
    "€": "EUR",
    "$": "USD",
    "£": "GBP",
}

_UNIT_MAP: dict[str, str] = {
    "day": "day",
    "daily": "day",
    "jour": "day",
    "j": "day",
    "man-day": "day",
    "md": "day",
    "hour": "hour",
    "hr": "hour",
    "hourly": "hour",
    "h": "hour",
    "month": "month",
    "monthly": "month",
    "mo": "month",
}

_SENIORITY_RE = re.compile(
    r"\b(Junior|Mid-Level|Intermediate|Senior|Principal|Lead|Staff|Architect|Director|Partner)\b",
    re.IGNORECASE,
)

# Matches structured pipe/tab/colon rate lines, e.g.:
#   "Senior Cloud Architect | 1,250.00 EUR / day"
#   "Principal Engineer: $185/hour"
#   "Data Consultant - €950 / jour"
_RATE_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Role | Seniority? | Amount Currency / Unit
    re.compile(
        r"^\s*(?P<role>[A-Za-z][A-Za-z0-9 /&(),.-]{2,70}?)\s*(?:\||:|—|-|\t)\s*"
        r"(?:(?P<sym1>[€$£])\s*)?(?P<amount>\d{1,3}(?:[,\s]\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*"
        r"(?P<curr>EUR|USD|GBP|CHF|CAD|AUD|€|\$|£)?\s*(?:/|per\s+)?\s*"
        r"(?P<unit>man-day|daily|hourly|monthly|day|jour|hour|month|hr|md|mo|j|h)\b",
        re.IGNORECASE,
    ),
    # CSV / table format: Role | Currency | Rate | Unit
    re.compile(
        r"^\s*(?P<role>[A-Za-z][A-Za-z0-9 /&(),.-]{2,70}?)\s*\|\s*"
        r"(?P<curr>EUR|USD|GBP|CHF|CAD|AUD)\s*\|\s*"
        r"(?P<amount>\d{1,3}(?:[,\s]\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*\|\s*"
        r"(?P<unit>man-day|daily|hourly|monthly|day|jour|hour|month|hr|md|mo|j|h)\b",
        re.IGNORECASE,
    ),
)

_EFFECTIVE_DATE_RE = re.compile(
    r"(?:effective\s+date|commencement\s+date|start\s+date)\s*[:\-]?\s*(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})",
    re.IGNORECASE,
)
_EXPIRATION_DATE_RE = re.compile(
    r"(?:expiration\s+date|expiry\s+date|end\s+date|term\s+until)\s*[:\-]?\s*(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})",
    re.IGNORECASE,
)
_PAYMENT_TERMS_RE = re.compile(r"\b(?:net\s*|payment\s+terms[:\s]+net\s*)(\d{1,3})\s*(?:days)?\b", re.IGNORECASE)
_REBATE_RE = re.compile(r"(?:global\s+rebate|volume\s+rebate|rebate)\s*[:\-]?\s*(\d{1,2}(?:\.\d{1,2})?)\s*%", re.IGNORECASE)
_CLIENT_RE = re.compile(r"(?:client|customer|buyer)\s*[:\-]\s*([A-Z][A-Za-z0-9 &.,'-]{2,80})", re.IGNORECASE)
_VENDOR_RE = re.compile(r"(?:vendor|supplier|provider|contractor)\s*[:\-]\s*([A-Z][A-Za-z0-9 &.,'-]{2,80})", re.IGNORECASE)
_GOVERNING_LAW_RE = re.compile(r"governing\s+law\s*[:\-]?\s*([A-Za-z][A-Za-z ,'-]{2,60})", re.IGNORECASE)
_COUNTRY_CODES = ("FR", "DE", "UK", "GB", "ES", "IT", "BE", "NL", "CH", "US", "CA", "SG", "AE", "PT", "PL")
_COUNTRY_NAMES: dict[str, str] = {
    "france": "FR",
    "germany": "DE",
    "united kingdom": "GB",
    "spain": "ES",
    "italy": "IT",
    "belgium": "BE",
    "netherlands": "NL",
    "switzerland": "CH",
    "united states": "US",
    "canada": "CA",
    "singapore": "SG",
}


def _normalize_currency(raw: str | None, fallback: str = "EUR") -> str:
    if not raw:
        return fallback
    cleaned = raw.strip()
    if cleaned in _CURRENCY_SYMBOLS:
        return _CURRENCY_SYMBOLS[cleaned]
    return cleaned.upper()


def _parse_amount(raw: str) -> float:
    normalized = raw.replace(" ", "").replace(",", "")
    return float(normalized)


def parse_msa_rate_card_pages(
    pages: list[ExtractedPage],
    *,
    nda_tier: str = "standard",
    default_currency: str = "EUR",
) -> MsaContractExtraction:
    """Deterministically extract MSA metadata & structured rate-card lines with page citations."""
    full_text = "\n\n".join(p.text for p in pages)
    lines_found: list[RateCardLine] = []
    seen_keys: set[tuple[str, float, str, int]] = set()

    # Detect dominant contract currency first.
    detected_currency = default_currency
    for code in ("EUR", "USD", "GBP", "CHF", "CAD", "AUD"):
        if re.search(rf"\b{code}\b", full_text):
            detected_currency = code
            break
    else:
        for sym, code in _CURRENCY_SYMBOLS.items():
            if sym in full_text:
                detected_currency = code
                break

    for page in pages:
        for raw_line in page.text.splitlines():
            stripped = raw_line.strip()
            if not stripped or len(stripped) < 6:
                continue
            for pat in _RATE_LINE_PATTERNS:
                match = pat.search(stripped)
                if not match:
                    continue
                role = match.group("role").strip(" |-:\t")
                if not role or role.lower() in ("role", "profile", "position", "rate", "total", "subtotal"):
                    continue
                amount = _parse_amount(match.group("amount"))
                if amount <= 0:
                    continue
                sym = match.groupdict().get("sym1")
                curr = _normalize_currency(match.groupdict().get("curr") or sym, fallback=detected_currency)
                unit_raw = match.group("unit").strip().lower()
                unit = _UNIT_MAP.get(unit_raw, unit_raw)
                sen_match = _SENIORITY_RE.search(role)
                seniority = sen_match.group(1).title() if sen_match else None
                dedup_key = (role.lower(), amount, unit, page.page_number)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                lines_found.append(
                    RateCardLine(
                        role=role,
                        seniority=seniority,
                        rate=amount,
                        rate_micros=int(round(amount * 1_000_000)),
                        unit=unit,
                        currency=curr,
                        source_page=page.page_number,
                        source_quote=stripped[:240],
                    )
                )
                break

    title: str | None = None
    for page in pages:
        for line in page.text.splitlines():
            clean = line.strip("# ").strip()
            if clean and any(k in clean.lower() for k in ("master services agreement", "msa", "rate card", "framework agreement")):
                title = clean[:160]
                break
        if title:
            break

    eff_match = _EFFECTIVE_DATE_RE.search(full_text)
    exp_match = _EXPIRATION_DATE_RE.search(full_text)
    pay_match = _PAYMENT_TERMS_RE.search(full_text)
    rebate_match = _REBATE_RE.search(full_text)
    client_match = _CLIENT_RE.search(full_text)
    vendor_match = _VENDOR_RE.search(full_text)
    law_match = _GOVERNING_LAW_RE.search(full_text)

    countries_set: set[str] = set()
    lower_full = full_text.lower()
    for name, code in _COUNTRY_NAMES.items():
        if name in lower_full:
            countries_set.add(code)
    for code in _COUNTRY_CODES:
        if re.search(rf"\b{code}\b", full_text):
            countries_set.add(code)

    return MsaContractExtraction(
        contract_title=title,
        client_name=client_match.group(1).strip() if client_match else None,
        vendor_name=vendor_match.group(1).strip() if vendor_match else None,
        effective_date=eff_match.group(1) if eff_match else None,
        expiration_date=exp_match.group(1) if exp_match else None,
        currency=detected_currency,
        payment_terms_days=int(pay_match.group(1)) if pay_match else None,
        global_rebate_bps=int(round(float(rebate_match.group(1)) * 100)) if rebate_match else None,
        countries=sorted(countries_set),
        governing_law=law_match.group(1).strip().rstrip(".") if law_match else None,
        rate_card_lines=lines_found,
        source_pages_scanned=len(pages),
        nda_tier=nda_tier,
    )
