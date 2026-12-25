# -*- coding: utf-8 -*-
"""ADR-0004 BidFact Noisy-OR Evidence Scorer & Claim Normalizer.

Calls Rust ``polo-engine`` HTTP endpoint when ``POLO_ENGINE_URL`` is configured,
with a bit-for-bit deterministic local Python fallback implementing the exact
pinned ADR-0004 arithmetic, Unicode NFKC + punctuation-to-space + SHA-256 claim
normalization, and verbatim quote verification.
"""
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import logging
import os
import re
import time
import unicodedata
import urllib.error
import urllib.request

from odoo.addons.polo_core.controllers.internal_api import is_valid_s2s_secret, sign_s2s_request
from odoo.addons.polo_core.models.mixins import is_url_allowed_by_egress_policy

_logger = logging.getLogger(__name__)

CEILING = 0.99
CONTRADICTED = 0.45
MIN_QUOTE_CHARS = 12

BAND_FLOOR = {
    'VERIFIED': 0.85,
    'PROBABLE': 0.55,
    'POSSIBLE': 0.30,
}

# Pinned ADR-0004 Decision 2 weights — DO NOT TUNE without superseding ADR-0004.
WEIGHTS = {
    'rfp.stated-in-document': {
        'weight': 0.95,
        'primary': True,
        'label': 'the RFP itself states it at a citable page',
    },
    'library.delivered-project': {
        'weight': 0.85,
        'primary': True,
        'label': 'a delivered project in our reference library satisfies it',
    },
    'crm.client-correspondence': {
        'weight': 0.85,
        'primary': True,
        'label': 'correspondence with this client on file states it',
    },
    'proposal.prior-submission': {
        'weight': 0.80,
        'primary': True,
        'label': 'we answered this requirement in a prior submitted proposal',
    },
    'compliance.certificate-on-file': {
        'weight': 0.80,
        'primary': True,
        'label': 'a certificate or attestation on file covers it',
    },
    'web.cited-claim': {
        'weight': 0.40,
        'primary': False,
        'label': 'a cited public source states it',
    },
    'competitor.insight': {
        'weight': 0.35,
        'primary': False,
        'label': 'competitor and market intelligence implies it',
    },
    'similar-requirement-only': {
        'weight': 0.20,
        'primary': False,
        'label': 'a similar requirement was answered, but the obligation differs',
    },
    'contradiction': {
        'weight': 0.00,
        'primary': False,
        'label': 'another source disagrees',
    },
}

BANNED_OBSERVATION_FIELDS = frozenset({
    'score',
    'confidence',
    'confidenceBps',
    'confidence_bps',
    'weight',
    'band',
    'certainty',
})

_SMART_SINGLE_QUOTES = re.compile(r'[\u2018\u2019\u201a\u201b\u2032]')
_SMART_DOUBLE_QUOTES = re.compile(r'[\u201c\u201d\u201e\u201f\u2033]')
_DASH_VARIANTS = re.compile(r'[\u2010-\u2015\u2212]')
_WHITESPACE_RUN = re.compile(r'\s+')


def normalize_claim(value):
    """NFKC -> lowercase -> Unicode P*/S* chars to single space -> collapse whitespace -> trim."""
    if not value:
        return ''
    text = unicodedata.normalize('NFKC', str(value)).lower()
    # Replace Unicode Punctuation (P*) and Symbol (S*) categories with a single space,
    # matching JS/Rust `replace(/[\p{P}\p{S}]/gu, ' ')` bit-for-bit.
    replaced = ''.join(
        ' ' if unicodedata.category(ch)[0] in ('P', 'S') else ch
        for ch in text
    )
    return _WHITESPACE_RUN.sub(' ', replaced).strip()


def value_hash_for(claim):
    """Compute SHA-256 hex digest of normalized claim (BidFact.value_hash)."""
    normalized = normalize_claim(claim)
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


def normalize_quote_text(value):
    """Normalize quote/chunk text while keeping punctuation, neutralizing PDF extraction noise."""
    if not value:
        return ''
    text = unicodedata.normalize('NFKC', str(value))
    text = _SMART_SINGLE_QUOTES.sub("'", text)
    text = _SMART_DOUBLE_QUOTES.sub('"', text)
    text = _DASH_VARIANTS.sub('-', text)
    text = _WHITESPACE_RUN.sub(' ', text).strip().lower()
    return text


def verify_verbatim_quote(quote, chunk_text):
    """Verify quote appears verbatim (after PDF noise normalization) inside chunk_text.

    Returns (ok: bool, reason: str | None).
    """
    trimmed = (quote or '').strip()
    if not trimmed:
        return False, 'empty-quote'
    if len(trimmed) < MIN_QUOTE_CHARS:
        return False, 'quote-too-short'
    needle = normalize_quote_text(trimmed)
    haystack = normalize_quote_text(chunk_text or '')
    if not needle or needle not in haystack:
        return False, 'not-found-in-chunk'
    return True, None


def dedupe_observations(observations):
    """Keep at most one observation per (kind, source_chunk_id or source_url)."""
    seen = set()
    kept = []
    for obs in observations or []:
        if not isinstance(obs, dict):
            raise ValueError('Each evidence observation must be a dict.')
        for banned in BANNED_OBSERVATION_FIELDS:
            if banned in obs and obs[banned] is not None:
                raise ValueError(
                    f"ADR-0004 violation: observation must not supply '{banned}'."
                )
        kind = obs.get('kind')
        if kind not in WEIGHTS:
            raise ValueError(f"Unknown ADR-0004 evidence kind: '{kind}'.")
        source_ref = obs.get('source_chunk_id') or obs.get('sourceChunkId') or obs.get('source_url') or obs.get('sourceUrl') or ''
        dedupe_key = f'{kind}::{source_ref}'
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        kept.append(obs)
    return kept


def band_for(score, has_primary):
    if score >= BAND_FLOOR['VERIFIED'] and has_primary:
        return 'VERIFIED'
    if score >= BAND_FLOOR['PROBABLE']:
        return 'PROBABLE'
    if score >= BAND_FLOOR['POSSIBLE']:
        return 'POSSIBLE'
    return None


def to_confidence_bps(score):
    """Exact Decimal ROUND_HALF_UP matching Rust polo-engine and JS Math.round(score * 10_000)."""
    return int((Decimal(str(score)) * Decimal('10000')).quantize(Decimal('1'), rounding=ROUND_HALF_UP))


def _join_words(words):
    if len(words) == 1:
        return words[0]
    return f"{', '.join(words[:-1])} and {words[-1]}"


def _capitalise(text):
    return text[0].upper() + text[1:] if text else text


def _rationale_for(observations, contradicted, has_primary):
    if contradicted:
        clash = next((o for o in observations if o.get('kind') == 'contradiction'), None)
        detail = (clash or {}).get('detail') or 'sources disagree'
        return f'Held: {detail}.'
    reasons = [
        WEIGHTS[o['kind']]['label']
        for o in observations
        if o['kind'] != 'contradiction'
    ]
    if not reasons:
        return 'No supporting evidence.'
    joined = _join_words(reasons)
    if has_primary:
        return _capitalise(joined)
    return f'{_capitalise(joined)} — but nothing on file states this requirement directly.'


def score_evidence_local(observations):
    """Exact local Python ADR-0004 Noisy-OR scorer matching Rust polo-engine bit-for-bit."""
    deduped = dedupe_observations(observations)
    if not deduped:
        return {
            'score': 0.0,
            'score_bps': 0,
            'confidence_bps': 0,
            'band': None,
            'has_primary': False,
            'evidence_kinds': [],
            'rationale': 'No evidence.',
        }

    contradicted = any(item['kind'] == 'contradiction' for item in deduped)
    has_primary = any(WEIGHTS[item['kind']]['primary'] for item in deduped)

    remaining = 1.0
    for item in deduped:
        remaining *= 1.0 - WEIGHTS[item['kind']]['weight']

    score = min(CEILING, 1.0 - remaining)
    if contradicted:
        score = min(score, CONTRADICTED)

    band = band_for(score, has_primary)
    evidence_kinds = []
    for item in deduped:
        if item['kind'] not in evidence_kinds:
            evidence_kinds.append(item['kind'])

    bps = to_confidence_bps(score)
    return {
        'score': score,
        'score_bps': bps,
        'confidence_bps': bps,
        'band': band,
        'has_primary': has_primary,
        'evidence_kinds': evidence_kinds,
        'rationale': _rationale_for(deduped, contradicted, has_primary),
    }


def score_evidence(observations, engine_url=None, s2s_secret=None):
    """Score observations via Rust polo-engine (/v1/evidence/score, S2S HMAC signed) with exact local fallback."""
    deduped = dedupe_observations(observations)
    url = (engine_url or os.environ.get('POLO_ENGINE_URL', '') or '').strip()
    if url:
        path = '/v1/evidence/score'
        endpoint = f"{url.rstrip('/')}{path}"
        allowed, _reason = is_url_allowed_by_egress_policy(endpoint)
        if allowed:
            payload = json.dumps({'observations': deduped}, separators=(',', ':')).encode('utf-8')
            headers = {'Content-Type': 'application/json'}
            secret = (s2s_secret or os.environ.get('POLO_S2S_SECRET') or '').strip()
            if is_valid_s2s_secret(secret):
                ts = int(time.time())
                headers['X-Polo-S2S-Timestamp'] = str(ts)
                headers['X-Polo-S2S-Signature'] = sign_s2s_request(secret, ts, 'POST', path, payload)
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers=headers,
                method='POST',
            )
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                    bps = data.get('score_bps')
                    if bps is None:
                        bps = data.get('confidence_bps')
                    if bps is not None and 'evidence_kinds' in data:
                        data['score_bps'] = int(bps)
                        data['confidence_bps'] = int(bps)
                        return data
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                _logger.warning(
                    'Rust polo-engine unreachable at %s (%s); using deterministic ADR-0004 local scorer.',
                    endpoint,
                    exc,
                )
    return score_evidence_local(deduped)
