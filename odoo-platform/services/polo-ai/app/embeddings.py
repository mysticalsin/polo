"""Cohere embed-multilingual-v3.0 (1024-dim) Embeddings + Hybrid Cosine/BM25 Reference Retrieval."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from typing import Literal

import httpx
import numpy as np
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.security import (
    NdaTier,
    assert_document_ai_safe,
    assert_provider_allowed_for_tier,
    strictest_nda_tier,
)

COHERE_EMBED_MODEL = "embed-multilingual-v3.0"
EMBEDDING_DIM = 1024
RECENCY_HALF_LIFE_DAYS = 365.0
DEFAULT_TOP_K = 5

# Exact hybrid retrieval weights from TARGET_ARCHITECTURE.md §4.4:
WEIGHT_COSINE = 0.55
WEIGHT_KEYWORD = 0.20
WEIGHT_TAG = 0.15
WEIGHT_RECENCY = 0.10

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


def _normalize_for_hash(text: str) -> str:
    return " ".join(text.strip().split())


def content_hash_text(text: str) -> str:
    """Compute canonical SHA-256 content hash for embedding deduplication."""
    return hashlib.sha256(_normalize_for_hash(text).encode("utf-8")).hexdigest()


def tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def deterministic_local_embedding(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Deterministic unit-norm 1024-dim feature-hashed embedding for offline/hermetic execution.

    Uses unigram + bigram signed feature hashing so semantically overlapping texts achieve
    high cosine similarity without external API keys.
    """
    vec = np.zeros(dim, dtype=np.float64)
    tokens = tokenize(text)
    if not tokens:
        return [0.0] * dim

    features: list[tuple[str, float]] = [(tok, 1.0) for tok in tokens]
    for i in range(len(tokens) - 1):
        features.append((f"{tokens[i]}_{tokens[i + 1]}", 1.25))
    # Character 4-grams capture morphology & multilingual roots.
    for tok in tokens:
        if len(tok) >= 4:
            for i in range(len(tok) - 3):
                features.append((f"c4:{tok[i : i + 4]}", 0.35))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec /= norm
    return [round(float(x), 7) for x in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    va = np.asarray(a, dtype=np.float64)
    vb = np.asarray(b, dtype=np.float64)
    denom = float(np.linalg.norm(va) * np.linalg.norm(vb))
    if denom == 0.0:
        return 0.0
    raw = float(np.dot(va, vb) / denom)
    return max(0.0, min(1.0, (raw + 1.0) / 2.0 if raw < 0.0 else raw))


class EmbeddingItem(BaseModel):
    text: str
    content_hash: str
    vector: list[float]
    dimensions: int = EMBEDDING_DIM
    model: str = COHERE_EMBED_MODEL
    deduplicated: bool = False
    provider: Literal["cohere", "local-deterministic"] = "local-deterministic"


class ReferenceRecord(BaseModel):
    """Spotlight Reference / Story record indexed for hybrid vector + BM25 search."""

    reference_id: str
    org_id: str
    title: str
    summary: str
    client_sector: str = ""
    tags: list[str] = Field(default_factory=list)
    status: str = "validated"  # draft | manager_review | validated | dispatched
    delivered_at: str | None = None  # ISO 8601 date/datetime
    embedding: list[float] | None = None
    content_hash: str | None = None
    nda_tier: str = "standard"


class ReferenceSearchHit(BaseModel):
    reference_id: str
    title: str
    summary: str
    status: str
    tags: list[str]
    score: float
    cosine_score: float
    keyword_score: float
    tag_score: float
    recency_score: float


class EmbeddingService:
    """Cohere embed-multilingual-v3.0 client with SHA-256 content-hash deduplication & bounded LRU cache."""

    def __init__(
        self,
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
        *,
        max_cache_entries: int | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._http_client = http_client
        self._max_cache_entries = max(
            16,
            int(
                max_cache_entries
                if max_cache_entries is not None
                else self.settings.embedding_cache_max_entries
            ),
        )
        # Bounded LRU keyed by (org_id, input_type, content_hash) -> (vector, provider)
        self._cache: OrderedDict[
            tuple[str, str, str], tuple[list[float], Literal["cohere", "local-deterministic"]]
        ] = OrderedDict()
        self.cohere_api_calls: int = 0

    def cache_size(self) -> int:
        return len(self._cache)

    def _cache_get(
        self, key: tuple[str, str, str]
    ) -> tuple[list[float], Literal["cohere", "local-deterministic"]] | None:
        val = self._cache.get(key)
        if val is not None:
            self._cache.move_to_end(key)
        return val

    def _cache_put(
        self,
        key: tuple[str, str, str],
        val: tuple[list[float], Literal["cohere", "local-deterministic"]],
    ) -> None:
        if key in self._cache:
            self._cache.move_to_end(key)
        self._cache[key] = val
        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)

    def build_cohere_payload(
        self,
        texts: list[str],
        *,
        input_type: Literal["search_document", "search_query"] = "search_document",
    ) -> dict[str, object]:
        return {
            "model": COHERE_EMBED_MODEL,
            "texts": texts,
            "input_type": input_type,
            "embedding_types": ["float"],
            "truncate": "END",
        }

    async def embed_texts(
        self,
        *,
        org_id: str,
        texts: list[str],
        input_type: Literal["search_document", "search_query"] = "search_document",
        nda_tier: str | NdaTier = "standard",
        api_key_override: str | None = None,
    ) -> list[EmbeddingItem]:
        """Embed texts into 1024-dim vectors, skipping unchanged texts via SHA-256 dedup."""
        # Always fail-closed on Tier-D / empty / unknown nda_tier BEFORE any processing!
        effective_tier = assert_document_ai_safe(nda_tier, context="embeddings")

        effective_key = api_key_override if api_key_override is not None else self.settings.cohere_api_key
        cohere_url = f"{self.settings.cohere_base_url.rstrip('/')}/v2/embed"
        if effective_key:
            # Block Tier-C ('strict') and air-gapped cloud egress to external Cohere API!
            assert_provider_allowed_for_tier(
                "cohere",
                effective_tier,
                target_url=cohere_url,
                settings=self.settings,
                context="cohere_embeddings",
            )

        results: list[EmbeddingItem | None] = [None] * len(texts)
        missing_indices: list[int] = []
        missing_texts: list[str] = []
        missing_hashes: list[str] = []

        for idx, text in enumerate(texts):
            h = content_hash_text(text)
            cache_key = (org_id, input_type, h)
            cached = self._cache_get(cache_key)
            if cached is not None:
                vec, provider = cached
                results[idx] = EmbeddingItem(
                    text=text,
                    content_hash=h,
                    vector=vec,
                    dimensions=len(vec),
                    model=COHERE_EMBED_MODEL,
                    deduplicated=True,
                    provider=provider,
                )
            else:
                missing_indices.append(idx)
                missing_texts.append(text)
                missing_hashes.append(h)

        if missing_texts:
            vectors: list[list[float]] | None = None
            provider: Literal["cohere", "local-deterministic"] = "local-deterministic"

            if effective_key:
                payload = self.build_cohere_payload(missing_texts, input_type=input_type)
                headers = {
                    "Authorization": f"Bearer {effective_key}",
                    "Content-Type": "application/json",
                }
                self.cohere_api_calls += 1
                try:
                    if self._http_client is not None:
                        resp = await self._http_client.post(cohere_url, headers=headers, json=payload, timeout=15.0)
                    else:
                        async with httpx.AsyncClient(timeout=15.0) as client:
                            resp = await client.post(cohere_url, headers=headers, json=payload)
                    if resp.status_code == 200:
                        data = resp.json()
                        emb = data.get("embeddings", {})
                        float_vecs = emb.get("float") if isinstance(emb, dict) else emb
                        if isinstance(float_vecs, list) and len(float_vecs) == len(missing_texts):
                            vectors = [[float(v) for v in row] for row in float_vecs]
                            provider = "cohere"
                except (httpx.HTTPError, ValueError, TypeError):
                    vectors = None

            if vectors is None:
                vectors = [deterministic_local_embedding(t, dim=EMBEDDING_DIM) for t in missing_texts]
                provider = "local-deterministic"

            for idx, text, h, vec in zip(missing_indices, missing_texts, missing_hashes, vectors, strict=True):
                self._cache_put((org_id, input_type, h), (vec, provider))
                results[idx] = EmbeddingItem(
                    text=text,
                    content_hash=h,
                    vector=vec,
                    dimensions=len(vec),
                    model=COHERE_EMBED_MODEL,
                    deduplicated=False,
                    provider=provider,
                )

        return [item for item in results if item is not None]


def _compute_bm25_scores(query_tokens: list[str], doc_tokens_list: list[list[str]]) -> list[float]:
    """Compute normalized Okapi BM25 scores in [0, 1] across candidate documents."""
    n_docs = len(doc_tokens_list)
    if n_docs == 0 or not query_tokens:
        return [0.0] * n_docs

    avg_dl = sum(len(d) for d in doc_tokens_list) / max(1, n_docs)
    if avg_dl == 0:
        return [0.0] * n_docs

    df: Counter[str] = Counter()
    for doc_tokens in doc_tokens_list:
        for tok in set(doc_tokens):
            df[tok] += 1

    k1 = 1.5
    b = 0.75
    raw_scores: list[float] = []
    q_unique = set(query_tokens)

    for doc_tokens in doc_tokens_list:
        tf = Counter(doc_tokens)
        dl = len(doc_tokens)
        score = 0.0
        for term in q_unique:
            freq = tf.get(term, 0)
            if freq == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dl / avg_dl))
            score += idf * ((freq * (k1 + 1.0)) / denom)
        raw_scores.append(score)

    max_score = max(raw_scores, default=0.0)
    if max_score <= 0.0:
        return [0.0] * n_docs
    return [s / max_score for s in raw_scores]


def _recency_score(delivered_at: str | None, now: datetime | None = None) -> float:
    if not delivered_at:
        return 0.5
    ref_now = now or datetime.now(timezone.utc)
    try:
        cleaned = delivered_at.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age_days = max(0.0, (ref_now - dt).total_seconds() / 86400.0)
        return math.pow(0.5, age_days / RECENCY_HALF_LIFE_DAYS)
    except ValueError:
        return 0.5


def _tag_overlap_score(query_tags: list[str], doc_tags: list[str]) -> float:
    if not query_tags or not doc_tags:
        return 0.0
    q_set = {t.strip().lower() for t in query_tags if t.strip()}
    d_set = {t.strip().lower() for t in doc_tags if t.strip()}
    if not q_set or not d_set:
        return 0.0
    return len(q_set & d_set) / len(q_set | d_set)


class HybridReferenceSearcher:
    """Bounded-LRU in-memory / pgvector-compatible hybrid cosine + BM25 + tag + recency reference index."""

    def __init__(
        self,
        embedding_service: EmbeddingService,
        *,
        max_orgs: int | None = None,
        max_per_org: int | None = None,
    ) -> None:
        self.embedding_service = embedding_service
        self._max_orgs = max(
            1,
            int(max_orgs if max_orgs is not None else embedding_service.settings.reference_cache_max_orgs),
        )
        self._max_per_org = max(
            16,
            int(
                max_per_org
                if max_per_org is not None
                else embedding_service.settings.reference_cache_max_per_org
            ),
        )
        self._references: OrderedDict[str, OrderedDict[str, ReferenceRecord]] = OrderedDict()

    def _get_or_create_org_store(self, org_id: str) -> OrderedDict[str, ReferenceRecord]:
        store = self._references.get(org_id)
        if store is None:
            store = OrderedDict()
            self._references[org_id] = store
            while len(self._references) > self._max_orgs:
                self._references.popitem(last=False)
        else:
            self._references.move_to_end(org_id)
        return store

    def _put_org_record(self, store: OrderedDict[str, ReferenceRecord], rec: ReferenceRecord) -> None:
        if rec.reference_id in store:
            store.move_to_end(rec.reference_id)
        store[rec.reference_id] = rec
        while len(store) > self._max_per_org:
            store.popitem(last=False)

    async def upsert_references(self, org_id: str, records: list[ReferenceRecord]) -> int:
        org_store = self._get_or_create_org_store(org_id)
        texts_to_embed: list[str] = []
        target_records: list[ReferenceRecord] = []

        for rec in records:
            if rec.org_id != org_id:
                raise ValueError(f"Tenant mismatch: record org_id='{rec.org_id}' != '{org_id}'")
            combined = f"{rec.title}\n{rec.summary}\n{' '.join(rec.tags)}\n{rec.client_sector}"
            rec_hash = content_hash_text(combined)
            existing = org_store.get(rec.reference_id)
            if existing and existing.content_hash == rec_hash and existing.embedding:
                rec.embedding = existing.embedding
                rec.content_hash = rec_hash
                self._put_org_record(org_store, rec)
            elif rec.embedding and len(rec.embedding) == EMBEDDING_DIM:
                rec.content_hash = rec_hash
                self._put_org_record(org_store, rec)
            else:
                rec.content_hash = rec_hash
                texts_to_embed.append(combined)
                target_records.append(rec)

        if texts_to_embed:
            batch_tier = strictest_nda_tier([r.nda_tier for r in target_records])
            embedded = await self.embedding_service.embed_texts(
                org_id=org_id,
                texts=texts_to_embed,
                input_type="search_document",
                nda_tier=batch_tier,
            )
            for rec, emb in zip(target_records, embedded, strict=True):
                rec.embedding = emb.vector
                rec.content_hash = emb.content_hash
                self._put_org_record(org_store, rec)

        return len(records)

    async def search(
        self,
        *,
        org_id: str,
        query: str,
        tags: list[str] | None = None,
        statuses: list[str] | None = None,
        top_k: int = DEFAULT_TOP_K,
        candidates: list[ReferenceRecord] | None = None,
    ) -> list[ReferenceSearchHit]:
        """Run hybrid Spotlight Reference search strictly scoped to org_id."""
        if candidates is not None:
            await self.upsert_references(org_id, candidates)

        org_store = self._references.get(org_id)
        if org_store is None:
            return []
        self._references.move_to_end(org_id)
        allowed_statuses = {s.lower() for s in statuses} if statuses else None
        pool = [
            rec
            for rec in org_store.values()
            if rec.org_id == org_id
            and (allowed_statuses is None or rec.status.lower() in allowed_statuses)
        ]
        if not pool:
            return []

        query_emb = (
            await self.embedding_service.embed_texts(
                org_id=org_id,
                texts=[query],
                input_type="search_query",
            )
        )[0].vector

        query_tokens = tokenize(query)
        doc_tokens = [tokenize(f"{r.title} {r.summary} {' '.join(r.tags)} {r.client_sector}") for r in pool]
        bm25_scores = _compute_bm25_scores(query_tokens, doc_tokens)
        q_tags = tags or []

        hits: list[ReferenceSearchHit] = []
        for rec, kw_score in zip(pool, bm25_scores, strict=True):
            cos_score = cosine_similarity(query_emb, rec.embedding or [])
            t_score = _tag_overlap_score(q_tags, rec.tags)
            r_score = _recency_score(rec.delivered_at)
            blended = (
                WEIGHT_COSINE * cos_score
                + WEIGHT_KEYWORD * kw_score
                + WEIGHT_TAG * t_score
                + WEIGHT_RECENCY * r_score
            )
            hits.append(
                ReferenceSearchHit(
                    reference_id=rec.reference_id,
                    title=rec.title,
                    summary=rec.summary,
                    status=rec.status,
                    tags=rec.tags,
                    score=round(blended, 6),
                    cosine_score=round(cos_score, 6),
                    keyword_score=round(kw_score, 6),
                    tag_score=round(t_score, 6),
                    recency_score=round(r_score, 6),
                )
            )

        hits.sort(key=lambda h: (-h.score, h.reference_id))
        return hits[: max(1, top_k)]
