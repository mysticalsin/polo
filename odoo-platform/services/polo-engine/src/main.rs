//! `polo-engine` Axum HTTP service.
//!
//! Endpoints:
//! - `GET  /livez`                   (unauthenticated liveness probe)
//! - `GET  /healthz`                 (unauthenticated liveness probe)
//! - `GET  /health`                  (unauthenticated health probe)
//! - `GET  /metrics`                 (Bearer-protected via `METRICS_BEARER_TOKEN`; 404 in production if unset)
//! - `POST /v1/evidence/score`       (S2S authenticated)
//! - `POST /v1/evidence/score-batch` (S2S authenticated)
//! - `POST /v1/evidence/normalize`   (S2S authenticated)
//! - `POST /v1/crypto/encrypt`       (S2S authenticated)
//! - `POST /v1/crypto/decrypt`       (S2S authenticated)
//! - `POST /v1/crypto/email-hash`    (S2S authenticated)
//! - `POST /v1/crdt/compact`         (S2S authenticated)
//! - `POST /v1/chunker/split`        (S2S authenticated)
//! - `POST /v1/pii/scan`             (S2S authenticated)

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::{error, info};
use zeroize::{Zeroize, ZeroizeOnDrop};

use polo_engine::chunker::{
    chunk_pages, chunk_text, scan_pii, ChunkConfig, PageInput, PiiScanResult, TextChunk,
    DEFAULT_MAX_CHARS, DEFAULT_OVERLAP_CHARS,
};
use polo_engine::crdt::{merge_and_compact, merge_and_compact_encrypted};
use polo_engine::crypto::{
    constant_time_eq, is_encrypted, CryptoError, MasterKey, PiiFieldType, S2sAuthError, S2sSecret,
    S2sSecretError, TenantDek,
};
use polo_engine::evidence::{
    claim_value_hash, normalize_claim, score_evidence, score_evidence_deduped, Observation, Scored,
};
use polo_engine::metrics::EngineMetrics;

const SERVICE_NAME: &str = "polo-engine";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024; // 32 MiB for large RFP docs / CRDT batches
const S2S_TIMESTAMP_HEADER: &str = "x-polo-s2s-timestamp";
const S2S_SIGNATURE_HEADER: &str = "x-polo-s2s-signature";

/// Optional Prometheus `/metrics` bearer token. Wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MetricsToken(String);

impl fmt::Debug for MetricsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MetricsToken([REDACTED])")
    }
}

impl MetricsToken {
    pub fn new(token: impl Into<String>) -> Option<Self> {
        let cleaned = token.into().trim().to_string();
        if cleaned.is_empty() {
            None
        } else {
            Some(Self(cleaned))
        }
    }

    pub fn verify_authorization_header(&self, auth_header: Option<&str>) -> bool {
        let Some(provided) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
            return false;
        };
        constant_time_eq(provided.as_bytes(), self.0.as_bytes())
    }
}

pub struct AppState {
    pub master_key: Option<MasterKey>,
    pub s2s_secret: S2sSecret,
    pub metrics_bearer_token: Option<MetricsToken>,
    pub is_production: bool,
    pub metrics: EngineMetrics,
}

impl AppState {
    pub fn new(
        master_key: Option<MasterKey>,
        s2s_secret: S2sSecret,
        metrics_bearer_token: Option<MetricsToken>,
        is_production: bool,
    ) -> Self {
        Self {
            master_key,
            s2s_secret,
            metrics_bearer_token,
            is_production,
            metrics: EngineMetrics::new(),
        }
    }

    fn require_key(&self) -> Result<&MasterKey, ApiError> {
        self.master_key.as_ref().ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "crypto_unavailable",
                "PII_ENCRYPTION_MASTER_KEY is not configured",
            )
        })
    }
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: &'static str,
    message: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn from_crypto(err: CryptoError) -> Self {
        let status = match err {
            CryptoError::EmptyOrgId
            | CryptoError::InvalidKeyId
            | CryptoError::InvalidAadComponent
            | CryptoError::MalformedEnvelope(_)
            | CryptoError::BinaryPayloadTooShort => StatusCode::BAD_REQUEST,
            CryptoError::DecryptionFailed | CryptoError::InvalidUtf8 => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, "crypto_error", err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                error: self.code,
                message: self.message,
            }),
        )
            .into_response()
    }
}

// ─── Health & Metrics ───────────────────────────────────────────────────────

#[derive(Serialize)]
struct LivezResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    crypto_ready: bool,
    uptime_secs: u64,
}

async fn livez() -> Json<LivezResponse> {
    Json(LivezResponse {
        status: "alive",
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
    })
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        crypto_ready: state.master_key.is_some(),
        uptime_secs: state.metrics.uptime_secs(),
    })
}

async fn metrics_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if state.is_production && state.metrics_bearer_token.is_none() {
        return ApiError::new(
            StatusCode::NOT_FOUND,
            "metrics_disabled",
            "metrics endpoint disabled in production when METRICS_BEARER_TOKEN is unset",
        )
        .into_response();
    }
    if let Some(expected) = &state.metrics_bearer_token {
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !expected.verify_authorization_header(auth_header) {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or missing metrics bearer token",
            )
            .into_response();
        }
    }

    let body = state.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

// ─── S2S Authentication Middleware ──────────────────────────────────────────

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn s2s_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let ts_header = req.headers().get(S2S_TIMESTAMP_HEADER);
    let sig_header = req.headers().get(S2S_SIGNATURE_HEADER);

    // (a) Canonical HMAC-SHA256 S2S headers matching Odoo / Go / Python
    if ts_header.is_some() || sig_header.is_some() {
        let Some(ts_str) = ts_header.and_then(|v| v.to_str().ok()) else {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                S2sAuthError::InvalidTimestamp.to_string(),
            )
            .into_response();
        };
        let Some(sig_str) = sig_header.and_then(|v| v.to_str().ok()) else {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                S2sAuthError::InvalidSignature.to_string(),
            )
            .into_response();
        };

        let now_ts = unix_now_secs();
        if let Err(err) = S2sSecret::validate_timestamp(ts_str, now_ts) {
            return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", err.to_string())
                .into_response();
        }

        let ts_owned = ts_str.to_string();
        let sig_owned = sig_str.to_string();
        let (parts, body) = req.into_parts();
        let body_bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "request body exceeds maximum allowed size",
                )
                .into_response();
            }
        };

        let method = parts.method.as_str();
        let path = parts.uri.path();
        if let Err(err) = state.s2s_secret.verify_hmac(
            &ts_owned,
            &sig_owned,
            method,
            path,
            &body_bytes,
            now_ts,
        ) {
            return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", err.to_string())
                .into_response();
        }

        let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
        return next.run(rebuilt).await;
    }

    // (b) Constant-time `Authorization: Bearer <POLO_S2S_SECRET>`
    if let Some(auth_val) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth_val.strip_prefix("Bearer ") {
            if state.s2s_secret.verify_bearer(token) {
                return next.run(req).await;
            }
        }
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            S2sAuthError::InvalidBearerToken.to_string(),
        )
        .into_response();
    }

    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        S2sAuthError::MissingCredentials.to_string(),
    )
    .into_response()
}

// ─── Evidence Endpoints ─────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ScoreRequest {
    #[serde(alias = "evidence")]
    observations: Vec<Observation>,
    #[serde(default = "default_true")]
    dedupe: bool,
}

async fn handle_evidence_score(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScoreRequest>,
) -> Json<Scored> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .evidence_scored_total
        .fetch_add(1, Ordering::Relaxed);
    let scored = if req.dedupe {
        score_evidence_deduped(&req.observations)
    } else {
        score_evidence(&req.observations)
    };
    Json(scored)
}

#[derive(Deserialize)]
struct ScoreBatchItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(alias = "evidence")]
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
struct ScoreBatchRequest {
    items: Vec<ScoreBatchItem>,
    #[serde(default = "default_true")]
    dedupe: bool,
}

#[derive(Serialize)]
struct ScoreBatchResultItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(flatten)]
    scored: Scored,
}

#[derive(Serialize)]
struct ScoreBatchResponse {
    count: usize,
    results: Vec<ScoreBatchResultItem>,
}

async fn handle_evidence_score_batch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScoreBatchRequest>,
) -> Json<ScoreBatchResponse> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let count = req.items.len();
    state
        .metrics
        .evidence_scored_total
        .fetch_add(count as u64, Ordering::Relaxed);

    let dedupe = req.dedupe;
    let results = req
        .items
        .into_iter()
        .map(|item| ScoreBatchResultItem {
            id: item.id,
            scored: if dedupe {
                score_evidence_deduped(&item.observations)
            } else {
                score_evidence(&item.observations)
            },
        })
        .collect();

    Json(ScoreBatchResponse { count, results })
}

#[derive(Deserialize)]
struct NormalizeRequest {
    claim: String,
}

#[derive(Serialize)]
struct NormalizeResponse {
    normalized: String,
    value_hash: String,
}

async fn handle_evidence_normalize(
    State(state): State<Arc<AppState>>,
    Json(req): Json<NormalizeRequest>,
) -> Json<NormalizeResponse> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .claims_normalized_total
        .fetch_add(1, Ordering::Relaxed);
    let normalized = normalize_claim(&req.claim);
    let value_hash = claim_value_hash(&req.claim);
    Json(NormalizeResponse {
        normalized,
        value_hash,
    })
}

#[derive(Deserialize)]
struct NormalizeBatchRequest {
    claims: Vec<String>,
}

#[derive(Serialize)]
struct NormalizeBatchResponse {
    count: usize,
    results: Vec<NormalizeResponse>,
}

async fn handle_evidence_normalize_batch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<NormalizeBatchRequest>,
) -> Json<NormalizeBatchResponse> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let count = req.claims.len();
    state
        .metrics
        .claims_normalized_total
        .fetch_add(count as u64, Ordering::Relaxed);
    let results = req
        .claims
        .into_iter()
        .map(|claim| {
            let normalized = normalize_claim(&claim);
            let value_hash = claim_value_hash(&claim);
            NormalizeResponse {
                normalized,
                value_hash,
            }
        })
        .collect();
    Json(NormalizeBatchResponse { count, results })
}

// ─── Crypto Endpoints ───────────────────────────────────────────────────────

#[derive(Deserialize)]
struct EncryptRequest {
    plaintext: String,
    org_id: String,
}

#[derive(Serialize)]
struct EncryptResponse {
    ciphertext: String,
    was_already_encrypted: bool,
}

async fn handle_crypto_encrypt(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EncryptRequest>,
) -> Result<Json<EncryptResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let was_already_encrypted = is_encrypted(&req.plaintext);
    let ciphertext = key
        .encrypt_pii_field(&req.plaintext, &req.org_id)
        .map_err(ApiError::from_crypto)?;
    state
        .metrics
        .crypto_encrypt_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(EncryptResponse {
        ciphertext,
        was_already_encrypted,
    }))
}

#[derive(Deserialize)]
struct DecryptRequest {
    ciphertext: String,
    org_id: String,
    #[serde(default)]
    field_type: Option<PiiFieldType>,
    #[serde(default)]
    mask_on_error: bool,
}

#[derive(Serialize)]
struct DecryptResponse {
    plaintext: String,
    was_encrypted: bool,
    masked: bool,
}

async fn handle_crypto_decrypt(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DecryptRequest>,
) -> Result<Json<DecryptResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let was_encrypted = is_encrypted(&req.ciphertext);
    state
        .metrics
        .crypto_decrypt_total
        .fetch_add(1, Ordering::Relaxed);

    match key.decrypt_pii_field(&req.ciphertext, &req.org_id) {
        Ok(plaintext) => Ok(Json(DecryptResponse {
            plaintext,
            was_encrypted,
            masked: false,
        })),
        Err(_err) if req.mask_on_error => {
            let mask = req.field_type.unwrap_or(PiiFieldType::Email).mask();
            Ok(Json(DecryptResponse {
                plaintext: mask.to_string(),
                was_encrypted,
                masked: true,
            }))
        }
        Err(err) => Err(ApiError::from_crypto(err)),
    }
}

#[derive(Deserialize)]
struct EmailHashRequest {
    email: String,
    org_id: String,
}

#[derive(Serialize)]
struct EmailHashResponse {
    hash: String,
}

async fn handle_crypto_email_hash(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EmailHashRequest>,
) -> Result<Json<EmailHashResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let hash = key
        .email_hash(&req.email, &req.org_id)
        .map_err(ApiError::from_crypto)?;
    state
        .metrics
        .crypto_email_hash_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(EmailHashResponse { hash }))
}

#[derive(Deserialize)]
struct WrapDekRequest {
    tenant_id: String,
    kid: String,
    #[serde(default)]
    dek_b64: Option<String>,
}

#[derive(Serialize)]
struct WrapDekResponse {
    wrapped_dek: String,
    kid: String,
    key_fingerprint: String,
}

async fn handle_crypto_wrap_dek(
    State(state): State<Arc<AppState>>,
    Json(req): Json<WrapDekRequest>,
) -> Result<Json<WrapDekResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let dek = match req.dek_b64.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            TenantDek::from_b64url(raw).map_err(ApiError::from_crypto)?
        }
        _ => TenantDek::generate(),
    };
    let wrapped_dek = key
        .wrap_dek(&dek, &req.tenant_id, &req.kid)
        .map_err(ApiError::from_crypto)?;
    let key_fingerprint = dek.fingerprint();
    state
        .metrics
        .crypto_encrypt_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(WrapDekResponse {
        wrapped_dek,
        kid: req.kid,
        key_fingerprint,
    }))
}

#[derive(Deserialize)]
struct UnwrapDekRequest {
    wrapped_dek: String,
    tenant_id: String,
}

#[derive(Serialize)]
struct UnwrapDekResponse {
    dek_b64: String,
    kid: String,
    key_fingerprint: String,
}

async fn handle_crypto_unwrap_dek(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UnwrapDekRequest>,
) -> Result<Json<UnwrapDekResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let (dek, kid) = key
        .unwrap_dek(&req.wrapped_dek, &req.tenant_id)
        .map_err(ApiError::from_crypto)?;
    let key_fingerprint = dek.fingerprint();
    let dek_b64 = dek.to_b64url();
    state
        .metrics
        .crypto_decrypt_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(UnwrapDekResponse {
        dek_b64,
        kid,
        key_fingerprint,
    }))
}

#[derive(Deserialize)]
struct EncryptWithDekRequest {
    plaintext: String,
    tenant_id: String,
    model: String,
    field: String,
    wrapped_dek: String,
}

#[derive(Serialize)]
struct EncryptWithDekResponse {
    ciphertext: String,
    kid: String,
    blind_index: String,
}

async fn handle_crypto_encrypt_with_dek(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EncryptWithDekRequest>,
) -> Result<Json<EncryptWithDekResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let (dek, kid) = key
        .unwrap_dek(&req.wrapped_dek, &req.tenant_id)
        .map_err(ApiError::from_crypto)?;
    let ciphertext = dek
        .encrypt_v2(&req.plaintext, &req.tenant_id, &req.model, &req.field, &kid)
        .map_err(ApiError::from_crypto)?;
    let blind_index = dek
        .hmac_blind_index_v2(&req.plaintext, &req.tenant_id)
        .map_err(ApiError::from_crypto)?;
    state
        .metrics
        .crypto_encrypt_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(EncryptWithDekResponse {
        ciphertext,
        kid,
        blind_index,
    }))
}

#[derive(Deserialize)]
struct DecryptWithDekRequest {
    ciphertext: String,
    tenant_id: String,
    model: String,
    field: String,
    wrapped_dek: String,
}

#[derive(Serialize)]
struct DecryptWithDekResponse {
    plaintext: String,
    kid: String,
}

async fn handle_crypto_decrypt_with_dek(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DecryptWithDekRequest>,
) -> Result<Json<DecryptWithDekResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let key = state.require_key()?;
    let (dek, expected_kid) = key
        .unwrap_dek(&req.wrapped_dek, &req.tenant_id)
        .map_err(ApiError::from_crypto)?;
    let (plaintext, actual_kid) = dek
        .decrypt_v2(&req.ciphertext, &req.tenant_id, &req.model, &req.field)
        .map_err(ApiError::from_crypto)?;
    if actual_kid != expected_kid {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "crypto_error",
            "envelope kid does not match wrapped DEK kid",
        ));
    }
    state
        .metrics
        .crypto_decrypt_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(DecryptWithDekResponse {
        plaintext,
        kid: actual_kid,
    }))
}

// ─── CRDT Endpoint ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CrdtCompactRequest {
    /// Base64-encoded Yjs V1 binary updates.
    updates: Vec<String>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    org_id: Option<String>,
}

#[derive(Serialize)]
struct CrdtCompactResponse {
    compacted_update: String,
    state_vector: String,
    updates_merged: usize,
    input_bytes: usize,
    compacted_bytes: usize,
    encrypted: bool,
}

async fn handle_crdt_compact(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CrdtCompactRequest>,
) -> Result<Json<CrdtCompactResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let mut decoded_updates = Vec::with_capacity(req.updates.len());
    for (idx, b64) in req.updates.iter().enumerate() {
        let bytes = BASE64_STD.decode(b64).map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_base64",
                format!("update at index {idx} is not valid base64: {err}"),
            )
        })?;
        decoded_updates.push(bytes);
    }

    let compacted = if req.encrypted {
        let key = state.require_key()?;
        merge_and_compact_encrypted(decoded_updates, key, req.org_id.as_deref())
            .map_err(|err| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "crdt_error", err.to_string()))?
    } else {
        merge_and_compact(decoded_updates)
            .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, "crdt_error", err.to_string()))?
    };

    state
        .metrics
        .crdt_compactions_total
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(CrdtCompactResponse {
        compacted_update: BASE64_STD.encode(&compacted.compacted_update),
        state_vector: BASE64_STD.encode(&compacted.state_vector),
        updates_merged: compacted.updates_merged,
        input_bytes: compacted.input_bytes,
        compacted_bytes: compacted.compacted_bytes,
        encrypted: compacted.encrypted,
    }))
}

// ─── Chunker & PII Scan Endpoints ───────────────────────────────────────────

#[derive(Deserialize)]
struct ChunkerSplitRequest {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    pages: Option<Vec<PageInput>>,
    #[serde(default = "default_max_chars")]
    max_chars: usize,
    #[serde(default = "default_overlap_chars")]
    overlap_chars: usize,
}

fn default_max_chars() -> usize {
    DEFAULT_MAX_CHARS
}

fn default_overlap_chars() -> usize {
    DEFAULT_OVERLAP_CHARS
}

#[derive(Serialize)]
struct ChunkerSplitResponse {
    total_chunks: usize,
    chunks: Vec<TextChunk>,
}

async fn handle_chunker_split(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChunkerSplitRequest>,
) -> Result<Json<ChunkerSplitResponse>, ApiError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let cfg = ChunkConfig {
        max_chars: req.max_chars,
        overlap_chars: req.overlap_chars,
    };

    let chunks = match (req.pages, req.text) {
        (Some(pages), _) => chunk_pages(&pages, cfg),
        (None, Some(text)) => chunk_text(&text, cfg),
        (None, None) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_input",
                "provide either 'text' or 'pages'",
            ))
        }
    }
    .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, "chunker_error", err.to_string()))?;

    let total_chunks = chunks.len();
    state
        .metrics
        .chunks_emitted_total
        .fetch_add(total_chunks as u64, Ordering::Relaxed);

    Ok(Json(ChunkerSplitResponse {
        total_chunks,
        chunks,
    }))
}

#[derive(Deserialize)]
struct PiiScanRequest {
    text: String,
    #[serde(default = "default_true")]
    include_redacted: bool,
}

fn default_true() -> bool {
    true
}

async fn handle_pii_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PiiScanRequest>,
) -> Json<PiiScanResult> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let result = scan_pii(&req.text, req.include_redacted);
    state
        .metrics
        .pii_scans_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .pii_findings_total
        .fetch_add(result.total_findings as u64, Ordering::Relaxed);
    Json(result)
}

// ─── Router & Boot ──────────────────────────────────────────────────────────

pub fn build_router(state: Arc<AppState>) -> Router {
    // Merge (do NOT nest) `/v1/*` routes so `parts.uri.path()` retains the exact `/v1/...`
    // path required by canonical S2S HMAC signing (`<ts>.<METHOD>.<path>.<raw_body>`).
    let v1_routes = Router::new()
        .route("/v1/evidence/score", post(handle_evidence_score))
        .route("/v1/evidence/score-batch", post(handle_evidence_score_batch))
        .route("/v1/evidence/normalize", post(handle_evidence_normalize))
        .route(
            "/v1/evidence/normalize-batch",
            post(handle_evidence_normalize_batch),
        )
        .route("/v1/crypto/encrypt", post(handle_crypto_encrypt))
        .route("/v1/crypto/decrypt", post(handle_crypto_decrypt))
        .route("/v1/crypto/email-hash", post(handle_crypto_email_hash))
        .route("/v1/crypto/wrap-dek", post(handle_crypto_wrap_dek))
        .route("/v1/crypto/unwrap-dek", post(handle_crypto_unwrap_dek))
        .route(
            "/v1/crypto/encrypt-with-dek",
            post(handle_crypto_encrypt_with_dek),
        )
        .route(
            "/v1/crypto/decrypt-with-dek",
            post(handle_crypto_decrypt_with_dek),
        )
        .route("/v1/crdt/compact", post(handle_crdt_compact))
        .route("/v1/chunker/split", post(handle_chunker_split))
        .route("/v1/pii/scan", post(handle_pii_scan))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            s2s_auth_middleware,
        ));

    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(livez))
        .route("/health", get(health))
        .route("/metrics", get(metrics_handler))
        .merge(v1_routes)
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Built-in TCP/HTTP liveness probe (`polo-engine --healthcheck`) so distroless
/// non-root containers need zero `curl`/`sh` binaries.
fn run_healthcheck_cli() -> i32 {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let port: u16 = std::env::var("POLO_ENGINE_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8090);
    let addr: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .expect("valid loopback addr");
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return 1;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET /livez HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return 1;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return 1;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        1
    }
}

fn load_startup_master_key() -> Result<Option<MasterKey>, CryptoError> {
    match std::env::var("PII_ENCRYPTION_MASTER_KEY") {
        Ok(raw) => MasterKey::from_hex(&raw).map(Some),
        Err(_) => {
            if std::env::var("POLO_ENGINE_ALLOW_NO_CRYPTO")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            {
                Ok(None)
            } else {
                Err(CryptoError::MissingEnvVar(
                    "PII_ENCRYPTION_MASTER_KEY".to_string(),
                ))
            }
        }
    }
}

fn load_startup_s2s_secret() -> Result<S2sSecret, S2sSecretError> {
    S2sSecret::from_env("POLO_S2S_SECRET")
}

fn load_metrics_config() -> (Option<MetricsToken>, bool) {
    let is_production = std::env::var("POLO_ENV")
        .map(|v| v.trim().eq_ignore_ascii_case("production"))
        .unwrap_or(false);
    let token = std::env::var("METRICS_BEARER_TOKEN")
        .ok()
        .and_then(MetricsToken::new);
    (token, is_production)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining polo-engine");
}

#[tokio::main]
async fn main() {
    if std::env::args().any(|arg| arg == "--healthcheck") {
        std::process::exit(run_healthcheck_cli());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "polo_engine=info,tower_http=info".into()),
        )
        .json()
        .init();

    let master_key = match load_startup_master_key() {
        Ok(key) => key,
        Err(err) => {
            error!(error = %err, "FATAL: refusing to boot without valid PII_ENCRYPTION_MASTER_KEY");
            std::process::exit(1);
        }
    };

    let s2s_secret = match load_startup_s2s_secret() {
        Ok(secret) => secret,
        Err(err) => {
            error!(error = %err, "FATAL: refusing to boot without valid POLO_S2S_SECRET");
            std::process::exit(1);
        }
    };

    let (metrics_bearer_token, is_production) = load_metrics_config();
    let metrics_auth_mode = match (is_production, metrics_bearer_token.is_some()) {
        (_, true) => "bearer_required",
        (true, false) => "disabled_in_production",
        (false, false) => "open_dev",
    };

    let host = std::env::var("POLO_ENGINE_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("POLO_ENGINE_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8090);

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("valid POLO_ENGINE_HOST:POLO_ENGINE_PORT");

    let state = Arc::new(AppState::new(
        master_key,
        s2s_secret,
        metrics_bearer_token,
        is_production,
    ));
    let app = build_router(state);

    info!(
        %addr,
        version = SERVICE_VERSION,
        is_production,
        metrics_auth_mode,
        "starting polo-engine HTTP server"
    );
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("HTTP server exited with error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;
    use yrs::updates::decoder::Decode;
    use yrs::{Doc, GetString, Text, Transact, Update};

    const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_S2S_SECRET: &str =
        "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";
    const TEST_METRICS_TOKEN: &str =
        "metrics_bearer_token_high_entropy_0123456789abcdef0123456789abcd";

    fn test_s2s_secret() -> S2sSecret {
        S2sSecret::from_raw(TEST_S2S_SECRET).unwrap()
    }

    fn test_app() -> Router {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        build_router(Arc::new(AppState::new(
            Some(key),
            test_s2s_secret(),
            None,
            false,
        )))
    }

    async fn signed_json_post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
        let raw_body = body.to_string();
        let ts = unix_now_secs();
        let sig = test_s2s_secret().sign_request(ts, "POST", uri, raw_body.as_bytes());
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", ts.to_string())
            .header("X-Polo-S2S-Signature", sig)
            .body(Body::from(raw_body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    async fn unsigned_json_post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn health_livez_healthz_and_dev_metrics_endpoints() {
        let app = test_app();

        let live = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/livez")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(live.status(), StatusCode::OK);

        let healthz = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(healthz.status(), StatusCode::OK);
        let hz_bytes = healthz.into_body().collect().await.unwrap().to_bytes();
        let hz_json: Value = serde_json::from_slice(&hz_bytes).unwrap();
        assert_eq!(hz_json["status"], "alive");
        assert_eq!(hz_json["service"], SERVICE_NAME);

        let health = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let h_bytes = health.into_body().collect().await.unwrap().to_bytes();
        let h_json: Value = serde_json::from_slice(&h_bytes).unwrap();
        assert_eq!(h_json["status"], "ok");
        assert_eq!(h_json["crypto_ready"], true);

        let metrics = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        let m_text = String::from_utf8(
            metrics
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(m_text.contains("polo_engine_requests_total"));
        assert!(m_text.contains("polo_engine_evidence_scored_total"));
    }

    #[tokio::test]
    async fn unauthenticated_v1_endpoints_return_401() {
        let app = test_app();

        let cases: &[(&str, Value)] = &[
            (
                "/v1/crypto/decrypt",
                json!({ "ciphertext": "enc:v1:abc:def:ghi", "org_id": "company-7" }),
            ),
            (
                "/v1/crypto/encrypt",
                json!({ "plaintext": "ciso@client.eu", "org_id": "company-7" }),
            ),
            (
                "/v1/crypto/email-hash",
                json!({ "email": "ciso@client.eu", "org_id": "company-7" }),
            ),
            (
                "/v1/crdt/compact",
                json!({ "updates": [], "encrypted": false }),
            ),
            (
                "/v1/evidence/score",
                json!({ "observations": [] }),
            ),
            (
                "/v1/evidence/score-batch",
                json!({ "items": [] }),
            ),
            (
                "/v1/evidence/normalize",
                json!({ "claim": "EU data residency" }),
            ),
            (
                "/v1/chunker/split",
                json!({ "text": "Clause 1.1" }),
            ),
            (
                "/v1/pii/scan",
                json!({ "text": "ops@bidstack.io" }),
            ),
        ];

        for (path, payload) in cases {
            let (status, body) = unsigned_json_post(&app, path, payload.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "expected 401 Unauthorized for unauthenticated POST {path}"
            );
            assert!(
                body.get("error").and_then(Value::as_str).is_some(),
                "expected JSON {{\"error\": ...}} body for {path}, got {body}"
            );
        }
    }

    #[tokio::test]
    async fn s2s_hmac_tampered_expired_and_valid_requests() {
        let app = test_app();
        let uri = "/v1/crypto/encrypt";
        let payload = json!({ "plaintext": "ciso@client.eu", "org_id": "company-7" });
        let raw_body = payload.to_string();
        let now_ts = unix_now_secs();
        let valid_sig = test_s2s_secret().sign_request(now_ts, "POST", uri, raw_body.as_bytes());

        // 1. Tampered HMAC signature -> 401
        let mut tampered_sig = valid_sig.clone().into_bytes();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] = if tampered_sig[last] == b'a' { b'b' } else { b'a' };
        let tampered_sig = String::from_utf8(tampered_sig).unwrap();
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", now_ts.to_string())
            .header("X-Polo-S2S-Signature", tampered_sig)
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Tampered body after signing -> 401
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", now_ts.to_string())
            .header("X-Polo-S2S-Signature", valid_sig.clone())
            .body(Body::from(
                json!({ "plaintext": "tampered@client.eu", "org_id": "company-7" }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Expired timestamp (>300s old) -> 401
        let stale_ts = now_ts - 301;
        let stale_sig =
            test_s2s_secret().sign_request(stale_ts, "POST", uri, raw_body.as_bytes());
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", stale_ts.to_string())
            .header("X-Polo-S2S-Signature", stale_sig)
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 4. Far-future timestamp (>300s ahead) -> 401
        let future_ts = now_ts + 301;
        let future_sig =
            test_s2s_secret().sign_request(future_ts, "POST", uri, raw_body.as_bytes());
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", future_ts.to_string())
            .header("X-Polo-S2S-Signature", future_sig)
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 5. Missing sha256= prefix -> 401
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", now_ts.to_string())
            .header("X-Polo-S2S-Signature", &valid_sig[7..])
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 6. Valid HMAC-signed request -> 200 OK
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", now_ts.to_string())
            .header("X-Polo-S2S-Signature", valid_sig)
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let ok_json: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(ok_json["ciphertext"].as_str().unwrap().starts_with("enc:v1:"));

        // 7. Invalid Bearer token -> 401
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("Authorization", "Bearer wrong-token")
            .body(Body::from(raw_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 8. Valid Bearer POLO_S2S_SECRET -> 200 OK
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("Authorization", format!("Bearer {TEST_S2S_SECRET}"))
            .body(Body::from(raw_body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_bearer_auth_and_production_fail_closed() {
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();

        // 1. Configured METRICS_BEARER_TOKEN enforces Bearer auth
        let guarded_app = build_router(Arc::new(AppState::new(
            Some(key.clone()),
            test_s2s_secret(),
            MetricsToken::new(TEST_METRICS_TOKEN),
            true,
        )));

        let no_auth = guarded_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_auth = guarded_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .header("Authorization", "Bearer wrong-metrics-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);

        let ok_auth = guarded_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .header("Authorization", format!("Bearer {TEST_METRICS_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_auth.status(), StatusCode::OK);
        let m_text = String::from_utf8(
            ok_auth
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(m_text.contains("polo_engine_requests_total"));

        // /healthz remains 200 OK without auth even in production
        let healthz = guarded_app
            .oneshot(
                HttpRequest::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(healthz.status(), StatusCode::OK);

        // 2. POLO_ENV=production without METRICS_BEARER_TOKEN fails closed (404 Not Found)
        let prod_no_token_app = build_router(Arc::new(AppState::new(
            Some(key),
            test_s2s_secret(),
            None,
            true,
        )));
        let disabled = prod_no_token_app
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn evidence_score_batch_and_normalize_http() {
        let app = test_app();

        let (status, scored) = signed_json_post(
            &app,
            "/v1/evidence/score",
            json!({
                "observations": [
                    { "kind": "proposal.prior-submission", "detail": "2025 bid §3.1" },
                    { "kind": "compliance.certificate-on-file", "detail": "ISO 27001 cert" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scored["band"], "VERIFIED");
        assert_eq!(scored["confidence_bps"], 9600);

        let (status, batch) = signed_json_post(
            &app,
            "/v1/evidence/score-batch",
            json!({
                "items": [
                    { "id": "req-1", "observations": [{ "kind": "rfp.stated-in-document", "detail": "p.4" }] },
                    { "id": "req-2", "observations": [{ "kind": "rfp.stated-in-document", "detail": "p.4" }, { "kind": "contradiction", "detail": "amendment 1 revokes clause" }] }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(batch["count"], 2);
        assert_eq!(batch["results"][0]["band"], "VERIFIED");
        assert_eq!(batch["results"][1]["band"], "POSSIBLE");
        assert_eq!(batch["results"][1]["confidence_bps"], 4500);

        let (status, norm) = signed_json_post(
            &app,
            "/v1/evidence/normalize",
            json!({ "claim": "We process data in EU/EEA!" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(norm["normalized"], "we process data in eu eea");
        assert_eq!(norm["value_hash"].as_str().unwrap().len(), 64);
    }

    #[tokio::test]
    async fn crypto_http_endpoints_roundtrip_and_fail_closed() {
        let app = test_app();

        let (status, enc) = signed_json_post(
            &app,
            "/v1/crypto/encrypt",
            json!({ "plaintext": "ciso@client.eu", "org_id": "company-7" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let ct = enc["ciphertext"].as_str().unwrap().to_string();
        assert!(ct.starts_with("enc:v1:"));

        let (status, dec) = signed_json_post(
            &app,
            "/v1/crypto/decrypt",
            json!({ "ciphertext": ct, "org_id": "company-7" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(dec["plaintext"], "ciso@client.eu");
        assert_eq!(dec["masked"], false);

        // Wrong org fails strict decrypt with 422
        let (status, _) = signed_json_post(
            &app,
            "/v1/crypto/decrypt",
            json!({ "ciphertext": ct, "org_id": "company-999" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // Wrong org with mask_on_error returns mask
        let (status, masked) = signed_json_post(
            &app,
            "/v1/crypto/decrypt",
            json!({
                "ciphertext": ct,
                "org_id": "company-999",
                "field_type": "email",
                "mask_on_error": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(masked["plaintext"], "***@***.***");
        assert_eq!(masked["masked"], true);

        let (status, hashed) = signed_json_post(
            &app,
            "/v1/crypto/email-hash",
            json!({ "email": "  CISO@Client.EU ", "org_id": "company-7" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hashed["hash"].as_str().unwrap().len(), 64);
    }

    #[tokio::test]
    async fn crdt_chunker_and_pii_scan_http_endpoints() {
        let app = test_app();

        // Build two Yjs updates
        let doc = Doc::new();
        let text = doc.get_or_insert_text("section");
        let u1 = {
            let mut txn = doc.transact_mut();
            text.push(&mut txn, "Hello ");
            txn.encode_update_v1()
        };
        let u2 = {
            let mut txn = doc.transact_mut();
            text.push(&mut txn, "Odoo 18!");
            txn.encode_update_v1()
        };

        let (status, compact) = signed_json_post(
            &app,
            "/v1/crdt/compact",
            json!({
                "updates": [BASE64_STD.encode(&u1), BASE64_STD.encode(&u2)],
                "encrypted": false
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(compact["updates_merged"], 2);
        let merged_bytes = BASE64_STD
            .decode(compact["compacted_update"].as_str().unwrap())
            .unwrap();
        let check_doc = Doc::new();
        {
            let mut txn = check_doc.transact_mut();
            txn.apply_update(Update::decode_v1(&merged_bytes).unwrap())
                .unwrap();
        }
        assert_eq!(
            check_doc
                .get_or_insert_text("section")
                .get_string(&check_doc.transact()),
            "Hello Odoo 18!"
        );

        let (status, split) = signed_json_post(
            &app,
            "/v1/chunker/split",
            json!({
                "pages": [
                    { "page_number": 1, "text": "Clause 1.1: The vendor must comply with GDPR Art. 28." },
                    { "page_number": 2, "text": "Clause 2.1: Encryption at rest must use AES-256-GCM." }
                ],
                "max_chars": 80,
                "overlap_chars": 15
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(split["total_chunks"], 2);
        assert_eq!(split["chunks"][0]["page_start"], 1);
        assert_eq!(split["chunks"][1]["page_end"], 2);

        let (status, scan) = signed_json_post(
            &app,
            "/v1/pii/scan",
            json!({ "text": "Email ops@bidstack.io with token ghp_1234567890abcdefghijklmnopQRSTUV" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scan["has_pii"], true);
        assert_eq!(scan["total_findings"], 2);
        assert!(scan["redacted_text"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:EMAIL]"));
        assert!(scan["redacted_text"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:API_KEY]"));
    }

    #[tokio::test]
    async fn encrypted_crdt_compact_http_and_fail_closed_when_crypto_disabled() {
        // 1. Encrypted CRDT roundtrip with valid MasterKey
        let key = MasterKey::from_hex(TEST_KEY_HEX).unwrap();
        let app = build_router(Arc::new(AppState::new(
            Some(key.clone()),
            test_s2s_secret(),
            None,
            false,
        )));

        let doc = Doc::new();
        let text = doc.get_or_insert_text("body");
        let u1 = {
            let mut txn = doc.transact_mut();
            text.push(&mut txn, "Confidential bid pricing: ");
            txn.encode_update_v1()
        };
        let u2 = {
            let mut txn = doc.transact_mut();
            text.push(&mut txn, "EUR 420,000");
            txn.encode_update_v1()
        };

        let enc1 = key.encrypt_bytes(&u1, Some("company-12")).unwrap();
        let enc2 = key.encrypt_bytes(&u2, Some("company-12")).unwrap();

        let (status, compact) = signed_json_post(
            &app,
            "/v1/crdt/compact",
            json!({
                "updates": [BASE64_STD.encode(&enc1), BASE64_STD.encode(&enc2)],
                "encrypted": true,
                "org_id": "company-12"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(compact["encrypted"], true);
        assert_eq!(compact["updates_merged"], 2);

        let enc_merged = BASE64_STD
            .decode(compact["compacted_update"].as_str().unwrap())
            .unwrap();
        let plain_merged = key.decrypt_bytes(&enc_merged, Some("company-12")).unwrap();
        let restored = Doc::new();
        {
            let mut txn = restored.transact_mut();
            txn.apply_update(Update::decode_v1(&plain_merged).unwrap())
                .unwrap();
        }
        assert_eq!(
            restored
                .get_or_insert_text("body")
                .get_string(&restored.transact()),
            "Confidential bid pricing: EUR 420,000"
        );

        // 2. Fail-closed 503 when MasterKey is absent (never silent fallback)
        let no_crypto_app = build_router(Arc::new(AppState::new(
            None,
            test_s2s_secret(),
            None,
            false,
        )));
        let (status, err_body) = signed_json_post(
            &no_crypto_app,
            "/v1/crypto/encrypt",
            json!({ "plaintext": "secret@corp.eu", "org_id": "org-1" }),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err_body["error"], "crypto_unavailable");

        // 3. Invalid chunker config returns 400
        let (status, err_body) = signed_json_post(
            &app,
            "/v1/chunker/split",
            json!({ "text": "hello world", "max_chars": 100, "overlap_chars": 100 }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err_body["error"], "chunker_error");
    }

    #[tokio::test]
    async fn byok_v2_dek_wrap_encrypt_decrypt_and_aad_isolation_http() {
        let app = test_app();

        // 1. Wrap a freshly generated DEK for Tenant A
        let (status, wrapped) = signed_json_post(
            &app,
            "/v1/crypto/wrap-dek",
            json!({ "tenant_id": "bank-tenant-alpha", "kid": "dek-2026-v1" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let wrapped_dek = wrapped["wrapped_dek"].as_str().unwrap().to_string();
        assert!(wrapped_dek.starts_with("enc:dek:v2:dek-2026-v1:"));

        // 2. Unwrap succeeds for Tenant A, fails 422 for Tenant B
        let (status, unwrapped) = signed_json_post(
            &app,
            "/v1/crypto/unwrap-dek",
            json!({ "wrapped_dek": wrapped_dek, "tenant_id": "bank-tenant-alpha" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(unwrapped["kid"], "dek-2026-v1");
        assert_eq!(unwrapped["key_fingerprint"], wrapped["key_fingerprint"]);

        let (status, _) = signed_json_post(
            &app,
            "/v1/crypto/unwrap-dek",
            json!({ "wrapped_dek": wrapped_dek, "tenant_id": "bank-tenant-beta" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // 3. Encrypt PII field with AAD binding (tenant + model + field + kid)
        let (status, enc) = signed_json_post(
            &app,
            "/v1/crypto/encrypt-with-dek",
            json!({
                "plaintext": "ciso@ubs-demo.ch",
                "tenant_id": "bank-tenant-alpha",
                "model": "polo.booking",
                "field": "attendee_email_enc",
                "wrapped_dek": wrapped_dek
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let ct = enc["ciphertext"].as_str().unwrap().to_string();
        assert!(ct.starts_with("enc:v2:dek-2026-v1:"));
        assert_eq!(enc["blind_index"].as_str().unwrap().len(), 64);

        // 4. Decrypt succeeds with exact AAD
        let (status, dec) = signed_json_post(
            &app,
            "/v1/crypto/decrypt-with-dek",
            json!({
                "ciphertext": ct,
                "tenant_id": "bank-tenant-alpha",
                "model": "polo.booking",
                "field": "attendee_email_enc",
                "wrapped_dek": wrapped_dek
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(dec["plaintext"], "ciso@ubs-demo.ch");

        // 5. Field swap attack (different field AAD) fails 422
        let (status, _) = signed_json_post(
            &app,
            "/v1/crypto/decrypt-with-dek",
            json!({
                "ciphertext": ct,
                "tenant_id": "bank-tenant-alpha",
                "model": "polo.booking",
                "field": "attendee_phone_enc",
                "wrapped_dek": wrapped_dek
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // 6. Plaintext passthrough attack fails 400
        let (status, _) = signed_json_post(
            &app,
            "/v1/crypto/decrypt-with-dek",
            json!({
                "ciphertext": "plaintext@not-encrypted.ch",
                "tenant_id": "bank-tenant-alpha",
                "model": "polo.booking",
                "field": "attendee_email_enc",
                "wrapped_dek": wrapped_dek
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn evidence_normalize_batch_and_smuggled_confidence_rejected_http() {
        let app = test_app();

        // Batch claim normalization
        let (status, batch) = signed_json_post(
            &app,
            "/v1/evidence/normalize-batch",
            json!({ "claims": ["We host in EU/EEA!", "WE HOST IN EU EEA"] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(batch["count"], 2);
        assert_eq!(
            batch["results"][0]["value_hash"],
            batch["results"][1]["value_hash"]
        );

        // Smuggled confidence field rejected with 422 by serde(deny_unknown_fields)
        let uri = "/v1/evidence/score";
        let raw_body = json!({
            "observations": [{
                "kind": "similar-requirement-only",
                "detail": "fake high confidence",
                "confidence": 0.99
            }]
        })
        .to_string();
        let ts = unix_now_secs();
        let sig = test_s2s_secret().sign_request(ts, "POST", uri, raw_body.as_bytes());
        let req = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-Polo-S2S-Timestamp", ts.to_string())
            .header("X-Polo-S2S-Signature", sig)
            .body(Body::from(raw_body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
