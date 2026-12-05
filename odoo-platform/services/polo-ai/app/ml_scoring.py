"""Real Python Predictive ML Lead & Deal Scoring using scikit-learn."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

import numpy as np
from pydantic import BaseModel, Field
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES: tuple[str, ...] = (
    "log_value_micros",
    "stage_index",
    "days_in_stage",
    "decision_unit_size",
    "has_champion",
    "bid_score",
    "activity_count",
    "competitor_count",
    "industry_win_rate",
)

AlgorithmName = Literal["logistic_regression", "gradient_boosting"]


class OpportunityFeatureInput(BaseModel):
    """Canonical feature record extracted from Odoo crm.lead / polo.bid.opportunity."""

    record_id: str | None = None
    value_micros: int = Field(default=0, ge=0)
    stage_index: int = Field(default=0, ge=0, le=10)
    days_in_stage: float = Field(default=0.0, ge=0.0)
    decision_unit_size: int = Field(default=1, ge=0)
    has_champion: bool = False
    bid_score: float = Field(default=50.0, ge=0.0, le=100.0)
    activity_count: int = Field(default=0, ge=0)
    competitor_count: int = Field(default=0, ge=0)
    industry_win_rate: float = Field(default=0.30, ge=0.0, le=1.0)


class TrainingRecord(OpportunityFeatureInput):
    """Labeled historical opportunity (won=1, lost=0)."""

    won: int = Field(ge=0, le=1)


class FeatureImportance(BaseModel):
    feature: str
    importance: float
    direction: Literal["positive", "negative", "neutral"] = "neutral"


class TrainModelRequest(BaseModel):
    org_id: str
    algorithm: AlgorithmName = "logistic_regression"
    records: list[TrainingRecord] = Field(min_length=6)
    random_state: int = 42


class TrainedModelMetadata(BaseModel):
    org_id: str
    model_version: str
    algorithm: AlgorithmName
    feature_names: list[str]
    sample_count: int
    positive_rate: float
    roc_auc: float
    brier_score: float
    accuracy: float
    feature_importances: list[FeatureImportance]
    trained_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class PredictRequest(BaseModel):
    org_id: str
    records: list[OpportunityFeatureInput] = Field(min_length=1)
    model_version: str | None = None


class PredictionDriver(BaseModel):
    feature: str
    contribution: float


class PredictionItem(BaseModel):
    record_id: str | None = None
    win_probability: float = Field(ge=0.0, le=1.0)
    score_bps: int = Field(ge=0, le=10000)
    confidence_tier: Literal["high", "medium", "low"]
    top_drivers: list[PredictionDriver]


class PredictResponse(BaseModel):
    org_id: str
    model_version: str
    algorithm: AlgorithmName
    predictions: list[PredictionItem]


def extract_feature_vector(rec: OpportunityFeatureInput) -> list[float]:
    """Deterministically transform raw CRM/Bid opportunity fields into ML feature vector."""
    # Log1p on USD/EUR currency units (micros / 1e6) stabilizes wide deal-size ranges.
    log_val = math.log1p(max(0, rec.value_micros) / 1_000_000.0)
    return [
        round(log_val, 8),
        float(rec.stage_index),
        float(rec.days_in_stage),
        float(rec.decision_unit_size),
        1.0 if rec.has_champion else 0.0,
        float(rec.bid_score) / 100.0,
        float(rec.activity_count),
        float(rec.competitor_count),
        float(rec.industry_win_rate),
    ]


def _build_matrix(records: list[OpportunityFeatureInput] | list[TrainingRecord]) -> np.ndarray:
    return np.asarray([extract_feature_vector(r) for r in records], dtype=np.float64)


def _compute_content_addressed_version(
    *,
    algorithm: AlgorithmName,
    random_state: int,
    X: np.ndarray,
    y: np.ndarray,
    param_fingerprint: list[float],
) -> str:
    """Deterministic SHA-256 model_version over sorted dataset + algorithm + fitted weights."""
    rows = sorted(
        (
            [round(float(v), 6) for v in row.tolist()],
            int(label),
        )
        for row, label in zip(X, y, strict=True)
    )
    canonical = {
        "algorithm": algorithm,
        "features": list(FEATURE_NAMES),
        "random_state": random_state,
        "dataset": rows,
        "params": [round(float(p), 6) for p in param_fingerprint],
    }
    blob = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"sha256:{hashlib.sha256(blob).hexdigest()}"


def _make_estimator(algorithm: AlgorithmName, random_state: int) -> Any:
    if algorithm == "logistic_regression":
        return Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        C=1.0,
                        max_iter=1000,
                        random_state=random_state,
                        solver="lbfgs",
                    ),
                ),
            ]
        )
    if algorithm == "gradient_boosting":
        return GradientBoostingClassifier(
            n_estimators=60,
            learning_rate=0.08,
            max_depth=3,
            random_state=random_state,
        )
    raise ValueError(f"Unsupported algorithm: {algorithm}")


def _extract_importances(algorithm: AlgorithmName, estimator: Any) -> tuple[list[FeatureImportance], list[float]]:
    if algorithm == "logistic_regression":
        clf: LogisticRegression = estimator.named_steps["clf"]
        coefs = clf.coef_[0].tolist()
        abs_sum = sum(abs(c) for c in coefs) or 1.0
        importances = [
            FeatureImportance(
                feature=name,
                importance=round(abs(c) / abs_sum, 6),
                direction="positive" if c > 1e-6 else ("negative" if c < -1e-6 else "neutral"),
            )
            for name, c in zip(FEATURE_NAMES, coefs, strict=True)
        ]
        importances.sort(key=lambda item: (-item.importance, item.feature))
        return importances, [float(c) for c in coefs] + [float(clf.intercept_[0])]

    raw_imp = estimator.feature_importances_.tolist()
    total = sum(raw_imp) or 1.0
    importances = [
        FeatureImportance(
            feature=name,
            importance=round(val / total, 6),
            direction="positive" if val > 0 else "neutral",
        )
        for name, val in zip(FEATURE_NAMES, raw_imp, strict=True)
    ]
    importances.sort(key=lambda item: (-item.importance, item.feature))
    return importances, [float(v) for v in raw_imp]


@dataclass
class _StoredModel:
    metadata: TrainedModelMetadata
    estimator: Any
    feature_means: np.ndarray
    feature_stds: np.ndarray


class PredictiveScoringService:
    """Org-isolated scikit-learn predictive scoring engine with content-addressed versioning."""

    def __init__(self) -> None:
        # org_id -> {model_version -> _StoredModel}
        self._models: dict[str, dict[str, _StoredModel]] = {}
        self._latest_version: dict[str, str] = {}

    def train_model(self, req: TrainModelRequest) -> TrainedModelMetadata:
        """Train LogisticRegression or GradientBoostingClassifier and compute real evaluation metrics."""
        # Sort records canonically before fitting so row permutation does not alter model_version!
        canonical_records = sorted(
            req.records,
            key=lambda r: (extract_feature_vector(r), int(r.won)),
        )
        X = _build_matrix(canonical_records)
        y = np.asarray([int(r.won) for r in canonical_records], dtype=np.int64)

        unique_classes, counts = np.unique(y, return_counts=True)
        if len(unique_classes) < 2:
            raise ValueError("Training requires examples of both classes (won=1 and won=0).")

        estimator = _make_estimator(req.algorithm, req.random_state)
        estimator.fit(X, y)

        # Evaluate via stratified CV when minority class allows >=2 folds; else in-sample probabilities.
        min_class_count = int(counts.min())
        if min_class_count >= 3 and len(y) >= 10:
            n_splits = min(5, min_class_count)
            cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=req.random_state)
            probs = cross_val_predict(
                _make_estimator(req.algorithm, req.random_state),
                X,
                y,
                cv=cv,
                method="predict_proba",
            )[:, 1]
        else:
            probs = estimator.predict_proba(X)[:, 1]

        probs = np.clip(probs, 0.0, 1.0)
        roc_auc = float(roc_auc_score(y, probs))
        brier = float(brier_score_loss(y, probs))
        acc = float(accuracy_score(y, (probs >= 0.5).astype(int)))

        importances, param_fp = _extract_importances(req.algorithm, estimator)
        version = _compute_content_addressed_version(
            algorithm=req.algorithm,
            random_state=req.random_state,
            X=X,
            y=y,
            param_fingerprint=param_fp,
        )

        meta = TrainedModelMetadata(
            org_id=req.org_id,
            model_version=version,
            algorithm=req.algorithm,
            feature_names=list(FEATURE_NAMES),
            sample_count=int(len(y)),
            positive_rate=round(float(y.mean()), 6),
            roc_auc=round(roc_auc, 6),
            brier_score=round(brier, 6),
            accuracy=round(acc, 6),
            feature_importances=importances,
        )

        stds = X.std(axis=0)
        stds[stds == 0.0] = 1.0
        stored = _StoredModel(
            metadata=meta,
            estimator=estimator,
            feature_means=X.mean(axis=0),
            feature_stds=stds,
        )
        self._models.setdefault(req.org_id, {})[version] = stored
        self._latest_version[req.org_id] = version
        return meta

    def predict(self, req: PredictRequest) -> PredictResponse:
        """Run calibrated win-probability inference against org's trained model."""
        org_models = self._models.get(req.org_id)
        if not org_models:
            raise LookupError(f"No trained predictive model found for org '{req.org_id}'.")

        version = req.model_version or self._latest_version[req.org_id]
        stored = org_models.get(version)
        if stored is None:
            raise LookupError(f"Model version '{version}' not found for org '{req.org_id}'.")

        X = _build_matrix(req.records)
        raw_probs = np.clip(stored.estimator.predict_proba(X)[:, 1], 0.0, 1.0)

        # Compute per-record local feature contributions for explainability.
        algo = stored.metadata.algorithm
        if algo == "logistic_regression":
            scaler: StandardScaler = stored.estimator.named_steps["scaler"]
            coefs: np.ndarray = stored.estimator.named_steps["clf"].coef_[0]
            X_scaled = scaler.transform(X)
            contrib_matrix = X_scaled * coefs
        else:
            imp_vec = np.asarray(stored.estimator.feature_importances_, dtype=np.float64)
            z_scores = (X - stored.feature_means) / stored.feature_stds
            contrib_matrix = z_scores * imp_vec

        items: list[PredictionItem] = []
        for idx, rec in enumerate(req.records):
            prob = float(raw_probs[idx])
            bps = int(round(prob * 10_000))
            tier: Literal["high", "medium", "low"] = (
                "high" if prob >= 0.70 else ("medium" if prob >= 0.40 else "low")
            )
            row_contribs = [
                PredictionDriver(feature=name, contribution=round(float(val), 6))
                for name, val in zip(FEATURE_NAMES, contrib_matrix[idx].tolist(), strict=True)
            ]
            row_contribs.sort(key=lambda d: (-abs(d.contribution), d.feature))
            items.append(
                PredictionItem(
                    record_id=rec.record_id,
                    win_probability=round(prob, 6),
                    score_bps=bps,
                    confidence_tier=tier,
                    top_drivers=row_contribs[:3],
                )
            )

        return PredictResponse(
            org_id=req.org_id,
            model_version=stored.metadata.model_version,
            algorithm=stored.metadata.algorithm,
            predictions=items,
        )
