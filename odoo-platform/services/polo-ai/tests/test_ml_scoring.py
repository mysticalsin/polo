"""Tests for real scikit-learn Predictive ML training, deterministic versioning & inference."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.ml_scoring import (
    FEATURE_NAMES,
    OpportunityFeatureInput,
    PredictiveScoringService,
    PredictRequest,
    TrainingRecord,
    TrainModelRequest,
)


def _sample_training_dataset() -> list[TrainingRecord]:
    """Synthetic yet realistic B2B Pre-Sales opportunity dataset (24 labeled deals)."""
    wins = [
        TrainingRecord(
            record_id=f"win-{i}",
            value_micros=(180_000 + i * 25_000) * 1_000_000,
            stage_index=4 if i % 2 == 0 else 5,
            days_in_stage=8.0 + i,
            decision_unit_size=4 + (i % 3),
            has_champion=True,
            bid_score=78.0 + (i % 18),
            activity_count=18 + i * 2,
            competitor_count=1 + (i % 2),
            industry_win_rate=0.42 + (i % 4) * 0.03,
            won=1,
        )
        for i in range(12)
    ]
    losses = [
        TrainingRecord(
            record_id=f"loss-{i}",
            value_micros=(90_000 + i * 15_000) * 1_000_000,
            stage_index=1 + (i % 2),
            days_in_stage=42.0 + i * 3,
            decision_unit_size=1 + (i % 2),
            has_champion=False,
            bid_score=32.0 + (i % 15),
            activity_count=2 + (i % 4),
            competitor_count=4 + (i % 3),
            industry_win_rate=0.18 + (i % 3) * 0.02,
            won=0,
        )
        for i in range(12)
    ]
    return wins + losses


@pytest.mark.parametrize("algorithm", ["logistic_regression", "gradient_boosting"])
def test_ml_train_deterministic_version_and_calibrated_predict(algorithm: str) -> None:
    svc = PredictiveScoringService()
    records = _sample_training_dataset()

    meta1 = svc.train_model(
        TrainModelRequest(org_id="org-acme", algorithm=algorithm, records=records)  # type: ignore[arg-type]
    )
    # Reversed row order MUST yield the exact same content-addressed SHA-256 model_version!
    meta2 = svc.train_model(
        TrainModelRequest(
            org_id="org-acme",
            algorithm=algorithm,  # type: ignore[arg-type]
            records=list(reversed(records)),
        )
    )

    assert meta1.model_version.startswith("sha256:")
    assert len(meta1.model_version) == len("sha256:") + 64
    assert meta1.model_version == meta2.model_version
    assert meta1.sample_count == 24
    assert meta1.positive_rate == pytest.approx(0.5)
    assert 0.85 <= meta1.roc_auc <= 1.0
    assert 0.0 <= meta1.brier_score <= 0.30
    assert len(meta1.feature_importances) == len(FEATURE_NAMES)
    assert sum(fi.importance for fi in meta1.feature_importances) == pytest.approx(1.0, abs=1e-3)

    # Modifying a single label changes content-addressed model_version!
    tweaked = [r.model_copy(deep=True) for r in records]
    tweaked[0].won = 0
    meta_tweaked = svc.train_model(
        TrainModelRequest(org_id="org-acme", algorithm=algorithm, records=tweaked)  # type: ignore[arg-type]
    )
    assert meta_tweaked.model_version != meta1.model_version

    # Live inference against original model version
    pred = svc.predict(
        PredictRequest(
            org_id="org-acme",
            model_version=meta1.model_version,
            records=[
                OpportunityFeatureInput(
                    record_id="opp-strong",
                    value_micros=250_000 * 1_000_000,
                    stage_index=5,
                    days_in_stage=7.0,
                    decision_unit_size=5,
                    has_champion=True,
                    bid_score=91.0,
                    activity_count=28,
                    competitor_count=1,
                    industry_win_rate=0.48,
                ),
                OpportunityFeatureInput(
                    record_id="opp-weak",
                    value_micros=60_000 * 1_000_000,
                    stage_index=1,
                    days_in_stage=65.0,
                    decision_unit_size=1,
                    has_champion=False,
                    bid_score=24.0,
                    activity_count=1,
                    competitor_count=6,
                    industry_win_rate=0.15,
                ),
            ],
        )
    )
    assert pred.model_version == meta1.model_version
    assert len(pred.predictions) == 2
    strong, weak = pred.predictions[0], pred.predictions[1]
    assert 0.0 <= strong.win_probability <= 1.0
    assert 0.0 <= weak.win_probability <= 1.0
    assert strong.win_probability > 0.70
    assert weak.win_probability < 0.30
    assert strong.win_probability > weak.win_probability
    assert len(strong.top_drivers) == 3

    # Tenant isolation: org-other cannot query org-acme's model
    with pytest.raises(LookupError):
        svc.predict(
            PredictRequest(
                org_id="org-other",
                records=[OpportunityFeatureInput(record_id="x")],
            )
        )


def test_ml_http_train_and_predict_endpoints(api_client: TestClient) -> None:
    payload = {
        "org_id": "org-acme",
        "algorithm": "logistic_regression",
        "records": [r.model_dump() for r in _sample_training_dataset()],
    }
    train_resp = api_client.post("/v1/ml/train", json=payload)
    assert train_resp.status_code == 200
    meta = train_resp.json()
    assert meta["model_version"].startswith("sha256:")
    assert meta["roc_auc"] >= 0.85

    pred_resp = api_client.post(
        "/v1/ml/predict",
        json={
            "org_id": "org-acme",
            "records": [
                {
                    "record_id": "opp-900",
                    "value_micros": 300000000000,
                    "stage_index": 4,
                    "days_in_stage": 10.0,
                    "decision_unit_size": 4,
                    "has_champion": True,
                    "bid_score": 88.0,
                    "activity_count": 24,
                    "competitor_count": 1,
                    "industry_win_rate": 0.45,
                }
            ],
        },
    )
    assert pred_resp.status_code == 200
    body = pred_resp.json()
    assert body["model_version"] == meta["model_version"]
    assert 0.0 <= body["predictions"][0]["win_probability"] <= 1.0
    assert body["predictions"][0]["confidence_tier"] == "high"
