"""Reusable malware prediction service for EMBER v2."""

from pathlib import Path

import joblib
import numpy as np

from app.ml.ember_vectorizer import vectorize_record
from app.ml.pe_feature_extractor import extract_feature_vector


ROOT = Path(__file__).resolve().parents[3]
MODEL_PATH = ROOT / "models" / "ember_random_forest.joblib"

MODEL_NAME = "EMBER2018 v2 Random Forest"
THRESHOLD = 0.5
FEATURE_COUNT = 2381

_MODEL = None


def load_model():
    """Load and validate the trained model once."""
    global _MODEL

    if _MODEL is None:
        if not MODEL_PATH.is_file():
            raise FileNotFoundError(
                f"Trained model not found: {MODEL_PATH}"
            )

        model = joblib.load(MODEL_PATH)

        if model.n_features_in_ != FEATURE_COUNT:
            raise ValueError(
                f"Expected {FEATURE_COUNT} features, "
                f"got {model.n_features_in_}"
            )

        _MODEL = model

    return _MODEL


def _predict_vector(vector):
    """Generate a prediction from an EMBER feature vector."""

    model = load_model()

    features = np.asarray(
        vector,
        dtype=np.float32,
    ).reshape(1, -1)

    if features.shape[1] != model.n_features_in_:
        raise ValueError(
            "Feature dimension does not match the model."
        )

    if not np.isfinite(features).all():
        raise ValueError("Features contain invalid values.")

    probabilities = model.predict_proba(features)[0]
    malicious_index = list(model.classes_).index(1)

    malicious_score = float(
        probabilities[malicious_index]
    )

    predicted_label = int(
        malicious_score >= THRESHOLD
    )

    return {
        "model": MODEL_NAME,
        "prediction": (
            "malicious" if predicted_label == 1 else "benign"
        ),
        "predicted_label": predicted_label,
        "malicious_score": round(malicious_score, 6),
        "threshold": THRESHOLD,
        "feature_count": int(features.shape[1]),
    }


def predict_record(record):
    """Predict from a pre-extracted EMBER feature record."""

    vector = vectorize_record(record)
    return _predict_vector(vector)


def predict_bytes(bytez):
    """Extract EMBER-compatible features and predict from raw PE bytes."""

    vector = extract_feature_vector(bytez)
    result = _predict_vector(vector)

    result["input_type"] = "raw_pe_bytes"

    return result