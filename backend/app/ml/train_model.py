
"""Train and evaluate the ThreatLens EMBER Random Forest baseline."""

import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = ROOT / "data" / "ml" / "processed"
MODEL_DIR = ROOT / "models"

RANDOM_STATE = 42
SAMPLES_PER_CLASS = 50_000


def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading disk-backed datasets...")

    X_train = np.load(
        DATA_DIR / "X_train.npy",
        mmap_mode="r",
    )
    y_train = np.load(
        DATA_DIR / "y_train.npy",
        mmap_mode="r",
    )

    X_test = np.load(
        DATA_DIR / "X_test.npy",
        mmap_mode="r",
    )
    y_test = np.load(
        DATA_DIR / "y_test.npy",
        mmap_mode="r",
    )

    print("Training shape:", X_train.shape)
    print("Testing shape:", X_test.shape)

    rng = np.random.default_rng(RANDOM_STATE)

    selected_indices = []

    for label in (0, 1):
        class_indices = np.flatnonzero(y_train == label)

        if len(class_indices) < SAMPLES_PER_CLASS:
            raise ValueError(
                f"Not enough training samples for label {label}"
            )

        selected = rng.choice(
            class_indices,
            size=SAMPLES_PER_CLASS,
            replace=False,
        )

        selected_indices.append(selected)

    selected_indices = np.concatenate(selected_indices)
    rng.shuffle(selected_indices)

    print("\nPreparing balanced training sample...")

    X_sample = np.asarray(
        X_train[selected_indices],
        dtype=np.float32,
    )
    y_sample = np.asarray(y_train[selected_indices])

    print("Sample shape:", X_sample.shape)
    print("Sample labels:", np.unique(
        y_sample,
        return_counts=True,
    ))

    print("\nTraining Random Forest...")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=2,
        verbose=1,
    )

    model.fit(X_sample, y_sample)

    print("\nEvaluating on untouched official test set...")

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]

    metrics = {
        "model": "RandomForestClassifier",
        "dataset": "EMBER2018 v2",
        "training_samples": int(len(y_sample)),
        "test_samples": int(len(y_test)),
        "features": int(X_sample.shape[1]),
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(
            precision_score(y_test, predictions)
        ),
        "recall": float(recall_score(y_test, predictions)),
        "f1_score": float(f1_score(y_test, predictions)),
        "roc_auc": float(
            roc_auc_score(y_test, probabilities)
        ),
        "confusion_matrix": confusion_matrix(
            y_test,
            predictions,
        ).tolist(),
        "classification_report": classification_report(
            y_test,
            predictions,
            target_names=["benign", "malicious"],
            output_dict=True,
        ),
    }

    model_path = MODEL_DIR / "ember_random_forest.joblib"
    metrics_path = MODEL_DIR / "ember_random_forest_metrics.json"

    joblib.dump(model, model_path)

    metrics_path.write_text(
        json.dumps(metrics, indent=4),
        encoding="utf-8",
    )

    print("\n========== MODEL RESULTS ==========")

    for key in (
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "roc_auc",
    ):
        print(f"{key}: {metrics[key]:.4f}")

    print("\nConfusion matrix:")
    print(np.array(metrics["confusion_matrix"]))

    print("\nModel saved:", model_path)
    print("Metrics saved:", metrics_path)
    print("\nTraining and evaluation completed.")


if __name__ == "__main__":
    main()
