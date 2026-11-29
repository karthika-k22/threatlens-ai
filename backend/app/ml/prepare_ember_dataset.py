
"""Prepare EMBER v2 JSONL data as disk-backed NumPy arrays."""

import json
from pathlib import Path

import numpy as np

from app.ml.ember_vectorizer import vectorize_record


ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = ROOT / "data" / "ml" / "ember2018"
OUTPUT_DIR = ROOT / "data" / "ml" / "processed"

TRAIN_FILES = [
    DATA_DIR / f"train_features_{i}.jsonl"
    for i in range(6)
]

TEST_FILES = [DATA_DIR / "test_features.jsonl"]

FEATURE_DIMENSION = 2381


def count_labelled_records(paths):
    """Count labelled records without retaining them in memory."""
    counts = {0: 0, 1: 0}

    for path in paths:
        print(f"Counting: {path.name}")

        with path.open("r", encoding="utf-8") as file:
            for line in file:
                label = json.loads(line)["label"]

                if label in counts:
                    counts[label] += 1

    return counts


def process_dataset(paths, prefix, expected_counts):
    """Stream JSONL records into disk-backed NumPy arrays."""

    total = sum(expected_counts.values())

    x_temp = OUTPUT_DIR / f"X_{prefix}.building.npy"
    y_temp = OUTPUT_DIR / f"y_{prefix}.building.npy"

    X = np.lib.format.open_memmap(
        x_temp,
        mode="w+",
        dtype=np.float32,
        shape=(total, FEATURE_DIMENSION),
    )

    y = np.lib.format.open_memmap(
        y_temp,
        mode="w+",
        dtype=np.int8,
        shape=(total,),
    )

    position = 0
    actual_counts = {0: 0, 1: 0}

    try:
        for path in paths:
            print(f"\nProcessing: {path.name}")

            with path.open("r", encoding="utf-8") as file:
                for line in file:
                    record = json.loads(line)
                    label = record["label"]

                    if label not in actual_counts:
                        continue

                    X[position] = vectorize_record(record)
                    y[position] = label

                    position += 1
                    actual_counts[label] += 1

                    if position % 10000 == 0:
                        print(
                            f"Processed {position:,}/{total:,} "
                            f"records"
                        )

        if position != total:
            raise ValueError(
                f"Expected {total} records, got {position}"
            )

        if actual_counts != expected_counts:
            raise ValueError(
                f"Label count mismatch: {actual_counts}"
            )

        X.flush()
        y.flush()

    finally:
        del X
        del y

    x_temp.replace(OUTPUT_DIR / f"X_{prefix}.npy")
    y_temp.replace(OUTPUT_DIR / f"y_{prefix}.npy")

    print(f"\n{prefix.upper()} dataset completed.")
    print("Records:", position)
    print("Label counts:", actual_counts)


def main():
    for path in TRAIN_FILES + TEST_FILES:
        if not path.is_file():
            raise FileNotFoundError(path)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Counting training records...")
    train_counts = count_labelled_records(TRAIN_FILES)

    print("\nCounting official test records...")
    test_counts = count_labelled_records(TEST_FILES)

    print("\nTraining label counts:", train_counts)
    print("Test label counts:", test_counts)

    print("\nStarting training dataset preparation...")
    process_dataset(TRAIN_FILES, "train", train_counts)

    print("\nStarting official test preparation...")
    process_dataset(TEST_FILES, "test", test_counts)

    print("\nEMBER dataset preparation completed.")


if __name__ == "__main__":
    main()
