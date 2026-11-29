import json
import joblib
import numpy as np

from app.ml.ember_vectorizer import vectorize_record

model = joblib.load("models/ember_random_forest.joblib")

dataset = open(
    "data/ml/ember2018/test_features.jsonl",
    encoding="utf-8",
)

records = [
    json.loads(next(dataset))
    for _ in range(5)
]

dataset.close()

X = np.vstack([
    vectorize_record(record)
    for record in records
])

probabilities = model.predict_proba(X)[:, 1]
predictions = model.predict(X)

for index, record in enumerate(records):
    print(
        "Sample:", index + 1,
        "| Actual:", record["label"],
        "| Predicted:", int(predictions[index]),
        "| Malicious probability:", round(float(probabilities[index]), 4),
    )