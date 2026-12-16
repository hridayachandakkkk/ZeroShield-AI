import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from baseline import MIN_TRAINING_SAMPLES, contaminated_event, mean_and_std, training_status
from features import FEATURE_NAMES, extract_features


def train(events, model_dir):
    clean = [event for event in events if not contaminated_event(event)]
    status = training_status(events)
    if not status["ready"]:
        return {"status": "not_ready", "modelReady": False, **status}

    matrix = np.asarray([extract_features(event) for event in clean], dtype=float)
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(matrix)
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "isolation_forest.joblib"
    joblib.dump(model, model_path)
    means, stds = mean_and_std(matrix)
    return {
        "status": "ready",
        "modelReady": True,
        "modelVersion": "iforest-v1",
        "modelPath": str(model_path),
        "sampleCount": len(clean),
        "featureNames": FEATURE_NAMES,
        "featureMeans": means,
        "featureStd": stds,
    }


def score(events, model_path):
    path = Path(model_path)
    if not path.is_file():
        return {"status": "not_ready", "modelReady": False, "reason": "model_not_found"}
    model = joblib.load(path)
    results = []
    for event in events:
        if contaminated_event(event):
            continue
        features = np.asarray([extract_features(event)], dtype=float)
        raw = float(model.score_samples(features)[0])
        flag = bool(model.predict(features)[0] == -1)
        results.append({
            "eventId": event.get("eventId"),
            "anomalyDetected": flag,
            "rawScore": raw,
            "featureInformation": dict(zip(FEATURE_NAMES, features[0].tolist())),
        })
    return {"status": "ready", "modelReady": True, "results": results}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["train", "score"])
    parser.add_argument("--model", default="")
    parser.add_argument("--model-dir", default="ml-models")
    args = parser.parse_args()
    payload = json.load(sys.stdin)
    events = payload.get("events") if isinstance(payload, dict) else payload
    events = events if isinstance(events, list) else []
    if args.action == "train":
        print(json.dumps(train(events, Path(args.model_dir))))
    else:
        print(json.dumps(score(events, args.model)))


if __name__ == "__main__":
    main()
