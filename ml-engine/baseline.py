import numpy as np


MIN_TRAINING_SAMPLES = 100


def contaminated_event(event):
    """Exclude events that already match suspicious indicators or are synthetic demo data."""
    if (event.get("sourceKind") or "LIVE") == "DEMO":
        return True
    payload = event.get("payload") or {}
    if payload.get("knownMaliciousHash") is True:
        return True
    if payload.get("suspiciousSigner") is True:
        return True
    if payload.get("processPathInTemp") is True:
        return True
    if payload.get("anomalyDetected") is True:
        return True
    return False


def training_status(rows):
    clean_count = sum(1 for row in rows if not contaminated_event(row))
    if clean_count < MIN_TRAINING_SAMPLES:
        return {
            "ready": False,
            "reason": "insufficient_clean_history",
            "required": MIN_TRAINING_SAMPLES,
            "available": clean_count,
        }
    return {"ready": True, "reason": "baseline_ready", "required": MIN_TRAINING_SAMPLES, "available": clean_count}


def mean_and_std(matrix):
    return np.asarray(matrix).mean(axis=0).tolist(), np.asarray(matrix).std(axis=0).tolist()
