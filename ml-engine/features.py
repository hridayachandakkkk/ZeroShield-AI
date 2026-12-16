from datetime import datetime


FEATURE_NAMES = [
    "cpuPercent",
    "memoryUsagePercent",
    "diskUsagePercent",
    "uptimeSeconds",
    "processCount",
    "connectionCount",
    "authFailureCount",
    "protectedFileChangeCount",
]


def extract_features(event):
    """Extract only numerical fields from real or synthetic endpoint telemetry."""
    payload = event.get("payload") or {}
    return [
        float(payload.get("cpuPercent", 0) or 0),
        float(payload.get("memoryUsagePercent", 0) or 0),
        float(payload.get("diskUsagePercent", 0) or 0),
        float(payload.get("uptimeSeconds", 0) or 0),
        float(payload.get("processCount", 0) or 0),
        float(payload.get("connectionCount", 0) or 0),
        float(payload.get("failureCount", 0) or 0),
        float(payload.get("changeCount", 0) or payload.get("protectedFileChangeCount", 0) or 0),
    ]


def parse_timestamp(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
