import os
from datetime import datetime, timezone

import psutil


def _is_in_temp(executable):
    if not executable:
        return False
    candidate = os.path.normcase(os.path.abspath(executable))
    local_app_data = os.environ.get("LOCALAPPDATA")
    temporary_directories = (
        os.environ.get("TEMP"),
        os.environ.get("TMP"),
        os.path.join(local_app_data, "Temp") if local_app_data else None,
    )
    for location in temporary_directories:
        if not location:
            continue
        root = os.path.normcase(os.path.abspath(location))
        try:
            if os.path.commonpath((root, candidate)) == root:
                return True
        except ValueError:
            continue
    return False


def collect(limit=500):
    processes = []
    for proc in psutil.process_iter(
        ["pid", "name", "exe", "create_time", "ppid", "cpu_percent", "memory_info"]
    ):
        try:
            info = proc.info
            executable = info.get("exe") or ""
            created = info.get("create_time")
            start_time = (
                datetime.fromtimestamp(created, timezone.utc).isoformat()
                if created is not None
                else None
            )
            memory = info.get("memory_info")
            cpu_percent = info.get("cpu_percent")
            processes.append({
                "processId": info.get("pid"),
                "name": info.get("name") or "unknown",
                "parentProcessId": info.get("ppid"),
                "executablePath": executable or None,
                "startTime": start_time,
                "cpuPercent": (
                    max(0.0, min(100.0, float(cpu_percent)))
                    if cpu_percent is not None
                    else None
                ),
                "memoryBytes": int(memory.rss) if memory is not None else None,
                "processPathInTemp": _is_in_temp(executable),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    processes.sort(key=lambda item: item["processId"] or 0)
    return processes[:max(1, int(limit))]
