import psutil


def collect():
    return {
        "cpuPercent": psutil.cpu_percent(interval=1),
        "memoryUsagePercent": psutil.virtual_memory().percent,
        "processCount": len(psutil.pids()),
        "uptimeSeconds": int(__import__("time").time() - psutil.boot_time()),
    }
