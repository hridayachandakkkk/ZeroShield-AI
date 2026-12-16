import json
import subprocess


LOGIN_SCRIPT = (
    "$result = @{ available = $false; failureCount = $null }; "
    "try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; "
    "StartTime = (Get-Date).AddMinutes(-10) } -MaxEvents 1000 -ErrorAction Stop); "
    "$result.available = $true; $result.failureCount = $events.Count } "
    "catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { "
    "$result.available = $true; $result.failureCount = 0 } }; "
    "$result | ConvertTo-Json -Compress"
)


def collect(enabled=True):
    unavailable = {"available": None, "failureCount": None}
    if not enabled:
        return unavailable
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                LOGIN_SCRIPT,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return {"available": False, "failureCount": None}
        payload = json.loads(result.stdout)
        count = payload.get("failureCount")
        return {
            "available": payload.get("available") is True,
            "failureCount": count if isinstance(count, int) and count >= 0 else None,
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return {"available": False, "failureCount": None}
