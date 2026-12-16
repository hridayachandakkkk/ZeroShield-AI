import getpass
import hashlib
import json
import platform
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone


INVENTORY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$result = @{
  localAccounts = @(); networkConfiguration = @(); scheduledTasks = @(); neighborCache = @();
  availability = @{ localAccounts = $false; networkConfiguration = $false; scheduledTasks = $false; neighborCache = $false }
}
try {
  $result.localAccounts = @(Get-LocalUser -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
    @{ name = [string]$_.Name; enabled = [bool]$_.Enabled }
  })
  $result.availability.localAccounts = $true
} catch {}
try {
  $result.networkConfiguration = @(Get-NetIPConfiguration -ErrorAction Stop | Select-Object -First 32 | ForEach-Object {
    @{ interfaceAlias = [string]$_.InterfaceAlias;
       ipv4Addresses = @($_.IPv4Address | ForEach-Object { [string]$_.IPAddress });
       ipv6Addresses = @($_.IPv6Address | ForEach-Object { [string]$_.IPAddress });
       gateway = [string]$_.IPv4DefaultGateway.NextHop }
  })
  $result.availability.networkConfiguration = $true
} catch {}
try {
  $result.scheduledTasks = @(Get-ScheduledTask -ErrorAction Stop | Select-Object -First 50 | ForEach-Object {
    @{ taskName = [string]$_.TaskName; taskPath = [string]$_.TaskPath; state = [string]$_.State }
  })
  $result.availability.scheduledTasks = $true
} catch {}
try {
  $result.neighborCache = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 50 | ForEach-Object {
    @{ ipAddress = [string]$_.IPAddress; state = [string]$_.State;
       interfaceAlias = [string]$_.InterfaceAlias }
  })
  $result.availability.neighborCache = $true
} catch {}
$result | ConvertTo-Json -Compress -Depth 5
"""

AUDIT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$cutoff = (Get-Date).AddMinutes(-10)
$sources = @(
  @{ name = 'Security'; ids = @(4688, 4698, 4702) },
  @{ name = 'Microsoft-Windows-Sysmon/Operational'; ids = @(1, 12, 13, 14) }
)
$results = @()
foreach ($source in $sources) {
  try {
    $records = @(Get-WinEvent -FilterHashtable @{
      LogName = $source.name; Id = $source.ids; StartTime = $cutoff
    } -MaxEvents 100 -ErrorAction Stop)
    foreach ($record in $records) {
      [xml]$xml = $record.ToXml()
      $data = @{}
      foreach ($entry in @($xml.Event.EventData.Data)) {
        if ($entry.Name) { $data[[string]$entry.Name] = [string]$entry.'#text' }
      }
      $results += @{
        logName = $source.name; auditEventId = [int]$record.Id;
        recordId = [string]$record.RecordId;
        occurredAt = $record.TimeCreated.ToUniversalTime().ToString('o');
        provider = [string]$record.ProviderName; data = $data
      }
    }
  } catch {}
}
@($results) | ConvertTo-Json -Compress -Depth 6
"""

PROCESS_INDICATORS = (
    ("systeminfo", re.compile(r"\bsysteminfo(?:\.exe)?\b", re.I)),
    ("get-computerinfo", re.compile(r"\bget-computerinfo\b", re.I)),
    ("cim-os", re.compile(r"\bget-ciminstance\b.*\bwin32_operatingsystem\b", re.I)),
    ("whoami", re.compile(r"\bwhoami(?:\.exe)?\b", re.I)),
    ("query-user", re.compile(r"\b(?:query\s+user|quser)(?:\.exe)?\b", re.I)),
    ("get-localuser", re.compile(r"\bget-localuser\b", re.I)),
    ("net-user-local", re.compile(r"\bnet(?:\.exe)?\s+user\b(?!\s+\/domain)", re.I)),
    ("wmic-useraccount", re.compile(r"\bwmic(?:\.exe)?\s+useraccount\b", re.I)),
    ("net-view", re.compile(r"\bnet(?:\.exe)?\s+view\b", re.I)),
    ("nltest-dclist", re.compile(r"\bnltest(?:\.exe)?\b.*\/dclist", re.I)),
    ("ipconfig", re.compile(r"\bipconfig(?:\.exe)?\b", re.I)),
    ("get-netipconfiguration", re.compile(r"\bget-netipconfiguration\b", re.I)),
    ("route-print", re.compile(r"\broute(?:\.exe)?\s+print\b", re.I)),
    ("tasklist", re.compile(r"\btasklist(?:\.exe)?\b", re.I)),
    ("get-process", re.compile(r"\bget-process\b", re.I)),
    ("wmic-process", re.compile(r"\bwmic(?:\.exe)?\s+process\b", re.I)),
)


def _run_powershell(script, timeout=20):
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return None
        value = json.loads(result.stdout)
        if isinstance(value, dict):
            return value
        return value if isinstance(value, list) else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _list_value(value, limit):
    if isinstance(value, dict):
        value = [value]
    return value[:limit] if isinstance(value, list) else []


def _bounded_inventory_list(items, limit, string_fields):
    bounded = []
    for item in _list_value(items, limit):
        if not isinstance(item, dict):
            continue
        record = {}
        for field in string_fields:
            value = item.get(field)
            if isinstance(value, str):
                record[field] = value[:255]
        if isinstance(item.get("enabled"), bool):
            record["enabled"] = item["enabled"]
        if isinstance(item.get("state"), str):
            record["state"] = item["state"][:32]
        if isinstance(item.get("dataType"), int):
            record["dataType"] = item["dataType"]
        for field in ("ipv4Addresses", "ipv6Addresses"):
            values = item.get(field)
            if isinstance(values, list):
                record[field] = [value[:64] for value in values[:16] if isinstance(value, str)]
        bounded.append(record)
    return bounded


def _registry_runkey_inventory():
    if sys.platform != "win32":
        return {"available": False, "keys": []}
    try:
        import winreg
    except ImportError:
        return {"available": False, "keys": []}

    locations = (
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    )
    keys = []
    available = False
    for hive_name, hive, path in locations:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                available = True
                for index in range(min(winreg.QueryInfoKey(key)[1], 64)):
                    name, value, value_type = winreg.EnumValue(key, index)
                    value_text = str(value)[:4096]
                    keys.append({
                        "hive": hive_name,
                        "keyPath": path,
                        "valueName": str(name)[:255],
                        "dataType": int(value_type),
                        "valueHash": hashlib.sha256(value_text.encode("utf-8", "replace")).hexdigest(),
                    })
        except OSError:
            continue
    return {"available": available, "keys": keys[:64]}


def collect_inventory():
    windows = _run_powershell(INVENTORY_SCRIPT)
    windows = windows if isinstance(windows, dict) else {}
    availability = windows.get("availability")
    if not isinstance(availability, dict):
        availability = {}
    return {
        "readOnly": True,
        "hostName": platform.node()[:255],
        "osName": platform.system()[:100],
        "osVersion": platform.version()[:100],
        "currentUser": getpass.getuser()[:255],
        "localAccounts": _bounded_inventory_list(windows.get("localAccounts"), 100, ("name",)),
        "networkConfiguration": _bounded_inventory_list(
            windows.get("networkConfiguration"), 32, ("interfaceAlias", "gateway")
        ),
        "scheduledTasks": _bounded_inventory_list(
            windows.get("scheduledTasks"), 50, ("taskName", "taskPath")
        ),
        "neighborCache": _bounded_inventory_list(
            windows.get("neighborCache"), 50, ("ipAddress", "interfaceAlias")
        ),
        "registryRunKeys": _registry_runkey_inventory(),
        "collectionAvailability": {
            "localAccounts": availability.get("localAccounts") is True,
            "networkConfiguration": availability.get("networkConfiguration") is True,
            "scheduledTasks": availability.get("scheduledTasks") is True,
            "neighborCache": availability.get("neighborCache") is True,
        },
        "neighborCacheIsLocalOnly": True,
        "collectedAt": datetime.now(timezone.utc).isoformat(),
    }


def _event_data(event):
    data = event.get("data")
    return data if isinstance(data, dict) else {}


def _find_data(data, *names):
    lowered = {str(key).lower(): value for key, value in data.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None:
            return str(value)
    return ""


def _is_suspicious_location(value):
    return bool(re.search(r"(?:\\|/)(?:temp|tmp|downloads|appdata)(?:\\|/)", value or "", re.I))


def _audit_events(device_id, hostname, audit_events):
    result = []
    for audit in _list_value(audit_events, 200):
        if not isinstance(audit, dict):
            continue
        event_id = audit.get("auditEventId")
        try:
            event_id = int(event_id)
        except (TypeError, ValueError):
            continue
        log_name = str(audit.get("logName") or "")
        data = _event_data(audit)
        event_type = None
        payload = {
            "auditEventId": event_id,
            "provider": str(audit.get("provider") or "")[:160],
            "recordId": str(audit.get("recordId") or "")[:80],
            "logName": log_name[:160],
        }

        if event_id in (4688, 1):
            command_line = _find_data(data, "CommandLine", "ProcessCommandLine")
            image = _find_data(data, "NewProcessName", "Image", "ProcessName")
            matched = [
                name for name, pattern in PROCESS_INDICATORS
                if pattern.search(command_line) or pattern.search(image)
                if name != "net-user-local" or (
                    re.search(r"\bnet(?:\.exe)?\s+user\b", command_line + " " + image, re.I) and
                    not re.search(r"\/domain\b", command_line, re.I)
                )
            ]
            if not matched:
                continue
            event_type = "windows-process-audit"
            payload.update({
                "commandIndicators": matched,
                "processName": image.replace("/", "\\").rsplit("\\", 1)[-1][:255],
            })
        elif log_name.lower() == "security" and event_id in (4698, 4702):
            event_type = "windows-task-audit"
            task_name = _find_data(data, "TaskName") or "Unavailable"
            task_content = _find_data(data, "TaskContent")
            payload.update({
                "taskName": task_name[:255],
                "suspiciousLocation": _is_suspicious_location(task_name + " " + task_content),
            })
        elif "sysmon" in log_name.lower() and event_id in (12, 13, 14):
            target_key = _find_data(data, "TargetObject")
            if not re.search(r"\\(?:Run|RunOnce)(?:\\|$)", target_key, re.I):
                continue
            details = _find_data(data, "Details")
            event_type = "windows-registry-audit"
            payload.update({
                "targetKey": target_key[:512],
                "valueName": target_key.rsplit("\\", 1)[-1][:255],
                "suspiciousLocation": _is_suspicious_location(details),
            })
        if not event_type:
            continue
        record_id = str(audit.get("recordId") or uuid.uuid4().hex)
        log_hash = hashlib.sha256(log_name.encode("utf-8")).hexdigest()[:12]
        result.append({
            "eventId": f"win-audit-{log_hash}-{record_id}"[:128],
            "deviceId": device_id,
            "hostName": hostname,
            "category": "agent",
            "eventType": event_type,
            "occurredAt": str(audit.get("occurredAt") or datetime.now(timezone.utc).isoformat()),
            "severity": "info",
            "source": "Windows Audit Log",
            "payload": payload,
            "sourceKind": "LIVE",
        })
    return result


def collect_events(device_id, hostname):
    inventory = collect_inventory()
    events = [{
        "eventId": uuid.uuid4().hex,
        "deviceId": device_id,
        "hostName": hostname,
        "category": "agent",
        "eventType": "mitre-inventory-snapshot",
        "occurredAt": inventory["collectedAt"],
        "severity": "info",
        "source": "Windows read-only inventory",
        "payload": {"inventory": inventory},
        "sourceKind": "LIVE",
    }]
    events.extend(_audit_events(device_id, hostname, _run_powershell(AUDIT_SCRIPT)))
    return events


__all__ = ["AUDIT_SCRIPT", "INVENTORY_SCRIPT", "PROCESS_INDICATORS", "collect_events", "collect_inventory"]
