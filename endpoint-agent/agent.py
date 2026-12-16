import argparse
import ipaddress
import json
import os
import platform
import signal
import socket
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import psutil
import requests

from collectors.file_collector import FileActivityMonitor
from collectors.login_collector import collect as collect_login
from collectors.malware_collector import collect as collect_malware
from collectors.mitre_collector import collect_events as collect_mitre_events
from collectors.network_collector import collect as collect_network, connection_key
from collectors.process_collector import collect as collect_processes
from credential_store import protect, unprotect
from event_buffer import EventBuffer, EventBufferFullError


AGENT_VERSION = "2.1.0"
STOP_REQUESTED = False
RETRYABLE_STATUS_CODES = {408, 425, 429}


class AgentRequestError(RuntimeError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def stop_handler(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True


def load_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except json.JSONDecodeError as error:
        raise RuntimeError(f"Configuration file is invalid JSON (line {error.lineno}).") from error


def state_directory():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "ZeroShield"


def normalize_api_url(value):
    if not isinstance(value, str) or not value:
        raise ValueError("A ZeroShield API URL is required.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("Provide a valid ZeroShield API URL.") from error
    if not hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("The API URL must not contain credentials, query parameters, or a fragment.")
    loopback = hostname.lower() == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        pass
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ValueError("HTTPS is required except for loopback development.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("The API URL port is invalid.")
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def post_json(api_url, credential, endpoint, body, timeout):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if credential:
        headers["Authorization"] = f"Bearer {credential}"
    url = f"{api_url.rstrip('/')}/{endpoint.lstrip('/')}"
    for attempt in range(4):
        try:
            response = requests.post(
                url,
                headers=headers,
                json=body,
                timeout=timeout,
                allow_redirects=False,
            )
            try:
                payload = response.json() if response.content else {}
            except ValueError:
                payload = {}
            if not response.ok:
                status = response.status_code
                message = f"ZeroShield API returned HTTP {status}."
                if status < 500 and status not in RETRYABLE_STATUS_CODES:
                    raise AgentRequestError(status, message)
                raise requests.HTTPError(message, response=response)
            return payload
        except AgentRequestError:
            raise
        except (requests.RequestException, RuntimeError) as error:
            if attempt == 3:
                raise RuntimeError("ZeroShield API request failed after retries.") from error
            time.sleep(2 ** attempt)
    raise RuntimeError("ZeroShield API request failed.")


def telemetry_payload(processes=None, defender_status=None, login_status=None):
    memory = psutil.virtual_memory()
    drive = os.environ.get("SystemDrive") or Path.home().anchor or "C:\\"
    if len(drive) == 2 and drive[1] == ":":
        drive += "\\"
    system_drive = Path(drive)
    try:
        disk = psutil.disk_usage(str(system_drive))
        disk_total = int(disk.total)
        disk_available = int(disk.free)
        disk_used = max(0, disk_total - disk_available)
        disk_values = {
            "diskTotalBytes": disk_total,
            "diskUsedBytes": disk_used,
            "diskAvailableBytes": disk_available,
            "diskUsagePercent": round(disk_used / disk_total * 100, 1) if disk_total else None,
        }
    except (OSError, PermissionError):
        disk_values = {
            "diskTotalBytes": None,
            "diskUsedBytes": None,
            "diskAvailableBytes": None,
            "diskUsagePercent": None,
        }

    interfaces = []
    addresses = psutil.net_if_addrs()
    statuses = psutil.net_if_stats()
    for name, items in addresses.items():
        mapped = []
        for address in items:
            if address.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            mapped.append({
                "address": address.address.split("%", 1)[0],
                "family": "IPv6" if address.family == socket.AF_INET6 else "IPv4",
                "internal": address.address.startswith(("127.", "::1")),
            })
        if mapped:
            interfaces.append({
                "name": name[:128],
                "status": "up" if statuses.get(name) and statuses[name].isup else "down",
                "addresses": mapped[:16],
            })

    process_records = None
    if processes is not None:
        process_records = [{
            "name": item["name"][:255],
            "processId": item["processId"],
            "cpuPercent": item["cpuPercent"],
            "memoryBytes": item["memoryBytes"],
            "startedAt": item["startTime"],
        } for item in processes[:100] if item.get("processId") is not None]

    defender_available = (
        defender_status.get("available")
        if isinstance(defender_status, dict)
        else None
    )
    defender_state = "unavailable"
    if defender_available is True:
        defender_state = (
            "enabled"
            if defender_status.get("realTimeProtectionEnabled") is True
            else "disabled"
            if defender_status.get("realTimeProtectionEnabled") is False
            else "unavailable"
        )
    firewall_profiles = (
        defender_status.get("firewallProfiles")
        if isinstance(defender_status, dict)
        else None
    )
    if isinstance(firewall_profiles, list) and firewall_profiles:
        firewall_status = "enabled" if all(item.get("enabled") is True for item in firewall_profiles) else "disabled"
    else:
        firewall_status = "unavailable"

    total_memory = int(memory.total)
    available_memory = int(memory.available)
    used_memory = total_memory - available_memory
    return {
        "cpuPercent": float(psutil.cpu_percent(interval=0.1)),
        "logicalCpuCount": psutil.cpu_count(logical=True) or None,
        "memoryTotalBytes": total_memory,
        "memoryUsedBytes": used_memory,
        "memoryAvailableBytes": available_memory,
        "memoryUsagePercent": float(memory.percent),
        **disk_values,
        "uptimeSeconds": max(0, int(time.time() - psutil.boot_time())),
        "networkStatus": "connected" if any(item["status"] == "up" for item in interfaces) else "disconnected",
        "networkInterfaces": interfaces[:32],
        "processes": process_records,
        "defenderAvailable": defender_available,
        "defenderRealTimeProtection": defender_state,
        "securityEventLogAvailable": (
            login_status.get("available") if isinstance(login_status, dict) else None
        ),
        "failedLogonCount10m": (
            login_status.get("failureCount") if isinstance(login_status, dict) else None
        ),
        "firewallStatus": firewall_status,
        "firewallProfiles": firewall_profiles,
    }


def device_info():
    return {
        "hostName": platform.node() or socket.gethostname(),
        "osName": platform.system() or "Windows",
        "osVersion": platform.version() or platform.release(),
        "architecture": platform.machine() or "unknown",
        "agentVersion": AGENT_VERSION,
    }


def event(device_id, hostname, category, event_type, source, payload, severity="info"):
    return {
        "eventId": uuid.uuid4().hex,
        "deviceId": device_id,
        "hostName": hostname,
        "category": category,
        "eventType": event_type,
        "occurredAt": utc_now(),
        "severity": severity,
        "source": source,
        "payload": payload,
        "sourceKind": "LIVE",
    }


def process_events(previous, current, device_id, hostname):
    by_pid = {item["processId"]: item for item in current if item.get("processId") is not None}
    old_by_pid = {
        item["processId"]: item
        for item in (previous or [])
        if item.get("processId") is not None
    }
    events = []
    if previous is None:
        events.append(event(
            device_id,
            hostname,
            "process",
            "process-snapshot",
            "Windows Process Monitor",
            {"processCount": len(current), "processes": current[:30]},
        ))
        return events

    for pid, item in by_pid.items():
        old = old_by_pid.get(pid)
        if old is None or old.get("startTime") != item.get("startTime"):
            events.append(event(
                device_id,
                hostname,
                "process",
                "process-started",
                "Windows Process Monitor",
                {
                    **item,
                    "processName": item["name"],
                    "processId": pid,
                },
            ))
    for pid, item in old_by_pid.items():
        current_item = by_pid.get(pid)
        if current_item is None or current_item.get("startTime") != item.get("startTime"):
            events.append(event(
                device_id,
                hostname,
                "process",
                "process-stopped",
                "Windows Process Monitor",
                {
                    "processName": item["name"],
                    "processId": pid,
                    "parentProcessId": item.get("parentProcessId"),
                    "executablePath": item.get("executablePath"),
                    "startTime": item.get("startTime"),
                },
            ))
    return events


def network_events(previous, current, device_id, hostname):
    events = []
    connections = current.get("connections", [])
    if not current.get("available"):
        if previous is not None and previous.get("available") is False:
            return events
        return [event(
            device_id,
            hostname,
            "network",
            "network-monitor-unavailable",
            "Windows Network Monitor",
            {"reason": "Connection inventory is unavailable to this user."},
        )]
    current_by_key = {connection_key(item): item for item in connections}
    if previous is None or not previous.get("available"):
        events.append(event(
            device_id,
            hostname,
            "network",
            "network-snapshot",
            "Windows Network Monitor",
            {
                "connectionCount": current.get("connectionCount", len(connections)),
                "connections": connections[:100],
                "bytesSent": current.get("bytesSent"),
                "bytesRecv": current.get("bytesRecv"),
            },
        ))
        return events

    previous_by_key = {connection_key(item): item for item in previous.get("connections", [])}
    for key, item in current_by_key.items():
        old = previous_by_key.get(key)
        if old is None:
            event_type = "network-listening-port-opened" if item.get("isListening") else "network-connection-opened"
            events.append(event(
                device_id,
                hostname,
                "network",
                event_type,
                "Windows Network Monitor",
                item,
            ))
        elif old.get("status") != item.get("status"):
            events.append(event(
                device_id,
                hostname,
                "network",
                "network-connection-state-changed",
                "Windows Network Monitor",
                {"connection": item, "previousStatus": old.get("status")},
            ))
    for key, item in previous_by_key.items():
        if key not in current_by_key:
            events.append(event(
                device_id,
                hostname,
                "network",
                "network-connection-closed",
                "Windows Network Monitor",
                item,
            ))
    return events


def collect_batch(
    config,
    device_id,
    hostname,
    processes,
    network,
    previous_processes,
    previous_network,
    file_monitor,
    login_state,
    defender_status,
    login_status,
    mitre_events=None,
):
    events = process_events(previous_processes, processes, device_id, hostname)
    events.extend(network_events(previous_network, network, device_id, hostname))

    if config.get("enableLoginEvents", True):
        failure_count = login_status.get("failureCount") if login_status else None
        login_bucket = int(time.time() // 600)
        if (
            isinstance(failure_count, int) and
            failure_count >= 5 and
            (failure_count != login_state.get("failureCount") or login_bucket != login_state.get("loginBucket"))
        ):
            events.append(event(
                device_id,
                hostname,
                "login",
                "repeated-authentication-failures",
                "Windows Security Log",
                {"failureCount": failure_count, "timeWindowMinutes": 10},
                severity="high",
            ))
            login_state["failureCount"] = failure_count
            login_state["loginBucket"] = login_bucket

    indicators = defender_status.get("indicators", []) if defender_status else []
    indicator_signature = json.dumps(indicators, sort_keys=True, separators=(",", ":"))
    if indicators and indicator_signature != login_state.get("defenderIndicatorSignature"):
        events.append(event(
            device_id,
            hostname,
            "malware",
            "windows-defender-detection",
            "Windows Defender",
            {
                "indicatorCount": len(defender_status["indicators"]),
                "indicators": defender_status["indicators"][:20],
            },
            severity="high",
        ))
    login_state["defenderIndicatorSignature"] = indicator_signature

    events.extend(file_monitor.pending(limit=100))
    if mitre_events:
        events.extend(mitre_events)
    return events


def enroll(api_url, code, config):
    payload = {
        "code": code,
        "deviceInfo": device_info(),
        "telemetry": telemetry_payload(login_status=collect_login(config.get("enableLoginEvents", True))),
    }
    return post_json(api_url, None, "agent/enroll", payload, config["requestTimeoutSeconds"])


def _safe_error(error):
    if isinstance(error, AgentRequestError):
        return str(error)
    if isinstance(error, requests.RequestException):
        return "Temporary network or TLS error while contacting ZeroShield."
    if isinstance(error, EventBufferFullError):
        return "The encrypted event buffer is full; pending events were retained."
    return f"{type(error).__name__}: operation failed."


def _load_runtime_config(path):
    supplied = load_json(path, None)
    if supplied is None:
        supplied = load_json(Path(__file__).with_name("config.example.json"), {})
    if not isinstance(supplied, dict):
        raise ValueError("Agent configuration must be a JSON object.")
    config = dict(supplied)
    for key, default in {
        "collectionIntervalSeconds": 30,
        "heartbeatIntervalSeconds": 30,
        "requestTimeoutSeconds": 10,
        "maxProcesses": 500,
        "maxNetworkConnections": 200,
        "maxBufferedEvents": 5000,
        "fileModificationBurstThreshold": 20,
        "fileModificationBurstWindowSeconds": 60,
        "protectedDirectories": [],
        "enableLoginEvents": True,
        "enableDefenderEvents": True,
        "enableMitreCollection": True,
        "mitrePollIntervalSeconds": 300,
    }.items():
        config.setdefault(key, default)
    for key in ("collectionIntervalSeconds", "heartbeatIntervalSeconds", "requestTimeoutSeconds"):
        value = config[key]
        if not isinstance(value, int) or value < 5 or value > 3600:
            raise ValueError(f"{key} must be an integer between 5 and 3600.")
    if type(config["mitrePollIntervalSeconds"]) is not int or not 60 <= config["mitrePollIntervalSeconds"] <= 3600:
        raise ValueError("mitrePollIntervalSeconds must be an integer between 60 and 3600.")
    if not isinstance(config["enableMitreCollection"], bool):
        raise ValueError("enableMitreCollection must be a boolean.")
    for key, maximum in (
        ("maxProcesses", 2000),
        ("maxNetworkConnections", 5000),
        ("maxBufferedEvents", 100000),
    ):
        value = config[key]
        if type(value) is not int or value < 1 or value > maximum:
            raise ValueError(f"{key} must be an integer between 1 and {maximum}.")
    if not isinstance(config["protectedDirectories"], list) or not all(
        isinstance(path, str) and path.strip() for path in config["protectedDirectories"]
    ):
        raise ValueError("protectedDirectories must contain valid directory paths.")
    if len(config["protectedDirectories"]) > 64:
        raise ValueError("No more than 64 directories can be monitored.")
    for key, minimum, maximum in (
        ("fileModificationBurstThreshold", 2, 10000),
        ("fileModificationBurstWindowSeconds", 1, 3600),
    ):
        if type(config[key]) is not int or not minimum <= config[key] <= maximum:
            raise ValueError(f"{key} must be an integer between {minimum} and {maximum}.")
    return config


def _flush_event_buffer(buffer, api_url, credential, config, max_batches=5):
    acknowledged = 0
    for _ in range(max_batches):
        batch = buffer.peek(limit=100, max_bytes=48 * 1024)
        if not batch:
            break
        result = post_json(
            api_url,
            credential,
            "agent/events",
            {"events": batch},
            config["requestTimeoutSeconds"],
        )
        accepted = result.get("accepted")
        duplicates = result.get("duplicates")
        if (
            not isinstance(accepted, int)
            or not isinstance(duplicates, int)
            or accepted < 0
            or duplicates < 0
            or accepted + duplicates != len(batch)
        ):
            raise RuntimeError("ZeroShield returned an incomplete event acknowledgement; events remain buffered.")
        acknowledged += buffer.acknowledge([item["eventId"] for item in batch])
    return acknowledged


def run_agent(config, api_url, state, max_cycles=None):
    global STOP_REQUESTED
    device_id = state.get("deviceId")
    if not isinstance(device_id, str) or not device_id:
        raise RuntimeError("Enrolled device configuration is invalid.")
    hostname = platform.node() or socket.gethostname()
    credential_file = state_directory() / "credential.bin"
    if not credential_file.is_file():
        raise RuntimeError("No enrolled device credential was found.")
    credential = unprotect(credential_file.read_bytes())
    buffer = EventBuffer(
        state_directory() / "events.sqlite3",
        max_events=config["maxBufferedEvents"],
        encrypt=protect,
        decrypt=unprotect,
    )
    file_monitor = FileActivityMonitor(
        config["protectedDirectories"],
        device_id,
        hostname,
        burst_threshold=config["fileModificationBurstThreshold"],
        burst_window_seconds=config["fileModificationBurstWindowSeconds"],
    )
    file_monitor.start()

    previous_processes = None
    previous_network = None
    login_state = {}
    defender_status = None
    next_defender_check = 0
    next_login_check = 0
    next_mitre_check = 0
    next_heartbeat = 0
    pending_sensor_events = None
    pending_file_event_ids = []
    candidate_processes = None
    candidate_network = None
    processes = None
    cycles_completed = 0
    print(f"ZeroShield endpoint agent running for enrolled device {device_id}.")
    print(f"Watching {len(config['protectedDirectories'])} configured directory path(s); file contents are not read.")

    try:
        while not STOP_REQUESTED:
            cycle_started = time.monotonic()
            if pending_sensor_events is None:
                try:
                    processes = collect_processes(config["maxProcesses"])
                    candidate_network = collect_network(config["maxNetworkConnections"])
                    if config["enableDefenderEvents"] and time.monotonic() >= next_defender_check:
                        defender_status = collect_malware(True)
                        next_defender_check = time.monotonic() + 300
                    if config["enableLoginEvents"] and time.monotonic() >= next_login_check:
                        login_status = collect_login(True)
                        next_login_check = time.monotonic() + 300
                    mitre_events = []
                    if config["enableMitreCollection"] and time.monotonic() >= next_mitre_check:
                        mitre_events = collect_mitre_events(device_id, hostname)
                        next_mitre_check = time.monotonic() + config["mitrePollIntervalSeconds"]

                    pending_sensor_events = collect_batch(
                        config,
                        device_id,
                        hostname,
                        processes,
                        candidate_network,
                        previous_processes,
                        previous_network,
                        file_monitor,
                        login_state,
                        defender_status,
                        login_status if "login_status" in locals() else None,
                        mitre_events,
                    )
                    pending_file_event_ids = [
                        item["eventId"] for item in pending_sensor_events
                        if item["category"] == "file"
                    ]
                    candidate_processes = processes
                except Exception as error:
                    pending_sensor_events = None
                    processes = None
                    print(f"Endpoint collection error: {_safe_error(error)}", file=sys.stderr)

            if pending_sensor_events is not None:
                try:
                    buffer.enqueue_many(pending_sensor_events)
                    file_monitor.acknowledge(pending_file_event_ids)
                    previous_processes = candidate_processes
                    previous_network = candidate_network
                    pending_sensor_events = None
                    pending_file_event_ids = []
                except EventBufferFullError as error:
                    print(f"Endpoint event buffer warning: {error}", file=sys.stderr)
                except Exception as error:
                    print(f"Endpoint event buffering failed; events remain in memory for retry: {_safe_error(error)}", file=sys.stderr)

            if time.monotonic() >= next_heartbeat:
                try:
                    heartbeat = {
                        "telemetry": telemetry_payload(
                            processes,
                            defender_status,
                            login_status if "login_status" in locals() else None,
                        )
                    }
                    post_json(
                        api_url,
                        credential,
                        "agent/heartbeat",
                        heartbeat,
                        config["requestTimeoutSeconds"],
                    )
                    next_heartbeat = time.monotonic() + config["heartbeatIntervalSeconds"]
                except AgentRequestError as error:
                    print(f"Heartbeat rejected: {_safe_error(error)}", file=sys.stderr)
                    if error.status in (401, 403):
                        break
                except Exception as error:
                    print(f"Heartbeat unavailable; it will be retried: {_safe_error(error)}", file=sys.stderr)

            try:
                _flush_event_buffer(buffer, api_url, credential, config)
            except AgentRequestError as error:
                print(f"Event delivery rejected; events remain buffered: {_safe_error(error)}", file=sys.stderr)
                if error.status in (401, 403):
                    break
            except Exception as error:
                print(f"Event delivery failed; events remain buffered: {_safe_error(error)}", file=sys.stderr)

            cycles_completed += 1
            if max_cycles is not None and cycles_completed >= max_cycles:
                break

            elapsed = time.monotonic() - cycle_started
            remaining = config["collectionIntervalSeconds"] - elapsed
            while remaining > 0 and not STOP_REQUESTED:
                time.sleep(min(0.25, remaining))
                remaining -= 0.25
    finally:
        file_monitor.stop()
        print(f"ZeroShield endpoint agent stopped with {buffer.count()} event(s) still buffered.")


def main():
    global STOP_REQUESTED
    if sys.platform != "win32":
        raise SystemExit("This endpoint agent supports Windows 10 and Windows 11 only.")
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["enroll", "run"])
    parser.add_argument("--api-url")
    parser.add_argument("--config", default=str(Path(__file__).with_name("config.json")))
    parser.add_argument("--max-cycles", type=int)
    args = parser.parse_args()
    if args.max_cycles is not None and args.max_cycles < 1:
        raise SystemExit("--max-cycles must be a positive integer.")

    config = _load_runtime_config(args.config)
    state_path = state_directory() / "config.json"
    if args.action == "enroll":
        if state_path.exists() or (state_directory() / "credential.bin").exists():
            raise SystemExit("Existing enrollment state was preserved; revoke the device before enrolling again.")
        api_url = normalize_api_url(args.api_url or config.get("apiUrl"))
        code = input("Enrollment code: ").strip().upper()
        if not code:
            raise SystemExit("An enrollment code is required.")
        result = enroll(api_url, code, config)
        directory = state_directory()
        directory.mkdir(parents=True, exist_ok=True)
        credential_tmp = directory / "credential.bin.tmp"
        credential_tmp.write_bytes(protect(result["credential"]))
        os.replace(credential_tmp, directory / "credential.bin")
        config_tmp = directory / "config.json.tmp"
        config_tmp.write_text(json.dumps({
            "apiUrl": api_url,
            "deviceId": result["deviceId"],
            "hostName": result.get("device", {}).get("hostName") or platform.node(),
        }, indent=2), encoding="utf-8")
        os.replace(config_tmp, state_path)
        print(f"Enrolled this computer as device {result['deviceId']}.")
        return

    state = load_json(state_path, None)
    if not isinstance(state, dict):
        raise SystemExit("Enrolled device configuration is missing.")
    api_url = normalize_api_url(args.api_url or state.get("apiUrl") or config.get("apiUrl"))
    run_agent(config, api_url, state, max_cycles=args.max_cycles)


if __name__ == "__main__":
    main()
