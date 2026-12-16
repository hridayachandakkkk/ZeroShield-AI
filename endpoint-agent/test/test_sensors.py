import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

import psutil

from agent import device_info, event, network_events, process_events, telemetry_payload
from collectors.file_collector import FileActivityMonitor
from collectors.network_collector import collect as collect_network
from collectors.process_collector import collect as collect_processes
from collectors.mitre_collector import (
    AUDIT_SCRIPT,
    INVENTORY_SCRIPT,
    _audit_events,
    collect_inventory,
)


class EndpointSensorTests(unittest.TestCase):
    def test_process_inventory_reports_the_current_process_and_resource_fields(self):
        inventory = collect_processes(limit=2000)
        current = next((item for item in inventory if item["processId"] == os.getpid()), None)

        self.assertIsNotNone(current)
        self.assertIn("name", current)
        self.assertIn("parentProcessId", current)
        self.assertIn("executablePath", current)
        self.assertIn("startTime", current)
        self.assertIn("cpuPercent", current)
        self.assertIn("memoryBytes", current)
        self.assertGreaterEqual(current["memoryBytes"], 0)

    def test_process_start_and_exit_are_detected_from_live_process_inventory(self):
        before = collect_processes(limit=2000)
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(15)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            after = []
            for _ in range(20):
                after = collect_processes(limit=2000)
                if any(item["processId"] == child.pid for item in after):
                    break
                time.sleep(0.1)
            started = process_events(before, after, "local-test-device", "local-test-host")
            self.assertTrue(any(
                item["eventType"] == "process-started" and
                item["payload"]["processId"] == child.pid and
                item["payload"]["parentProcessId"] == os.getpid()
                for item in started
            ))
        finally:
            child.terminate()
            child.wait(timeout=5)

        after_exit = collect_processes(limit=2000)
        stopped = process_events(after, after_exit, "local-test-device", "local-test-host")
        self.assertTrue(any(
            item["eventType"] == "process-stopped" and
            item["payload"]["processId"] == child.pid
            for item in stopped
        ))

    def test_network_inventory_includes_a_real_loopback_listener(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        try:
            snapshot = collect_network(limit=5000)
            if not snapshot["available"]:
                self.skipTest("The current Windows account cannot enumerate network connections.")
            port = listener.getsockname()[1]
            local = [
                item for item in snapshot["connections"]
                if item["localAddress"] and item["localAddress"]["port"] == port
            ]
            self.assertTrue(local, f"listening port {port} was not visible in psutil inventory")
            self.assertTrue(local[0]["isListening"])
            self.assertEqual(local[0]["localAddress"]["ip"], "127.0.0.1")
            self.assertIsInstance(local[0]["processId"], (int, type(None)))
            emitted = network_events(None, snapshot, "local-test-device", "local-test-host")
            self.assertEqual(emitted[0]["eventType"], "network-snapshot")
            self.assertTrue(emitted[0]["payload"]["connections"])
        finally:
            listener.close()

    def test_configured_file_watch_detects_executable_creation_modification_and_deletion(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = FileActivityMonitor(
                [directory],
                "local-test-device",
                "local-test-host",
                burst_threshold=2,
                burst_window_seconds=5,
            )
            monitor.start()
            try:
                executable = Path(directory) / "observed.exe"
                executable.touch()
                time.sleep(0.25)
                executable.touch()
                executable.unlink()

                collected = []
                deadline = time.time() + 5
                while time.time() < deadline:
                    collected = monitor.pending(100)
                    types = {item["eventType"] for item in collected}
                    if "executable-created" in types and "file-deleted" in types:
                        break
                    time.sleep(0.05)

                event_types = {item["eventType"] for item in collected}
                self.assertIn("executable-created", event_types)
                self.assertIn("file-deleted", event_types)
                self.assertTrue(any(item["payload"].get("path", "").endswith("observed.exe") for item in collected))
                self.assertTrue(any(item["eventType"] == "file-modification-burst" for item in collected))
                self.assertTrue(all(item["deviceId"] == "local-test-device" for item in collected))
                monitor.acknowledge([item["eventId"] for item in collected])
            finally:
                monitor.stop()

    def test_health_telemetry_contains_real_system_and_agent_metadata(self):
        info = device_info()
        telemetry = telemetry_payload(processes=collect_processes(limit=20))

        self.assertEqual(info["hostName"], socket.gethostname())
        self.assertTrue(info["osName"])
        self.assertTrue(info["osVersion"])
        self.assertTrue(info["agentVersion"])
        self.assertGreaterEqual(telemetry["cpuPercent"], 0)
        self.assertGreater(telemetry["memoryTotalBytes"], 0)
        self.assertGreaterEqual(telemetry["memoryUsagePercent"], 0)
        self.assertGreater(telemetry["diskTotalBytes"], 0)
        self.assertEqual(telemetry["processes"][0]["processId"] >= 0, True)

    def test_event_metadata_has_unique_ids_and_authenticated_device_context(self):
        first = event("device-1", "host-1", "process", "process-started", "Process sensor", {})
        second = event("device-1", "host-1", "process", "process-stopped", "Process sensor", {})

        self.assertNotEqual(first["eventId"], second["eventId"])
        self.assertEqual(first["deviceId"], "device-1")
        self.assertEqual(first["hostName"], "host-1")
        self.assertTrue(first["occurredAt"])
        self.assertTrue(first["source"])

    def test_initial_process_baseline_emits_a_real_inventory_snapshot(self):
        processes = collect_processes(limit=20)
        events = process_events(None, processes, "local-test-device", "local-test-host")

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["eventType"], "process-snapshot")
        self.assertGreater(events[0]["payload"]["processCount"], 0)
        self.assertTrue(events[0]["payload"]["processes"])

    def test_read_only_mitre_inventory_reports_available_facts_without_mutating_configuration(self):
        windows_inventory = {
            "localAccounts": [{"name": "operator", "enabled": True}],
            "networkConfiguration": [{"interfaceAlias": "Ethernet", "ipv4Addresses": ["192.0.2.10"]}],
            "scheduledTasks": [{"taskName": "Updater", "taskPath": "\\Vendor\\", "state": "Ready"}],
            "neighborCache": [{"ipAddress": "192.0.2.1", "state": "Reachable"}],
            "availability": {
                "localAccounts": True,
                "networkConfiguration": True,
                "scheduledTasks": True,
                "neighborCache": True,
            },
        }
        with patch("collectors.mitre_collector._run_powershell", return_value=windows_inventory), \
                patch("collectors.mitre_collector._registry_runkey_inventory", return_value={
                    "available": True,
                    "keys": [{"keyPath": "Run", "valueName": "Updater", "dataType": 1, "valueHash": "a" * 64}],
                }):
            inventory = collect_inventory()

        self.assertTrue(inventory["readOnly"])
        self.assertEqual(inventory["localAccounts"], windows_inventory["localAccounts"])
        self.assertEqual(inventory["scheduledTasks"], windows_inventory["scheduledTasks"])
        self.assertTrue(inventory["neighborCacheIsLocalOnly"])
        self.assertTrue(inventory["collectionAvailability"]["localAccounts"])
        self.assertEqual(inventory["registryRunKeys"]["keys"][0]["valueName"], "Updater")
        for script in (INVENTORY_SCRIPT, AUDIT_SCRIPT):
            self.assertNotRegex(
                script.lower(),
                r"\b(set-item|new-item|remove-item|register-scheduledtask|unregister-scheduledtask|"
                r"start-process|invoke-expression|new-scheduledtask)\b",
            )
        self.assertIn("Get-NetNeighbor", INVENTORY_SCRIPT)
        self.assertNotIn("Test-Connection", INVENTORY_SCRIPT)

    def test_windows_audit_events_map_to_six_discovery_signals_and_two_persistence_signals(self):
        process_commands = [
            ("T1082", "systeminfo.exe"),
            ("T1033", "whoami.exe"),
            ("T1087.001", "Get-LocalUser"),
            ("T1018", "net view"),
            ("T1016", "ipconfig /all"),
            ("T1057", "tasklist.exe"),
        ]
        raw_events = [{
            "logName": "Security",
            "auditEventId": 4688,
            "recordId": str(index),
            "occurredAt": "2026-01-01T00:00:00Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"CommandLine": command, "NewProcessName": command.split()[0]},
        } for index, (_technique, command) in enumerate(process_commands)]
        raw_events.extend([
            {
                "logName": "Security",
                "auditEventId": 4698,
                "recordId": "task-record",
                "occurredAt": "2026-01-01T00:00:00Z",
                "provider": "Microsoft-Windows-Security-Auditing",
                "data": {"TaskName": "\\Vendor\\Updater"},
            },
            {
                "logName": "Microsoft-Windows-Sysmon/Operational",
                "auditEventId": 13,
                "recordId": "registry-record",
                "occurredAt": "2026-01-01T00:00:00Z",
                "provider": "Microsoft-Windows-Sysmon",
                "data": {"TargetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"},
            },
        ])

        events = _audit_events("enrolled-device", "workstation", raw_events)

        self.assertEqual(len(events), 8)
        self.assertTrue(all(item["sourceKind"] == "LIVE" for item in events))
        self.assertTrue(all(item["deviceId"] == "enrolled-device" for item in events))
        self.assertTrue(all("commandLine" not in item["payload"] for item in events))
        self.assertEqual({item["eventType"] for item in events}, {
            "windows-process-audit", "windows-task-audit", "windows-registry-audit"
        })

    def test_local_account_domain_enumeration_is_not_mislabeled_as_local_only(self):
        event_data = [{
            "logName": "Security",
            "auditEventId": 4688,
            "recordId": "domain-account-query",
            "occurredAt": "2026-01-01T00:00:00Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"CommandLine": "net user /domain", "NewProcessName": "C:\\Windows\\System32\\net.exe"},
        }]
        self.assertEqual(_audit_events("device", "host", event_data), [])


if __name__ == "__main__":
    unittest.main()
