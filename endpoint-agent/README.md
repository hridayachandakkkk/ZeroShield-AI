# ZeroShield Windows Endpoint Agent

This read-only, alert-only agent collects bounded process, network-connection, login,
configured-directory file-activity, Defender, resource, and MITRE ATT&CK telemetry from
explicitly enrolled Windows 10/11 devices. Process and connection inventory is sampled with
`psutil`; configured directories are watched with `watchdog`. MITRE inventory uses fixed
read-only Windows queries and read-only registry access. Process indicators are reduced
locally to allowlisted technique markers; raw command lines are not uploaded. The agent does
not read file contents, packet payloads, passwords, keystrokes, or browser data. Install
Python 3.9 or newer.

## Install

```powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item config.example.json config.json
```

Configure `apiUrl`, collection and heartbeat intervals, and the exact directories to watch
in `config.json`. Leave `protectedDirectories` empty to disable file monitoring. Process,
network, and pending-event limits can also be adjusted there. Do not place passwords or
API keys in configuration files. `enableMitreCollection` defaults to `true`;
`mitrePollIntervalSeconds` controls the read-only inventory and audit-log poll interval
(60-3600 seconds). Windows Security process/task auditing and Sysmon registry logging are
only detected when those channels are enabled and readable; ZeroShield does not enable them.

## Enroll

Create an enrollment code in the ZeroShield dashboard, then run:

```powershell
python .\agent.py enroll --api-url https://your-server/api
```

The enrollment code is entered interactively rather than passed in command-line arguments.

The server-issued device credential and locally buffered event payloads are protected with
Windows DPAPI and stored under `%LOCALAPPDATA%\ZeroShield`. Events remain queued until the
backend acknowledges them; the local queue is bounded and reports when capacity is exhausted.

## Run

```powershell
python .\agent.py run --config .\config.json
```

For a bounded local smoke test, add `--max-cycles 3`; regular monitoring runs until
Ctrl+C or SIGTERM.

Stop it with Ctrl+C or SIGTERM. The agent retries transient API failures, batches events,
and relies on backend acknowledgements and server-side event-ID uniqueness for deduplication.
It never executes suspicious files, blocks connections, quarantines files, terminates
processes, or modifies monitored devices.

The MITRE ATT&CK page supports owner-confirmed synthetic tests. These create database-only
simulation records and never create scheduled tasks, change Run/RunOnce registry values,
execute commands, or contact remote systems. Remote System Discovery is detected only from
matching existing audit evidence; the agent reads the local neighbor cache but performs no
network discovery.

The endpoint agent requires HTTPS for non-loopback backend URLs. For local development,
use `http://127.0.0.1:3000/api`.
