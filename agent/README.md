# ZeroShield Windows Agent

This agent supports Windows 10/11 and reports host/OS edition, version and build, CPU, memory, system-drive capacity, uptime/last boot, network interface names/status/IP addresses, backend connectivity, a bounded process resource snapshot, and read-only Windows Defender/Firewall status. It also reports process/network changes and the count (not account names or event contents) of recent failed Windows logons when the Security event log is accessible. It does not collect passwords, keystrokes, command lines, personal documents, browser history, or file contents, and it does not run remote commands. Process data is limited to the process name, ID, CPU/memory use, and start time.

## Requirements and enrollment

- Install Node.js 18.15 or newer on the Windows device.
- In ZeroShield, sign in and create a one-time enrollment code from **Endpoint Monitoring**.
- In PowerShell, from this directory, run:

```powershell
node .\index.js enroll --api-url https://your-zeroshield-host/api
```

For local development on the same PC, `http://127.0.0.1:3000/api` is allowed. Other non-HTTPS URLs are rejected. The code is requested interactively instead of being placed in shell history or process arguments. It expires after ten minutes and can be used once.

The issued device credential is encrypted with Windows DPAPI for the current Windows user and stored under `%APPDATA%\ZeroShield`. Enrollment and agent startup must run as that same Windows user; an existing credential/configuration is preserved and blocks accidental re-enrollment. The backend stores only a SHA-256 hash of the credential.

## Start, stop, and uninstall

To run visibly in the current terminal:

```powershell
node .\index.js run
```

Press `Ctrl+C` to stop. To run in the background only after explicit installation and enrollment, install a Scheduled Task for the current user:

```powershell
.\install.ps1
```

The task starts at that user's logon and is started immediately. Controls:

```powershell
.\stop.ps1
.\uninstall.ps1
```

Uninstall removes the task and this user's local agent credentials/configuration. Remove the corresponding device in ZeroShield to revoke its server-side credential and delete its telemetry/event history.

## Optional security status checks

Read-only Defender and Firewall status checks use `Get-MpComputerStatus` and `Get-NetFirewallProfile` and run by default every five minutes. Set `ZERO_SHIELD_SECURITY_CHECKS=0` in the environment used to launch the agent/task to disable them. Actual disabled protection controls can create explainable endpoint findings; unavailable or unsupported checks are explicitly reported as **unavailable** and never presented as a confirmed protection state.

Heartbeat telemetry is sampled every 30 seconds. Historical metric snapshots are stored at most every five minutes and retained for 30 days. A device is Online only after an authenticated heartbeat and becomes Offline after the configured `DEVICE_HEARTBEAT_TIMEOUT_MS` (90 seconds by default) without one. Socket.IO device updates are sent only to the authenticated device owner's room. Set `ZERO_SHIELD_API_URL` to override the default API URL when not passing `--api-url`.
