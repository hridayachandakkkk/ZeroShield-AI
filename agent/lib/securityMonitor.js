const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);
const SECURITY_CHECK_SCRIPT = [
    '$result = @{ defender = $null; firewall = $null; defenderError = $null; firewallError = $null }',
    'try { $s = Get-MpComputerStatus -ErrorAction Stop; $result.defender = @{ antivirusEnabled = [bool]$s.AntivirusEnabled; realTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled } } catch { $result.defenderError = "Defender status is unavailable or unsupported." }',
    'try { $profiles = @(Get-NetFirewallProfile -ErrorAction Stop); if ($profiles.Count -eq 0) { throw "No firewall profiles were returned." }; $result.firewall = @{}; foreach ($p in $profiles) { $result.firewall[$p.Name] = [bool]$p.Enabled } } catch { $result.firewallError = "Firewall status is unavailable or unsupported." }',
    '$result | ConvertTo-Json -Compress -Depth 4'
].join('; ');

async function readSecurityStatus() {
    const { stdout } = await execFileAsync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'RemoteSigned',
        '-Command',
        SECURITY_CHECK_SCRIPT
    ], { windowsHide: true, timeout: 10000, maxBuffer: 1024 * 1024 });
    return JSON.parse(stdout.trim());
}

function changeEvent(category, source, after) {
    const enabled = typeof after === 'boolean'
        ? after
        : Object.keys(after).length > 0 && Object.values(after).every(Boolean);
    return {
        category,
        eventType: `${category}-status-${enabled ? 'enabled' : 'disabled'}`,
        status: 'changed',
        severity: enabled ? 'info' : 'warning',
        source,
        message: `${source} protection is ${enabled ? 'enabled' : 'not fully enabled'}.`,
        details: typeof after === 'boolean'
            ? { realTimeProtectionEnabled: after }
            : { firewallProfiles: Object.entries(after).map(([name, value]) => ({ name, enabled: value })) }
    };
}

function unavailableEvent(category, source) {
    return {
        category,
        eventType: `${category}-check-unavailable`,
        status: 'unavailable',
        severity: 'info',
        source,
        message: `${source} status check is unavailable or unsupported. No protection state was inferred.`
    };
}

class SecurityMonitor {
    constructor() {
        this.previous = null;
        this.unavailableReported = new Set();
        this.current = null;
    }

    async check() {
        let current;
        try {
            current = await readSecurityStatus();
        } catch (error) {
            this.current = null;
            return ['defender', 'firewall'].filter((category) => !this.unavailableReported.has(category))
                .map((category) => {
                    this.unavailableReported.add(category);
                    return unavailableEvent(
                        category,
                        category === 'defender' ? 'Windows Defender' : 'Windows Firewall'
                    );
                });
        }
        this.current = current;

        const events = [];
        for (const check of [
            { category: 'defender', source: 'Windows Defender', value: current.defender, error: current.defenderError },
            { category: 'firewall', source: 'Windows Firewall', value: current.firewall, error: current.firewallError }
        ]) {
            if (check.error || check.value === null || check.value === undefined) {
                if (!this.unavailableReported.has(check.category)) {
                    events.push(unavailableEvent(check.category, check.source));
                    this.unavailableReported.add(check.category);
                }
                continue;
            }

            this.unavailableReported.delete(check.category);
            const previousValue = this.previous && this.previous[check.category];
            const firstObservationDisabled = previousValue === undefined &&
                (typeof check.value === 'boolean' ? !check.value : !Object.values(check.value).every(Boolean));
            if (
                firstObservationDisabled ||
                (previousValue !== undefined && JSON.stringify(previousValue) !== JSON.stringify(check.value))
            ) {
                events.push(changeEvent(check.category, check.source, check.value));
            }
        }
        this.previous = {
            defender: current.defender || undefined,
            firewall: current.firewall || undefined
        };
        return events;
    }

    getStatus() {
        const defender = this.current && this.current.defender;
        const firewall = this.current && this.current.firewall;
        const firewallProfiles = firewall
            ? Object.entries(firewall).map(([name, enabled]) => ({ name, enabled }))
            : null;
        const firewallStatus = !firewallProfiles || firewallProfiles.length === 0
            ? 'unavailable'
            : firewallProfiles.every((profile) => profile.enabled)
                ? 'enabled'
                : 'disabled';
        return {
            defenderAvailable: defender ? true : null,
            realTimeProtectionEnabled: typeof defender?.realTimeProtectionEnabled === 'boolean'
                ? defender.realTimeProtectionEnabled
                : null,
            firewallStatus,
            firewallProfiles
        };
    }
}

module.exports = { SecurityMonitor };
