#!/usr/bin/env node

const readline = require('readline/promises');
const { stdin, stdout } = require('process');
const crypto = require('crypto');
const { normalizeApiUrl, requestJson } = require('./lib/api');
const {
    saveCredential,
    loadCredential,
    saveConfig,
    loadConfig,
    hasCredentialState
} = require('./lib/credentialStore');
const { collectTelemetry, collectDeviceInfo, collectWindowsDetails } = require('./lib/telemetry');
const { SecurityMonitor } = require('./lib/securityMonitor');

const HEARTBEAT_INTERVAL_MS = 30 * 1000;
const SECURITY_CHECK_INTERVAL_MS = 5 * 60 * 1000;

function argumentValue(name) {
    const index = process.argv.indexOf(name);
    return index >= 0 ? process.argv[index + 1] : undefined;
}

function safeErrorMessage(error, credential = '') {
    let message = String(error && error.message || 'Unknown agent error')
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .slice(0, 1000);
    if (credential) message = message.split(credential).join('[redacted]');
    return message.replace(/\b[A-Za-z0-9_-]{32,}\b/g, '[redacted]');
}

function ensureWindows() {
    if (process.platform !== 'win32') {
        throw new Error('The ZeroShield endpoint agent is supported on Windows 10 and Windows 11 only.');
    }
    const [major, minor] = process.versions.node.split('.').map(Number);
    if (major < 18 || (major === 18 && minor < 15)) {
        throw new Error('The ZeroShield endpoint agent requires Node.js 18.15 or newer.');
    }
}

async function promptForEnrollmentCode() {
    const prompt = readline.createInterface({ input: stdin, output: stdout });
    try {
        return (await prompt.question('Enter the one-time ZeroShield enrollment code: ')).trim().toUpperCase();
    } finally {
        prompt.close();
    }
}

async function enroll() {
    ensureWindows();
    if (hasCredentialState()) {
        throw new Error('Agent credential files already exist under this Windows user. They were preserved; run the agent or explicitly revoke the existing device before enrolling again.');
    }
    const apiUrl = normalizeApiUrl(argumentValue('--api-url') || process.env.ZERO_SHIELD_API_URL || 'http://127.0.0.1:3000/api');
    const code = await promptForEnrollmentCode();
    const windowsDetails = await collectWindowsDetails();
    const deviceInfo = collectDeviceInfo(windowsDetails.operatingSystem);
    const telemetry = await collectTelemetry(apiUrl, null, windowsDetails);
    delete telemetry.endpointEvents;
    const result = await requestJson(apiUrl, 'agent/enroll', {
        method: 'POST',
        body: { code, deviceInfo, telemetry }
    });

    saveCredential(result.credential);
    saveConfig({ apiUrl, deviceId: result.deviceId });
    console.log(`Enrolled ${result.device.hostName} (${result.deviceId}) with ZeroShield.`);
    console.log('The device credential is stored using Windows DPAPI for this Windows user.');
    console.log('Use .\\install.ps1 to install the visible logon task, or run "node .\\index.js run" in this window.');
}

async function reportConnectivityIssue(apiUrl, credential) {
    try {
        await requestJson(apiUrl, 'agent/security-events', {
            method: 'POST',
            credential,
            body: {
                events: [{
                    category: 'agent',
                    eventType: 'agent-connectivity-restored',
                    status: 'warning',
                    severity: 'warning',
                    source: 'ZeroShield Agent',
                    message: 'The agent restored its connection to the ZeroShield backend after an interruption.'
                }]
            }
        });
    } catch (error) {
        console.error(`Could not report the connectivity recovery event: ${safeErrorMessage(error, credential)}`);
    }
}

async function runAgent() {
    ensureWindows();
    const config = loadConfig();
    const apiUrl = normalizeApiUrl(config.apiUrl);
    const credential = loadCredential();
    const checksEnabled = process.env.ZERO_SHIELD_SECURITY_CHECKS !== '0';
    const securityMonitor = checksEnabled ? new SecurityMonitor() : null;
    let nextSecurityCheckAt = 0;
    let connectionWasInterrupted = false;
    let pendingEndpointEvents = [];

    console.log(`ZeroShield Agent running for device ${config.deviceId}. Press Ctrl+C to stop.`);
    if (checksEnabled) {
        console.log('Read-only Defender and Firewall status checks are enabled.');
    } else {
        console.log('Defender and Firewall status checks are disabled by ZERO_SHIELD_SECURITY_CHECKS=0.');
    }

    while (true) {
        const cycleStartedAt = Date.now();
        let heartbeatSucceeded = false;
        if (checksEnabled && Date.now() >= nextSecurityCheckAt) {
            try {
                const events = await securityMonitor.check();
                if (events.length) {
                    await requestJson(apiUrl, 'agent/security-events', {
                        method: 'POST',
                        credential,
                        body: { events }
                    });
                    const analysisEvents = events
                        .filter((event) => event.category === 'defender' || event.category === 'firewall')
                        .map((event) => {
                            const defenderDisabled = event.category === 'defender' &&
                                event.details?.realTimeProtectionEnabled === false;
                            const firewallDisabled = event.category === 'firewall' &&
                                event.details?.firewallProfiles?.some((profile) => profile.enabled === false);
                            const securityControl = event.category === 'defender'
                                ? 'Windows Defender real-time protection'
                                : 'Windows Firewall';
                            return {
                                eventId: crypto.randomUUID(),
                                category: 'behaviour',
                                eventType: event.eventType,
                                severity: event.severity === 'warning' ? 'medium' : 'info',
                                occurredAt: new Date().toISOString(),
                                source: event.source,
                                payload: {
                                    securityControl,
                                    securityControlDisabled: Boolean(defenderDisabled || firewallDisabled)
                                }
                            };
                        });
                    if (analysisEvents.length) {
                        await requestJson(apiUrl, 'agent/events', {
                            method: 'POST',
                            credential,
                            body: { events: analysisEvents }
                        });
                    }
                }
                nextSecurityCheckAt = Date.now() + SECURITY_CHECK_INTERVAL_MS;
            } catch (error) {
                console.error(`Defender and Firewall status could not be reported: ${safeErrorMessage(error, credential)}`);
                nextSecurityCheckAt = Date.now() + SECURITY_CHECK_INTERVAL_MS;
            }
        }
        try {
            const { endpointEvents, ...telemetry } = await collectTelemetry(
                apiUrl,
                securityMonitor ? securityMonitor.getStatus() : null
            );
            try {
                await requestJson(apiUrl, 'agent/heartbeat', {
                    method: 'POST',
                    credential,
                    body: { telemetry }
                });
                heartbeatSucceeded = true;
            } catch (error) {
                if (!Number.isInteger(error.status) || error.status >= 500) {
                    connectionWasInterrupted = true;
                }
                throw error;
            }
            pendingEndpointEvents = [...pendingEndpointEvents, ...endpointEvents].slice(-100);
        } catch (error) {
            console.error(`Heartbeat failed; the agent will retry: ${safeErrorMessage(error, credential)}`);
        }

        if (heartbeatSucceeded && pendingEndpointEvents.length) {
            try {
                await requestJson(apiUrl, 'agent/events', {
                    method: 'POST',
                    credential,
                    body: { events: pendingEndpointEvents }
                });
                pendingEndpointEvents = [];
            } catch (error) {
                console.error(`Endpoint events could not be reported; they will be retried: ${safeErrorMessage(error, credential)}`);
            }
        }

        if (heartbeatSucceeded && connectionWasInterrupted) {
            await reportConnectivityIssue(apiUrl, credential);
            connectionWasInterrupted = false;
        }

        const elapsed = Date.now() - cycleStartedAt;
        await new Promise((resolve) => setTimeout(resolve, Math.max(1000, HEARTBEAT_INTERVAL_MS - elapsed)));
    }
}

async function main() {
    const command = process.argv[2];
    if (command === 'enroll') return enroll();
    if (command === 'run') return runAgent();
    console.log('Usage: node index.js <enroll [--api-url URL] | run>');
    process.exitCode = 2;
}

main().catch((error) => {
    console.error(`ZeroShield Agent stopped: ${error.message}`);
    process.exitCode = 1;
});
