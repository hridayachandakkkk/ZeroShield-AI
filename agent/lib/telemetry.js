const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);
const MAX_PROCESSES = 100;
let previousProcessCounters = null;
let previousProcessInventory = null;
let previousProcessSampleAt = null;
let previousNetwork = null;
let lastFailedLoginWindow = null;

const WINDOWS_DETAILS_SCRIPT = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$result = @{ operatingSystem = $null; adapters = $null; processes = $null; processInventory = $null; failedLogonCount = $null; securityEventLogAvailable = $false }',
    'try { $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; $result.operatingSystem = @{ caption = $o.Caption; version = $o.Version; buildNumber = $o.BuildNumber; architecture = $o.OSArchitecture; lastBootTime = $o.LastBootUpTime.ToUniversalTime().ToString("o") } } catch {}',
    'try { $result.adapters = @(Get-NetAdapter -ErrorAction Stop | Select-Object Name, Status | ForEach-Object { @{ name = $_.Name; status = [string]$_.Status } }) } catch {}',
    'try { $all = @(Get-Process -ErrorAction Stop); $result.processes = @($all | Sort-Object WorkingSet64 -Descending | Select-Object -First 100 | ForEach-Object { $started = $null; $cpu = $null; try { $started = $_.StartTime.ToUniversalTime().ToString("o") } catch {}; try { $cpu = [double]$_.CPU } catch {}; @{ name = $_.ProcessName; processId = [int]$_.Id; cpuSeconds = $cpu; memoryBytes = [int64]$_.WorkingSet64; startedAt = $started } }); $result.processInventory = @($all | ForEach-Object { @{ name = $_.ProcessName; processId = [int]$_.Id } }) } catch {}',
    'try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction Stop); $result.failedLogonCount = $events.Count; $result.securityEventLogAvailable = $true } catch { if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") { $result.failedLogonCount = 0; $result.securityEventLogAvailable = $true } }',
    '$result | ConvertTo-Json -Compress -Depth 5'
].join('; ');

function sumCpuTimes(cpus) {
    return cpus.reduce((totals, cpu) => {
        for (const [mode, value] of Object.entries(cpu.times)) {
            totals[mode] = (totals[mode] || 0) + value;
        }
        return totals;
    }, {});
}

function calculateCpuPercent(before, after) {
    const beforeTotal = Object.values(before).reduce((sum, value) => sum + value, 0);
    const afterTotal = Object.values(after).reduce((sum, value) => sum + value, 0);
    const totalDelta = afterTotal - beforeTotal;
    const idleDelta = (after.idle || 0) - (before.idle || 0);
    if (totalDelta <= 0) throw new Error('CPU usage could not be sampled.');
    return Math.max(0, Math.min(100, Number(((1 - idleDelta / totalDelta) * 100).toFixed(1))));
}

function calculateProcessCpuPercent(previous, current, elapsedMs, logicalCpuCount) {
    if (!previous || !Number.isFinite(current.cpuSeconds) || !Number.isFinite(previous.cpuSeconds) ||
        elapsedMs <= 0 || logicalCpuCount < 1 || current.startedAt !== previous.startedAt) return null;
    const percent = ((current.cpuSeconds - previous.cpuSeconds) / (elapsedMs / 1000) / logicalCpuCount) * 100;
    return Math.max(0, Math.min(100, Number(percent.toFixed(1))));
}

function delay(milliseconds) {
    return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function sampleCpuPercent() {
    const before = sumCpuTimes(os.cpus());
    await delay(250);
    const after = sumCpuTimes(os.cpus());
    return calculateCpuPercent(before, after);
}

function collectNetworkInterfaces(adapterStatus = null) {
    const adapterByName = new Map((adapterStatus || []).map((adapter) => [
        String(adapter.name).toLowerCase(),
        adapter
    ]));
    const interfaces = os.networkInterfaces();
    const names = new Map(Object.entries(interfaces).map(([name, addresses]) => [name.toLowerCase(), {
        name,
        addresses
    }]));
    for (const [key, adapter] of adapterByName) {
        if (!names.has(key)) names.set(key, { name: adapter.name, addresses: [] });
    }
    return [...names.values()]
        .map(({ name, addresses }) => {
            const adapter = adapterByName.get(name.toLowerCase());
            const adapterState = String(adapter?.status || '').toLowerCase();
            const isDown = ['down', 'disconnected', 'disabled', 'not present', 'lower layer down'].includes(adapterState);
            return {
                name,
                status: adapterState === 'up' ? 'up' : isDown ? 'down' : 'unknown',
                addresses: (addresses || []).slice(0, 16).map((address) => ({
                address: address.address,
                family: address.family === 4 || address.family === 'IPv4' ? 'IPv4' : 'IPv6',
                internal: Boolean(address.internal)
                }))
            };
        })
        .filter((networkInterface) => networkInterface.addresses.length > 0 || networkInterface.status !== 'unknown')
        .slice(0, 32);
}

function collectDiskSpace() {
    const systemDrive = process.env.SystemDrive;
    const drivePath = systemDrive ? `${systemDrive}\\` : path.parse(process.cwd()).root;
    if (typeof fs.statfsSync !== 'function') throw new Error('System drive capacity sampling is unsupported by this Node.js version.');
    const stats = fs.statfsSync(drivePath);
    const totalBytes = stats.blocks * stats.bsize;
    const availableBytes = (Number.isFinite(stats.bavail) ? stats.bavail : stats.bfree) * stats.bsize;
    if (!Number.isSafeInteger(totalBytes) || !Number.isSafeInteger(availableBytes) ||
        totalBytes < availableBytes || totalBytes < 0 || availableBytes < 0) {
        throw new Error('Windows returned invalid system drive capacity values.');
    }
    return { totalBytes, usedBytes: totalBytes - availableBytes, availableBytes };
}

async function checkConnectivity(apiUrl) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
        const response = await fetch(new URL('health', `${apiUrl}/`), { signal: controller.signal });
        return response.ok ? 'connected' : 'disconnected';
    } catch (error) {
        return 'disconnected';
    } finally {
        clearTimeout(timeout);
    }
}

function normalizeArray(value) {
    if (value === null || value === undefined) return null;
    return Array.isArray(value) ? value : [value];
}

async function collectWindowsDetails() {
    try {
        const { stdout } = await execFileAsync('powershell.exe', [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'RemoteSigned',
            '-Command',
            WINDOWS_DETAILS_SCRIPT
        ], { windowsHide: true, timeout: 25000, maxBuffer: 2 * 1024 * 1024, encoding: 'utf8' });
        const result = JSON.parse(stdout.trim());
        return {
            operatingSystem: result.operatingSystem || null,
            adapters: normalizeArray(result.adapters),
            processes: normalizeArray(result.processes),
            processInventory: normalizeArray(result.processInventory),
            failedLogonCount: Number.isSafeInteger(result.failedLogonCount) && result.failedLogonCount >= 0
                ? result.failedLogonCount
                : null,
            securityEventLogAvailable: typeof result.securityEventLogAvailable === 'boolean'
                ? result.securityEventLogAvailable
                : null
        };
    } catch (error) {
        const stderr = String(error.stderr || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
        const detail = stderr
            ? stderr.replace(/\b[A-Za-z0-9_-]{32,}\b/g, '[redacted]').slice(0, 400)
            : error.code === 'ETIMEDOUT' || error.killed || error.signal
                ? 'The read-only Windows query timed out.'
                : `PowerShell telemetry query failed (${error.name || 'Error'}${error.code ? `, code ${error.code}` : ''}).`;
        console.warn(`[AGENT] Windows telemetry details are unavailable: ${detail}`);
        return {
            operatingSystem: null,
            adapters: null,
            processes: null,
            processInventory: null,
            failedLogonCount: null,
            securityEventLogAvailable: null
        };
    }
}

function collectProcessTelemetry(processList, processInventory, now, logicalCpuCount) {
    if (processList === null) return { processes: null, events: [] };
    const elapsedMs = previousProcessSampleAt === null ? 0 : now - previousProcessSampleAt;
    const inventoryById = new Map((processInventory || processList).map((process) => [process.processId, process]));
    const currentCounters = new Map();
    const processes = processList.slice(0, MAX_PROCESSES).map((process) => {
        const previous = previousProcessCounters && previousProcessCounters.get(process.processId);
        currentCounters.set(process.processId, process);
        return {
            name: process.name,
            processId: process.processId,
            cpuPercent: calculateProcessCpuPercent(previous, process, elapsedMs, logicalCpuCount),
            memoryBytes: process.memoryBytes,
            startedAt: process.startedAt || null
        };
    });

    const events = [];
    if (previousProcessInventory) {
        for (const process of inventoryById.values()) {
            if (!previousProcessInventory.has(process.processId)) {
                events.push({
                    category: 'process',
                    eventType: 'process-started',
                    source: 'Windows process monitor',
                    payload: { processName: process.name, processId: process.processId }
                });
            }
        }
        for (const [processId, process] of previousProcessInventory) {
            if (!inventoryById.has(processId)) {
                events.push({
                    category: 'process',
                    eventType: 'process-stopped',
                    source: 'Windows process monitor',
                    payload: { processName: process.name, processId }
                });
            }
        }
    }
    previousProcessCounters = currentCounters;
    previousProcessInventory = inventoryById;
    previousProcessSampleAt = now;
    return { processes, events: events.slice(0, 20) };
}

function collectNetworkChanges(networkInterfaces) {
    const current = new Map(networkInterfaces.map((item) => [
        item.name,
        JSON.stringify({ status: item.status, addresses: item.addresses.map(({ address, family }) => ({ address, family })) })
    ]));
    const events = [];
    if (previousNetwork) {
        for (const [name, value] of current) {
            if (previousNetwork.get(name) !== value) {
                events.push({
                    category: 'network',
                    eventType: 'network-interface-changed',
                    source: 'Windows network monitor',
                    payload: { interfaceName: name, status: networkInterfaces.find((item) => item.name === name).status }
                });
            }
        }
        for (const name of previousNetwork.keys()) {
            if (!current.has(name)) {
                events.push({
                    category: 'network',
                    eventType: 'network-interface-removed',
                    source: 'Windows network monitor',
                    payload: { interfaceName: name, status: 'down' }
                });
            }
        }
    }
    previousNetwork = current;
    return events;
}

function toProtectionStatus(value) {
    if (value === true) return 'enabled';
    if (value === false) return 'disabled';
    return 'unavailable';
}

async function collectTelemetry(apiUrl, securityStatus = null, windowsDetails = null) {
    const details = windowsDetails || await collectWindowsDetails();
    const now = Date.now();
    const logicalCpuCount = os.cpus().length || null;
    let cpuPercent = null;
    let disk = null;
    try {
        cpuPercent = await sampleCpuPercent();
    } catch (error) {
        console.warn(`[AGENT] CPU telemetry is unavailable: ${error.message}`);
    }
    try {
        disk = collectDiskSpace();
    } catch (error) {
        console.warn(`[AGENT] System drive telemetry is unavailable: ${error.message}`);
    }
    const networkInterfaces = collectNetworkInterfaces(details.adapters);
    const [networkStatus, memoryTotalBytes, memoryAvailableBytes] = await Promise.all([
        checkConnectivity(apiUrl),
        Promise.resolve(os.totalmem()),
        Promise.resolve(os.freemem())
    ]);
    const memoryUsedBytes = Number.isSafeInteger(memoryTotalBytes - memoryAvailableBytes)
        ? memoryTotalBytes - memoryAvailableBytes
        : null;
    const processTelemetry = collectProcessTelemetry(
        details.processes,
        details.processInventory,
        now,
        logicalCpuCount
    );
    const endpointEvents = [
        ...collectNetworkChanges(networkInterfaces),
        ...processTelemetry.events
    ];
    if (Number.isSafeInteger(details.failedLogonCount) && details.failedLogonCount >= 5) {
        const window = Math.floor(now / (10 * 60 * 1000));
        if (window !== lastFailedLoginWindow) {
            endpointEvents.push({
                category: 'login',
                eventType: 'repeated-authentication-failures',
                source: 'Windows Security event log',
                payload: { failureCount: details.failedLogonCount, timeWindowMinutes: 10 }
            });
            lastFailedLoginWindow = window;
        }
    }
    const nowText = new Date(now).toISOString();
    const stampedEvents = endpointEvents.slice(0, 50).map((event) => ({
        ...event,
        eventId: require('crypto').randomUUID(),
        occurredAt: nowText
    }));

    const hasInterface = networkInterfaces.some((networkInterface) =>
        networkInterface.addresses.some((address) => !address.internal)
    );
    const finalNetworkStatus = hasInterface && networkStatus === 'connected'
        ? 'connected'
        : networkStatus === 'disconnected' || !hasInterface ? 'disconnected' : 'unknown';
    const firewallProfiles = securityStatus?.firewallProfiles ?? null;
    const firewallStatus = securityStatus?.firewallStatus || 'unavailable';

    return {
        cpuPercent,
        logicalCpuCount,
        memoryTotalBytes: Number.isSafeInteger(memoryTotalBytes) ? memoryTotalBytes : null,
        memoryUsedBytes,
        memoryAvailableBytes: Number.isSafeInteger(memoryAvailableBytes) ? memoryAvailableBytes : null,
        memoryUsagePercent: Number.isSafeInteger(memoryTotalBytes) && memoryTotalBytes > 0 && memoryUsedBytes !== null
            ? Number((memoryUsedBytes / memoryTotalBytes * 100).toFixed(1))
            : null,
        diskTotalBytes: disk?.totalBytes ?? null,
        diskUsedBytes: disk?.usedBytes ?? null,
        diskAvailableBytes: disk?.availableBytes ?? null,
        diskUsagePercent: disk && disk.totalBytes > 0
            ? Number((disk.usedBytes / disk.totalBytes * 100).toFixed(1))
            : null,
        uptimeSeconds: Number.isFinite(os.uptime()) ? Math.floor(os.uptime()) : null,
        lastBootTime: details.operatingSystem?.lastBootTime || null,
        networkStatus: finalNetworkStatus,
        networkInterfaces,
        defenderAvailable: securityStatus?.defenderAvailable ?? null,
        defenderRealTimeProtection: toProtectionStatus(securityStatus?.realTimeProtectionEnabled),
        securityEventLogAvailable: details.securityEventLogAvailable,
        failedLogonCount10m: details.failedLogonCount,
        firewallStatus,
        firewallProfiles,
        processes: processTelemetry.processes,
        endpointEvents: stampedEvents
    };
}

function collectDeviceInfo(systemInfo = null) {
    return {
        hostName: os.hostname(),
        osName: systemInfo?.caption || 'Microsoft Windows',
        osVersion: systemInfo?.version || os.release(),
        windowsEdition: systemInfo?.caption || null,
        osBuild: systemInfo?.buildNumber || null,
        architecture: systemInfo?.architecture || os.arch(),
        agentVersion: require('../package.json').version
    };
}

module.exports = {
    calculateCpuPercent,
    calculateProcessCpuPercent,
    collectNetworkInterfaces,
    collectNetworkChanges,
    collectWindowsDetails,
    collectTelemetry,
    collectDeviceInfo
};
