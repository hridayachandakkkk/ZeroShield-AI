const MAX_NETWORK_INTERFACES = 32;
const MAX_ADDRESSES_PER_INTERFACE = 16;
const MAX_PROCESSES = 100;
const MAX_FIREWALL_PROFILES = 8;

function isBoundedString(value, maxLength) {
    return typeof value === 'string' && value.trim().length > 0 && value.length <= maxLength;
}

function isPercentage(value) {
    return value === undefined || value === null || (Number.isFinite(value) && value >= 0 && value <= 100);
}

function isNonNegativeInteger(value) {
    return value === undefined || value === null || (Number.isSafeInteger(value) && value >= 0);
}

function validateDeviceInfo(info) {
    if (!info || typeof info !== 'object' || Array.isArray(info)) return 'Device information is required.';
    if (!isBoundedString(info.hostName, 255)) return 'A valid device hostname is required.';
    if (!isBoundedString(info.osName, 100)) return 'A valid operating system name is required.';
    if (!isBoundedString(info.osVersion, 100)) return 'A valid operating system version is required.';
    if (info.windowsEdition !== undefined && info.windowsEdition !== null && !isBoundedString(info.windowsEdition, 100)) {
        return 'Windows edition must be a bounded string when available.';
    }
    if (info.osBuild !== undefined && info.osBuild !== null && !isBoundedString(info.osBuild, 32)) {
        return 'Operating system build must be a bounded string when available.';
    }
    if (!isBoundedString(info.architecture, 32)) return 'A valid device architecture is required.';
    if (!isBoundedString(info.agentVersion, 32)) return 'A valid agent version is required.';
    return null;
}

function validateTelemetry(telemetry) {
    if (!telemetry || typeof telemetry !== 'object' || Array.isArray(telemetry)) {
        return 'Telemetry is required.';
    }

    const percentages = [
        telemetry.cpuPercent,
        telemetry.memoryUsagePercent,
        telemetry.diskUsagePercent
    ];
    if (!percentages.every(isPercentage)) return 'CPU, memory, and disk usage must be between 0 and 100 when available.';

    const byteValues = [
        telemetry.memoryTotalBytes,
        telemetry.memoryUsedBytes,
        telemetry.memoryAvailableBytes,
        telemetry.diskTotalBytes,
        telemetry.diskUsedBytes,
        telemetry.diskAvailableBytes,
        telemetry.uptimeSeconds
    ];
    if (!byteValues.every(isNonNegativeInteger)) {
        return 'Memory, disk, and uptime values must be non-negative safe integers when available.';
    }
    if (
        Number.isSafeInteger(telemetry.memoryAvailableBytes) &&
        Number.isSafeInteger(telemetry.memoryTotalBytes) &&
        telemetry.memoryAvailableBytes > telemetry.memoryTotalBytes
    ) {
        return 'Available memory cannot exceed total memory.';
    }
    if (
        Number.isSafeInteger(telemetry.memoryUsedBytes) &&
        Number.isSafeInteger(telemetry.memoryTotalBytes) &&
        telemetry.memoryUsedBytes > telemetry.memoryTotalBytes
    ) {
        return 'Used memory cannot exceed total memory.';
    }
    if (
        Number.isSafeInteger(telemetry.memoryUsedBytes) &&
        Number.isSafeInteger(telemetry.memoryAvailableBytes) &&
        Number.isSafeInteger(telemetry.memoryTotalBytes) &&
        telemetry.memoryUsedBytes + telemetry.memoryAvailableBytes !== telemetry.memoryTotalBytes
    ) {
        return 'Used and available memory must equal total memory.';
    }
    if (
        Number.isSafeInteger(telemetry.diskAvailableBytes) &&
        Number.isSafeInteger(telemetry.diskTotalBytes) &&
        telemetry.diskAvailableBytes > telemetry.diskTotalBytes
    ) {
        return 'Available disk space cannot exceed total disk space.';
    }
    if (
        Number.isSafeInteger(telemetry.diskUsedBytes) &&
        Number.isSafeInteger(telemetry.diskTotalBytes) &&
        telemetry.diskUsedBytes > telemetry.diskTotalBytes
    ) {
        return 'Used disk space cannot exceed total disk capacity.';
    }
    if (
        Number.isSafeInteger(telemetry.diskUsedBytes) &&
        Number.isSafeInteger(telemetry.diskAvailableBytes) &&
        Number.isSafeInteger(telemetry.diskTotalBytes) &&
        telemetry.diskUsedBytes + telemetry.diskAvailableBytes !== telemetry.diskTotalBytes
    ) {
        return 'Used and available disk space must equal total disk capacity.';
    }
    for (const [totalBytes, usedBytes, availableBytes, percent, label] of [
        [
            telemetry.memoryTotalBytes,
            telemetry.memoryUsedBytes,
            telemetry.memoryAvailableBytes,
            telemetry.memoryUsagePercent,
            'Memory'
        ],
        [
            telemetry.diskTotalBytes,
            telemetry.diskUsedBytes,
            telemetry.diskAvailableBytes,
            telemetry.diskUsagePercent,
            'Disk'
        ]
    ]) {
        const used = Number.isSafeInteger(usedBytes)
            ? usedBytes
            : Number.isSafeInteger(totalBytes) && Number.isSafeInteger(availableBytes)
                ? totalBytes - availableBytes
                : null;
        if (Number.isSafeInteger(totalBytes) && totalBytes > 0 && used !== null &&
            Number.isFinite(percent) && Math.abs(percent - (used / totalBytes * 100)) > 1) {
            return `${label} utilization does not match the reported capacity values.`;
        }
    }
    if (telemetry.logicalCpuCount !== undefined && telemetry.logicalCpuCount !== null &&
        (!Number.isSafeInteger(telemetry.logicalCpuCount) || telemetry.logicalCpuCount < 1)) {
        return 'Logical CPU count must be a positive safe integer when available.';
    }
    if (telemetry.lastBootTime !== undefined && telemetry.lastBootTime !== null &&
        (typeof telemetry.lastBootTime !== 'string' || Number.isNaN(Date.parse(telemetry.lastBootTime)))) {
        return 'Last boot time must be a valid timestamp when available.';
    }
    if (!['connected', 'disconnected', 'unknown'].includes(telemetry.networkStatus)) {
        return 'Network status must be connected, disconnected, or unknown.';
    }
    if (telemetry.networkInterfaces !== null && telemetry.networkInterfaces !== undefined &&
        (!Array.isArray(telemetry.networkInterfaces) || telemetry.networkInterfaces.length > MAX_NETWORK_INTERFACES)) {
        return 'Network interfaces must be a bounded array.';
    }

    for (const networkInterface of telemetry.networkInterfaces || []) {
        if (!networkInterface || !isBoundedString(networkInterface.name, 128)) {
            return 'Each network interface must have a valid name.';
        }
        if (networkInterface.status !== undefined && !['up', 'down', 'unknown'].includes(networkInterface.status)) {
            return 'Network interface status must be up, down, or unknown.';
        }
        if (!Array.isArray(networkInterface.addresses) || networkInterface.addresses.length > MAX_ADDRESSES_PER_INTERFACE) {
            return 'Each network interface must contain a bounded address array.';
        }
        for (const address of networkInterface.addresses) {
            if (
                !address ||
                !isBoundedString(address.address, 64) ||
                !['IPv4', 'IPv6'].includes(address.family) ||
                typeof address.internal !== 'boolean'
            ) {
                return 'Network interface addresses are invalid.';
            }
        }
    }
    if (telemetry.processes !== null && telemetry.processes !== undefined &&
        (!Array.isArray(telemetry.processes) || telemetry.processes.length > MAX_PROCESSES)) {
        return 'Process telemetry must be a bounded array.';
    }
    for (const process of telemetry.processes || []) {
        if (!process || !isBoundedString(process.name, 255) ||
            !Number.isSafeInteger(process.processId) || process.processId < 0 ||
            !isPercentage(process.cpuPercent) || !isNonNegativeInteger(process.memoryBytes) ||
            (process.startedAt !== undefined && process.startedAt !== null &&
                (typeof process.startedAt !== 'string' || Number.isNaN(Date.parse(process.startedAt))))) {
            return 'Process telemetry contains an invalid process record.';
        }
    }
    if (telemetry.defenderAvailable !== undefined && telemetry.defenderAvailable !== null &&
        typeof telemetry.defenderAvailable !== 'boolean') {
        return 'Defender availability must be a boolean or unavailable.';
    }
    if (telemetry.defenderRealTimeProtection !== undefined &&
        !['enabled', 'disabled', 'unavailable'].includes(telemetry.defenderRealTimeProtection)) {
        return 'Defender real-time protection status is invalid.';
    }
    if (telemetry.securityEventLogAvailable !== undefined && telemetry.securityEventLogAvailable !== null &&
        typeof telemetry.securityEventLogAvailable !== 'boolean') {
        return 'Security event log availability must be a boolean or unavailable.';
    }
    if (telemetry.failedLogonCount10m !== undefined && telemetry.failedLogonCount10m !== null &&
        (!Number.isSafeInteger(telemetry.failedLogonCount10m) || telemetry.failedLogonCount10m < 0)) {
        return 'Failed logon count must be a non-negative safe integer when available.';
    }
    if (telemetry.securityEventLogAvailable === true &&
        !Number.isSafeInteger(telemetry.failedLogonCount10m)) {
        return 'An available security event log must include its failed logon count.';
    }
    if (telemetry.firewallStatus !== undefined &&
        !['enabled', 'disabled', 'unavailable'].includes(telemetry.firewallStatus)) {
        return 'Firewall status is invalid.';
    }
    if (telemetry.firewallProfiles !== null && telemetry.firewallProfiles !== undefined &&
        (!Array.isArray(telemetry.firewallProfiles) || telemetry.firewallProfiles.length > MAX_FIREWALL_PROFILES)) {
        return 'Firewall profiles must be a bounded array.';
    }
    for (const profile of telemetry.firewallProfiles || []) {
        if (!profile || !isBoundedString(profile.name, 32) || typeof profile.enabled !== 'boolean') {
            return 'Firewall profile data is invalid.';
        }
    }
    return null;
}

function toTelemetrySnapshot(telemetry, recordedAt = new Date()) {
    const copyNullable = (key) => telemetry[key] === undefined ? undefined : telemetry[key];
    return {
        cpuPercent: telemetry.cpuPercent,
        logicalCpuCount: telemetry.logicalCpuCount,
        memoryTotalBytes: telemetry.memoryTotalBytes,
        memoryUsedBytes: telemetry.memoryUsedBytes,
        memoryAvailableBytes: telemetry.memoryAvailableBytes,
        memoryUsagePercent: telemetry.memoryUsagePercent,
        diskTotalBytes: telemetry.diskTotalBytes,
        diskUsedBytes: telemetry.diskUsedBytes,
        diskAvailableBytes: telemetry.diskAvailableBytes,
        diskUsagePercent: telemetry.diskUsagePercent,
        uptimeSeconds: telemetry.uptimeSeconds,
        lastBootTime: telemetry.lastBootTime ? new Date(telemetry.lastBootTime) : telemetry.lastBootTime,
        networkStatus: telemetry.networkStatus,
        networkInterfaces: telemetry.networkInterfaces === null ? null : (telemetry.networkInterfaces || []).map((networkInterface) => ({
            name: networkInterface.name,
            status: networkInterface.status || 'unknown',
            addresses: networkInterface.addresses.map((address) => ({
                address: address.address,
                family: address.family,
                internal: address.internal
            }))
        })),
        defenderAvailable: telemetry.defenderAvailable,
        defenderRealTimeProtection: telemetry.defenderRealTimeProtection,
        securityEventLogAvailable: telemetry.securityEventLogAvailable,
        failedLogonCount10m: telemetry.failedLogonCount10m,
        firewallStatus: telemetry.firewallStatus,
        firewallProfiles: copyNullable('firewallProfiles'),
        processes: copyNullable('processes'),
        recordedAt
    };
}

module.exports = { validateDeviceInfo, validateTelemetry, toTelemetrySnapshot };
