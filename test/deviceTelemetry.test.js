const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const mongoose = require('mongoose');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const jwt = require('jsonwebtoken');
const { JWT_SECRET, requireUser } = require('../middleware/userAuth');
const {
    validateDeviceInfo,
    validateTelemetry,
    toTelemetrySnapshot
} = require('../utils/deviceTelemetry');
const agentRoutes = require('../routes/agent');
const Device = require('../models/Device');
const DeviceTelemetry = require('../models/DeviceTelemetry');

function validDeviceInfo() {
    return {
        hostName: 'workstation',
        osName: 'Windows 11',
        osVersion: '10.0.22631',
        architecture: 'x64',
        agentVersion: '1.0.0'
    };
}

function validTelemetry() {
    return {
        cpuPercent: 12.5,
        memoryTotalBytes: 16_000_000_000,
        memoryAvailableBytes: 8_000_000_000,
        memoryUsagePercent: 50,
        diskTotalBytes: 1_000_000_000_000,
        diskAvailableBytes: 600_000_000_000,
        diskUsagePercent: 40,
        uptimeSeconds: 1000,
        networkStatus: 'connected',
        networkInterfaces: [{
            name: 'Ethernet',
            addresses: [{ address: '192.168.1.2', family: 'IPv4', internal: false }]
        }]
    };
}

test('validates device enrollment metadata and telemetry', () => {
    assert.equal(validateDeviceInfo(validDeviceInfo()), null);
    assert.equal(validateTelemetry(validTelemetry()), null);
});

test('rejects invalid utilization, impossible capacity, and unbounded interfaces', () => {
    const telemetry = validTelemetry();
    telemetry.cpuPercent = 101;
    assert.match(validateTelemetry(telemetry), /between 0 and 100/);

    const impossibleMemory = validTelemetry();
    impossibleMemory.memoryAvailableBytes = impossibleMemory.memoryTotalBytes + 1;
    assert.match(validateTelemetry(impossibleMemory), /Available memory/);

    const excessiveInterfaces = validTelemetry();
    excessiveInterfaces.networkInterfaces = Array.from({ length: 33 }, (_, index) => ({
        name: `interface-${index}`,
        addresses: []
    }));
    assert.match(validateTelemetry(excessiveInterfaces), /bounded array/);
});

test('telemetry snapshot keeps only supported reporting fields and timestamp', () => {
    const recordedAt = new Date('2026-01-01T00:00:00Z');
    const snapshot = toTelemetrySnapshot({ ...validTelemetry(), unrelated: 'discarded' }, recordedAt);
    assert.equal(snapshot.recordedAt, recordedAt);
    assert.equal(snapshot.cpuPercent, 12.5);
    assert.equal(Object.hasOwn(snapshot, 'unrelated'), false);
});

test('validates extended telemetry and preserves unavailable values instead of coercing them to zero', () => {
    const telemetry = {
        ...validTelemetry(),
        cpuPercent: null,
        logicalCpuCount: 8,
        memoryUsedBytes: 8_000_000_000,
        diskUsedBytes: 400_000_000_000,
        lastBootTime: '2026-01-01T00:00:00.000Z',
        networkInterfaces: [{
            name: 'Ethernet',
            status: 'up',
            addresses: [{ address: '192.168.1.2', family: 'IPv4', internal: false }]
        }],
        defenderAvailable: true,
        defenderRealTimeProtection: 'disabled',
        securityEventLogAvailable: true,
        failedLogonCount10m: 0,
        firewallStatus: 'enabled',
        firewallProfiles: [{ name: 'Domain', enabled: true }],
        processes: [{
            name: 'explorer',
            processId: 123,
            cpuPercent: null,
            memoryBytes: 10_000,
            startedAt: null
        }]
    };
    assert.equal(validateTelemetry(telemetry), null);
    const snapshot = toTelemetrySnapshot(telemetry);
    assert.equal(snapshot.cpuPercent, null);
    assert.equal(snapshot.processes[0].cpuPercent, null);
    assert.equal(snapshot.networkInterfaces[0].status, 'up');
    assert.equal(snapshot.failedLogonCount10m, 0);

    const invalidProcess = { ...telemetry, processes: [{ ...telemetry.processes[0], processId: -1 }] };
    assert.match(validateTelemetry(invalidProcess), /process record/);
    assert.match(validateTelemetry({ ...telemetry, failedLogonCount10m: -1 }), /Failed logon count/);
});

test('endpoint events pass validation at the exported ingestion boundary', () => {
    const event = {
        eventId: 'process-start-1',
        category: 'process',
        eventType: 'process-started',
        source: 'Windows process monitor',
        occurredAt: '2026-01-01T00:00:00.000Z',
        payload: { processName: 'notepad', processId: 123 },
        sourceKind: 'LIVE'
    };
    assert.equal(agentRoutes.validateEndpointEvents([event]), null);
    assert.match(agentRoutes.validateEndpointEvents([{ ...event, eventId: 'bad id' }]), /invalid/);
    assert.match(agentRoutes.validateEndpointEvents([event, event]), /unique/);
    assert.match(agentRoutes.validateEndpointEvents([{ ...event, payload: [] }]), /invalid/);
    assert.match(agentRoutes.validateEndpointEvents([{ ...event, occurredAt: 'not-a-date' }]), /invalid/);
    assert.match(agentRoutes.validateEndpointEvents([{ ...event, eventType: ' ' }]), /invalid/);
    assert.equal(agentRoutes.validateSecurityEvents([{
        category: 'agent',
        status: 'info',
        severity: 'info',
        eventType: 'agent-status',
        source: 'Windows endpoint',
        message: 'Agent is operating.',
        occurredAt: new Date().toISOString(),
        details: {}
    }]), null);
    assert.match(agentRoutes.validateSecurityEvents([{
        category: 'agent',
        status: 'info',
        eventType: 1,
        source: 'Windows endpoint',
        message: 'Agent is operating.'
    }]), /invalid/);
    assert.equal(typeof agentRoutes.recordAndAnalyze, 'function');
    assert.equal(typeof agentRoutes.validateSecurityEvents, 'function');
});

test('device and historical telemetry models share the extended snapshot fields', async () => {
    const owner = new mongoose.Types.ObjectId();
    const device = new mongoose.Types.ObjectId();
    const sample = {
        ...validTelemetry(),
        cpuPercent: null,
        logicalCpuCount: 4,
        memoryUsedBytes: 8_000_000_000,
        diskUsedBytes: 400_000_000_000,
        defenderRealTimeProtection: 'unavailable',
        firewallStatus: 'unavailable',
        processes: null
    };
    const snapshot = toTelemetrySnapshot(sample);
    const deviceRecord = new Device({
        owner,
        hostName: 'workstation',
        osName: 'Windows 11 Pro',
        osVersion: '10.0.22631',
        architecture: 'x64',
        agentVersion: '1.0.0',
        credentialHash: 'a'.repeat(64),
        latestTelemetry: snapshot
    });
    const historyRecord = new DeviceTelemetry({ device, owner, ...snapshot });
    await deviceRecord.validate();
    await historyRecord.validate();

    assert.equal(deviceRecord.status, 'offline');
    assert.equal(historyRecord.cpuPercent, null);
    assert.equal(historyRecord.logicalCpuCount, 4);
    assert.equal(historyRecord.memoryUsedBytes, 8_000_000_000);
    assert.equal(historyRecord.defenderRealTimeProtection, 'unavailable');
});

test('user auth middleware verifies JWTs and populates an owner identity', () => {
    const userId = '507f1f77bcf86cd799439011';
    const token = jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: '1m' });
    const req = { get: () => `Bearer ${token}` };
    const res = {
        statusCode: null,
        body: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            this.body = body;
            return this;
        }
    };
    let nextCalled = false;

    requireUser(req, res, () => { nextCalled = true; });

    assert.equal(nextCalled, true);
    assert.equal(req.userId, userId);
    assert.equal(res.statusCode, null);
});

test('user auth middleware rejects invalid credentials', () => {
    const req = { get: () => 'Bearer invalid-token' };
    const res = {
        statusCode: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            this.body = body;
            return this;
        }
    };

    requireUser(req, res, () => assert.fail('invalid token must not continue'));

    assert.equal(res.statusCode, 401);
});
