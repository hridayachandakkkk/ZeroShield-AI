const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const DeviceTelemetry = require('../models/DeviceTelemetry');
const DeviceEnrollmentCode = require('../models/DeviceEnrollmentCode');
const SecurityEvent = require('../models/SecurityEvent');
const Threat = require('../models/Threat');
const securityLogs = require('../services/securityLogs');
const originalRecordSecurityLogSafely = securityLogs.recordSecurityLogSafely;
securityLogs.recordSecurityLogSafely = async () => null;
const agentRoutes = require('../routes/agent');
delete require.cache[require.resolve('../routes/devicePresence')];
const { HEARTBEAT_TIMEOUT_MS, markStaleDevicesOffline } = require('../routes/devicePresence');

function telemetry() {
    return {
        cpuPercent: null,
        logicalCpuCount: 8,
        memoryTotalBytes: 16_000,
        memoryUsedBytes: 8_000,
        memoryAvailableBytes: 8_000,
        memoryUsagePercent: 50,
        diskTotalBytes: null,
        diskUsedBytes: null,
        diskAvailableBytes: null,
        diskUsagePercent: null,
        uptimeSeconds: 60,
        lastBootTime: null,
        networkStatus: 'connected',
        networkInterfaces: [],
        processes: null,
        defenderAvailable: null,
        defenderRealTimeProtection: 'unavailable',
        firewallStatus: 'unavailable',
        firewallProfiles: null
    };
}

test('enrollment starts offline and authenticated heartbeat persists telemetry and emits owner updates', async (t) => {
    const connectionDescriptor = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
    const originalDeviceFindOne = Device.findOne;
    const originalDeviceSave = Device.prototype.save;
    const originalTelemetryCreate = DeviceTelemetry.create;
    const originalEnrollmentFindOneAndUpdate = DeviceEnrollmentCode.findOneAndUpdate;
    const originalSecurityEventCreate = SecurityEvent.create;
    const originalThreatFindOne = Threat.findOne;
    const originalThreatCreate = Threat.create;
    const owner = new mongoose.Types.ObjectId();
    const code = 'A'.repeat(48);
    const persistedSamples = [];
    const persistedEvents = [];
    const persistedThreats = [];
    const emitted = [];
    let device;
    let enrollmentConsumed = false;

    Object.defineProperty(mongoose.connection, 'readyState', {
        configurable: true,
        writable: true,
        value: 1
    });
    DeviceEnrollmentCode.findOneAndUpdate = async () => {
        if (enrollmentConsumed) return null;
        enrollmentConsumed = true;
        return { owner };
    };
    Device.prototype.save = async function saveMock() {
        device = this;
        return this;
    };
    Device.findOne = () => ({
        select: async () => device
    });
    DeviceTelemetry.create = async (sample) => {
        persistedSamples.push(sample);
        return sample;
    };
    SecurityEvent.create = async (event) => {
        if (persistedEvents.some((item) => item.eventId === event.eventId)) {
            const duplicate = new Error('Duplicate endpoint event');
            duplicate.code = 11000;
            throw duplicate;
        }
        const saved = {
            ...event,
            _id: new mongoose.Types.ObjectId(),
            toObject() { return { ...this }; }
        };
        persistedEvents.push(saved);
        return saved;
    };
    Threat.findOne = () => ({ sort: async () => null });
    Threat.create = async (threat) => {
        const saved = new Threat(threat);
        persistedThreats.push(saved);
        return saved;
    };
    t.after(() => {
        Device.findOne = originalDeviceFindOne;
        Device.prototype.save = originalDeviceSave;
        DeviceTelemetry.create = originalTelemetryCreate;
        DeviceEnrollmentCode.findOneAndUpdate = originalEnrollmentFindOneAndUpdate;
        SecurityEvent.create = originalSecurityEventCreate;
        Threat.findOne = originalThreatFindOne;
        Threat.create = originalThreatCreate;
        securityLogs.recordSecurityLogSafely = originalRecordSecurityLogSafely;
        if (connectionDescriptor) Object.defineProperty(mongoose.connection, 'readyState', connectionDescriptor);
        else delete mongoose.connection.readyState;
    });

    const app = express();
    app.use(express.json());
    app.set('io', {
        to(room) {
            return { emit: (name, value) => emitted.push({ room, name, value }) };
        }
    });
    app.use('/api/agent', agentRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const endpoint = `http://127.0.0.1:${server.address().port}/api/agent`;
    const enrolled = await fetch(`${endpoint}/enroll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            code,
            deviceInfo: {
                hostName: 'workstation',
                osName: 'Windows 11 Pro',
                osVersion: '10.0.22631',
                windowsEdition: 'Windows 11 Pro',
                osBuild: '22631',
                architecture: 'x64',
                agentVersion: '1.0.0'
            },
            telemetry: telemetry()
        })
    });
    assert.equal(enrolled.status, 201);
    const enrollment = await enrolled.json();
    assert.equal(device.status, 'offline');
    assert.equal(device.lastHeartbeat, null);
    assert.equal(persistedSamples.length, 0);
    assert.equal(emitted.some((event) => event.name === 'device:online'), false);

    const duplicateEnrollment = await fetch(`${endpoint}/enroll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            code,
            deviceInfo: {
                hostName: 'workstation',
                osName: 'Windows 11 Pro',
                osVersion: '10.0.22631',
                architecture: 'x64',
                agentVersion: '1.0.0'
            },
            telemetry: telemetry()
        })
    });
    assert.equal(duplicateEnrollment.status, 401);

    const authorization = `Bearer ${enrollment.credential}`;
    const heartbeat = () => fetch(`${endpoint}/heartbeat`, {
        method: 'POST',
        headers: { Authorization: authorization, 'Content-Type': 'application/json' },
        body: JSON.stringify({ telemetry: telemetry() })
    });
    const firstHeartbeat = await heartbeat();
    assert.equal(firstHeartbeat.status, 200);
    assert.equal(device.status, 'online');
    assert.ok(device.lastHeartbeat instanceof Date);
    assert.equal(persistedSamples.length, 1);
    assert.equal(String(persistedSamples[0].owner), String(owner));
    assert.equal(String(persistedSamples[0].device), String(device._id));
    assert.ok(emitted.some((event) => event.name === 'device:online'));
    assert.ok(emitted.some((event) => event.name === 'device:heartbeat'));
    assert.ok(emitted.some((event) => event.name === 'device:telemetry'));
    assert.ok(emitted.every((event) => event.room === `user:${owner}`));

    const secondHeartbeat = await heartbeat();
    assert.equal(secondHeartbeat.status, 200);
    assert.equal(persistedSamples.length, 1);
    device.status = 'offline';
    const onlineTransitionsBeforeReconnect = emitted.filter((event) => event.name === 'device:online').length;
    const reconnectHeartbeat = await heartbeat();
    assert.equal(reconnectHeartbeat.status, 200);
    assert.equal(device.status, 'online');
    assert.equal(emitted.filter((event) => event.name === 'device:online').length, onlineTransitionsBeforeReconnect + 1);

    const endpointEvents = [{
        eventId: 'defender-disabled-fixture',
        deviceId: 'untrusted-device-id',
        hostName: 'untrusted-host',
        category: 'behaviour',
        eventType: 'defender-status-disabled',
        severity: 'medium',
        occurredAt: new Date().toISOString(),
        source: 'Windows Defender',
        payload: {
            securityControl: 'Windows Defender real-time protection',
            securityControlDisabled: true
        },
        sourceKind: 'LIVE'
    }];
    const eventResponse = await fetch(`${endpoint}/events`, {
        method: 'POST',
        headers: { Authorization: authorization, 'Content-Type': 'application/json' },
        body: JSON.stringify({ events: endpointEvents })
    });
    assert.equal(eventResponse.status, 202);
    const eventResult = await eventResponse.json();
    assert.equal(eventResult.accepted, 1);
    assert.equal(eventResult.threats, 1);
    assert.equal(persistedEvents.length, 1);
    assert.equal(String(persistedEvents[0].owner), String(owner));
    assert.equal(String(persistedEvents[0].device), String(device._id));
    assert.equal(persistedEvents[0].deviceId, String(device._id));
    assert.equal(persistedEvents[0].hostName, device.hostName);
    assert.equal(persistedThreats.length, 1);
    assert.ok(emitted.some((event) => event.name === 'threat:detected'));

    const invalidResponse = await fetch(`${endpoint}/events`, {
        method: 'POST',
        headers: { Authorization: authorization, 'Content-Type': 'application/json' },
        body: JSON.stringify({ events: [{ ...endpointEvents[0], eventId: 'invalid id' }] })
    });
    assert.equal(invalidResponse.status, 400);
    assert.equal(persistedEvents.length, 1);
});

test('endpoint event validation accepts aggregated Windows login evidence', () => {
    const result = agentRoutes.validateEndpointEvents([{
        eventId: crypto.randomUUID(),
        category: 'login',
        eventType: 'repeated-authentication-failures',
        source: 'Windows Security event log',
        occurredAt: new Date().toISOString(),
        payload: { failureCount: 5, timeWindowMinutes: 10 }
    }]);
    assert.equal(result, null);
});

test('stale online devices transition Offline after the documented heartbeat timeout', async (t) => {
    const originalFind = Device.find;
    const originalFindOneAndUpdate = Device.findOneAndUpdate;
    const staleDevice = {
        _id: new mongoose.Types.ObjectId(),
        owner: new mongoose.Types.ObjectId(),
        hostName: 'stale-workstation',
        lastHeartbeat: new Date(Date.now() - HEARTBEAT_TIMEOUT_MS - 1000)
    };
    const emitted = [];
    let findFilter;
    let updateFilter;
    Device.find = (filter) => {
        findFilter = filter;
        return { select: async () => [staleDevice] };
    };
    Device.findOneAndUpdate = (filter) => {
        updateFilter = filter;
        return { select: async () => ({ ...staleDevice, status: 'offline' }) };
    };
    t.after(() => {
        Device.find = originalFind;
        Device.findOneAndUpdate = originalFindOneAndUpdate;
        securityLogs.recordSecurityLogSafely = originalRecordSecurityLogSafely;
    });

    await markStaleDevicesOffline({
        to(room) {
            return { emit: (name, value) => emitted.push({ room, name, value }) };
        }
    });

    assert.equal(HEARTBEAT_TIMEOUT_MS, 90_000);
    assert.equal(findFilter.status, 'online');
    assert.ok(Date.now() - findFilter.lastHeartbeat.$lt.getTime() >= HEARTBEAT_TIMEOUT_MS - 1000);
    assert.equal(updateFilter.status, 'online');
    assert.ok(emitted.some((event) => event.name === 'device:offline'));
});
