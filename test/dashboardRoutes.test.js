const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const http = require('node:http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const User = require('../models/User');
const Device = require('../models/Device');
const Threat = require('../models/Threat');
const SecurityEvent = require('../models/SecurityEvent');
const { HEARTBEAT_TIMEOUT_MS } = require('../routes/devicePresence');
const deviceRoutes = require('../routes/devices');
const threatRoutes = require('../routes/threats');

function authHeaders(owner, expiresIn = '5m') {
    return { Authorization: `Bearer ${jwt.sign({ id: String(owner) }, JWT_SECRET, { expiresIn })}` };
}

test('dashboard device, incident, and event APIs are owner-scoped and use fresh authenticated heartbeats', async (t) => {
    const databaseName = `zeroshield_dashboard_${crypto.randomBytes(6).toString('hex')}`;
    try {
        await mongoose.connect(`mongodb://127.0.0.1:27017/${databaseName}`, { serverSelectionTimeoutMS: 3000 });
    } catch (error) {
        t.skip(`Local MongoDB is unavailable for temporary dashboard integration tests: ${error.name}`);
        return;
    }
    t.after(async () => {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    });

    await Promise.all([Device.syncIndexes(), Threat.syncIndexes(), SecurityEvent.syncIndexes()]);
    const ownerA = new mongoose.Types.ObjectId();
    const ownerB = new mongoose.Types.ObjectId();
    await User.collection.insertMany([
        { _id: ownerA, name: 'Owner A', email: 'dashboard-a@example.invalid', password: 'not-used', role: 'admin' },
        { _id: ownerB, name: 'Owner B', email: 'dashboard-b@example.invalid', password: 'not-used', role: 'admin' }
    ]);

    const createDevice = (owner, hostName, status, lastHeartbeat) => Device.create({
        owner,
        hostName,
        osName: 'Windows 11',
        osVersion: '10.0',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash: crypto.randomBytes(32).toString('hex'),
        status,
        lastHeartbeat
    });
    const [freshDevice, staleDevice, privateDevice] = await Promise.all([
        createDevice(ownerA, 'OWNER-A-FRESH', 'offline', new Date(Date.now() - 1000)),
        createDevice(ownerA, 'OWNER-A-STALE', 'online', new Date(Date.now() - HEARTBEAT_TIMEOUT_MS - 1000)),
        createDevice(ownerB, 'OWNER-B-PRIVATE', 'online', new Date())
    ]);
    const createThreat = (owner, device, title, status = 'New') => Threat.create({
        owner,
        device,
        title,
        category: 'PROCESS',
        severity: 'High',
        riskScore: 70,
        evidenceQuality: 'medium',
        threatClass: 'Potential threat',
        status,
        explanation: 'Stored evidence requires review.',
        detectedAt: new Date()
    });
    const [publicThreat, resolvedThreat, privateThreat] = await Promise.all([
        createThreat(ownerA, freshDevice._id, 'Owner A incident'),
        createThreat(ownerA, staleDevice._id, 'Owner A resolved incident', 'Resolved'),
        createThreat(ownerB, privateDevice._id, 'Owner B incident')
    ]);
    await SecurityEvent.create([
        {
            eventId: 'owner-a-old',
            device: freshDevice._id,
            owner: ownerA,
            category: 'process',
            eventType: 'process-started',
            source: 'Process sensor',
            occurredAt: new Date(Date.now() - 10_000),
            payload: { processName: 'tool-a' }
        },
        {
            eventId: 'owner-a-new',
            device: freshDevice._id,
            owner: ownerA,
            category: 'network',
            eventType: 'connection-opened',
            source: 'Network sensor',
            occurredAt: new Date(),
            payload: { destination: 'example.invalid' }
        },
        {
            eventId: 'owner-b-private',
            device: privateDevice._id,
            owner: ownerB,
            category: 'file',
            eventType: 'file-created',
            source: 'File sensor',
            occurredAt: new Date(),
            payload: {}
        }
    ]);

    const app = express();
    app.use('/api/devices', deviceRoutes);
    app.use('/api/threats', threatRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const base = `http://127.0.0.1:${server.address().port}/api`;
    const devicesResponse = await fetch(`${base}/devices`, { headers: authHeaders(ownerA) });
    assert.equal(devicesResponse.status, 200);
    const devices = await devicesResponse.json();
    assert.equal(devices.length, 2);
    assert.equal(devices.some((device) => device.hostName === 'OWNER-B-PRIVATE'), false);
    assert.equal(devices.find((device) => device._id === String(freshDevice._id)).isOnline, true);
    assert.equal(devices.find((device) => device._id === String(staleDevice._id)).isOnline, false);
    assert.equal(devices[0].credentialHash, undefined);

    const summaryResponse = await fetch(`${base}/devices/summary`, { headers: authHeaders(ownerA) });
    assert.deepEqual(await summaryResponse.json(), {
        total: 2,
        online: 1,
        offline: 1,
        securityAlerts: 1,
        securityEvents: 0
    });

    const incidentsResponse = await fetch(`${base}/threats?limit=10`, { headers: authHeaders(ownerA) });
    const incidents = await incidentsResponse.json();
    assert.equal(incidents.total, 2);
    assert.ok(incidents.items.some((incident) => incident._id === String(publicThreat._id)));
    assert.ok(incidents.items.some((incident) => incident._id === String(resolvedThreat._id)));
    assert.equal(incidents.items.some((incident) => incident._id === String(privateThreat._id)), false);
    const activeIncidentsResponse = await fetch(`${base}/threats?limit=10&active=true&sourceKind=LIVE`, { headers: authHeaders(ownerA) });
    const activeIncidents = await activeIncidentsResponse.json();
    assert.equal(activeIncidents.total, 1);
    assert.equal(activeIncidents.items[0]._id, String(publicThreat._id));

    const eventsResponse = await fetch(`${base}/threats/events?page=1&limit=1`, { headers: authHeaders(ownerA) });
    const events = await eventsResponse.json();
    assert.equal(events.total, 2);
    assert.equal(events.items.length, 1);
    assert.equal(events.items[0].eventId, 'owner-a-new');
    assert.equal(events.items.some((event) => event.eventId === 'owner-b-private'), false);

    const privateDeviceResponse = await fetch(`${base}/devices/${privateDevice._id}`, { headers: authHeaders(ownerA) });
    assert.equal(privateDeviceResponse.status, 404);
    const privateThreatResponse = await fetch(`${base}/threats/${privateThreat._id}`, { headers: authHeaders(ownerA) });
    assert.equal(privateThreatResponse.status, 404);
    const expiredResponse = await fetch(`${base}/devices`, { headers: authHeaders(ownerA, '-1s') });
    assert.equal(expiredResponse.status, 401);
    const unauthenticatedResponse = await fetch(`${base}/threats/events`);
    assert.equal(unauthenticatedResponse.status, 401);
});
