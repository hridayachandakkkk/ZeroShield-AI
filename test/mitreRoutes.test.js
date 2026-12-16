const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const http = require('http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const Device = require('../models/Device');
const MitreDetection = require('../models/MitreDetection');
const SecurityEvent = require('../models/SecurityEvent');
const Threat = require('../models/Threat');
const mitreRoutes = require('../routes/mitre');
const agentRoutes = require('../routes/agent');

function headers(owner) {
    return { Authorization: `Bearer ${jwt.sign({ id: String(owner) }, JWT_SECRET, { expiresIn: '5m' })}` };
}

test('MITRE API scopes devices and detections and stores simulations outside genuine event or incident collections', async (t) => {
    const databaseName = `zeroshield_mitre_${crypto.randomBytes(6).toString('hex')}`;
    try {
        await mongoose.connect(`mongodb://127.0.0.1:27017/${databaseName}`, { serverSelectionTimeoutMS: 3000 });
    } catch (error) {
        t.skip(`Local MongoDB is unavailable for temporary MITRE integration tests: ${error.name}`);
        return;
    }
    t.after(async () => {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    });

    await Promise.all([Device.syncIndexes(), MitreDetection.syncIndexes(), SecurityEvent.syncIndexes(), Threat.syncIndexes()]);
    const ownerA = new mongoose.Types.ObjectId();
    const ownerB = new mongoose.Types.ObjectId();
    const agentCredential = crypto.randomBytes(32).toString('base64url');
    const createDevice = (owner, hostName, credentialHash = crypto.randomBytes(32).toString('hex')) => Device.create({
        owner,
        hostName,
        osName: 'Windows 11',
        osVersion: '10.0.22631',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash
    });
    const [ownedDevice, foreignDevice] = await Promise.all([
        createDevice(ownerA, 'OWNER-A-WINDOWS', crypto.createHash('sha256').update(agentCredential).digest('hex')),
        createDevice(ownerB, 'OWNER-B-PRIVATE')
    ]);

    const emitted = [];
    const app = express();
    app.use(express.json());
    app.set('io', {
        to(room) {
            return { emit: (name, value) => emitted.push({ room, name, value }) };
        }
    });
    app.use('/api/agent', agentRoutes);
    app.use('/api/mitre', mitreRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const base = `http://127.0.0.1:${server.address().port}/api/mitre`;
    const unauthenticated = await fetch(`${base}/techniques`);
    assert.equal(unauthenticated.status, 401);

    const techniquesResponse = await fetch(`${base}/techniques`, { headers: headers(ownerA) });
    const techniques = await techniquesResponse.json();
    assert.equal(techniques.length, 8);

    const notConfirmed = await fetch(`${base}/simulate`, {
        method: 'POST',
        headers: { ...headers(ownerA), 'Content-Type': 'application/json' },
        body: JSON.stringify({
            mode: 'SIMULATED',
            confirm: false,
            deviceId: String(ownedDevice._id),
            techniqueId: 'T1053.005'
        })
    });
    assert.equal(notConfirmed.status, 400);

    const foreignDeviceResponse = await fetch(`${base}/simulate`, {
        method: 'POST',
        headers: { ...headers(ownerA), 'Content-Type': 'application/json' },
        body: JSON.stringify({
            mode: 'SIMULATED',
            confirm: true,
            deviceId: String(foreignDevice._id),
            techniqueId: 'T1053.005'
        })
    });
    assert.equal(foreignDeviceResponse.status, 404);

    const createdResponse = await fetch(`${base}/simulate`, {
        method: 'POST',
        headers: { ...headers(ownerA), 'Content-Type': 'application/json' },
        body: JSON.stringify({
            mode: 'SIMULATED',
            confirm: true,
            deviceId: String(ownedDevice._id),
            techniqueId: 'T1547.001'
        })
    });
    assert.equal(createdResponse.status, 201);
    const created = await createdResponse.json();
    assert.equal(created.isSimulated, true);
    assert.equal(created.eventOrigin, 'SIMULATED_EVENT');
    assert.equal(created.detectionStatus, 'Simulated');
    assert.equal(created.investigationStatus, 'Not applicable');
    assert.equal(created.device.hostName, 'OWNER-A-WINDOWS');
    assert.match(created.explanation, /synthetic test event/i);
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].room, `user:${ownerA}`);
    assert.equal(emitted[0].name, 'mitre:simulation');

    const duplicateResponse = await fetch(`${base}/simulate`, {
        method: 'POST',
        headers: { ...headers(ownerA), 'Content-Type': 'application/json' },
        body: JSON.stringify({
            mode: 'SIMULATED',
            confirm: true,
            deviceId: String(ownedDevice._id),
            techniqueId: 'T1547.001'
        })
    });
    assert.equal(duplicateResponse.status, 409);

    const detectionsResponse = await fetch(`${base}/detections`, { headers: headers(ownerA) });
    const detections = await detectionsResponse.json();
    assert.equal(detections.total, 1);
    assert.equal(detections.items[0].eventOrigin, 'SIMULATED_EVENT');
    const realOnly = await fetch(`${base}/detections?eventOrigin=REAL_EVENT`, { headers: headers(ownerA) });
    assert.equal((await realOnly.json()).total, 0);

    const foreignDetections = await fetch(`${base}/devices/${foreignDevice._id}/detections`, { headers: headers(ownerA) });
    assert.equal(foreignDetections.status, 404);
    const statsResponse = await fetch(`${base}/stats`, { headers: headers(ownerA) });
    const stats = await statsResponse.json();
    assert.equal(stats.realEvents, 0);
    assert.equal(stats.simulatedEvents, 1);

    const agentBase = `http://127.0.0.1:${server.address().port}/api/agent`;
    const realEventBody = {
        events: [{
            eventId: 'live-windows-task-record-1',
            category: 'agent',
            eventType: 'windows-task-audit',
            source: 'Windows Audit Log',
            occurredAt: new Date().toISOString(),
            payload: {
                auditEventId: 4698,
                logName: 'Security',
                recordId: 'task-record-1',
                taskName: '\\Vendor\\Updater',
                suspiciousLocation: false
            }
        }]
    };
    const realEventResponse = await fetch(`${agentBase}/events`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${agentCredential}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(realEventBody)
    });
    assert.equal(realEventResponse.status, 202);
    const realEventResult = await realEventResponse.json();
    assert.equal(realEventResult.accepted, 1);
    assert.equal(realEventResult.threats, 0);

    const duplicateRealEventResponse = await fetch(`${agentBase}/events`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${agentCredential}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(realEventBody)
    });
    assert.equal(duplicateRealEventResponse.status, 202);
    assert.equal((await duplicateRealEventResponse.json()).duplicates, 1);

    const finalDetectionsResponse = await fetch(`${base}/detections`, { headers: headers(ownerA) });
    const finalDetections = await finalDetectionsResponse.json();
    assert.equal(finalDetections.total, 2);
    assert.equal(finalDetections.items.filter((item) => item.eventOrigin === 'REAL_EVENT').length, 1);
    assert.ok(emitted.some((item) => item.name === 'mitre:detection' && item.room === `user:${ownerA}`));
    assert.equal(await SecurityEvent.countDocuments({}), 1);
    assert.equal(await Threat.countDocuments({}), 0);
});
