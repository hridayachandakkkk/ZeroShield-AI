const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const http = require('node:http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const Device = require('../models/Device');
const MitreDetection = require('../models/MitreDetection');
const SecurityEvent = require('../models/SecurityEvent');
const SimulationSession = require('../models/SimulationSession');
const Threat = require('../models/Threat');
const SecurityLog = require('../models/SecurityLog');
const simulationRoutes = require('../routes/simulations');

function headers(owner) {
    return { Authorization: `Bearer ${jwt.sign({ id: String(owner) }, JWT_SECRET, { expiresIn: '5m' })}` };
}

test('Attack Simulation generates eight linked synthetic events, detections, threats, and a report', async (t) => {
    const databaseName = `zeroshield_simulation_${crypto.randomBytes(6).toString('hex')}`;
    try {
        await mongoose.connect(`mongodb://127.0.0.1:27017/${databaseName}`, { serverSelectionTimeoutMS: 3000 });
    } catch (error) {
        t.skip(`Local MongoDB is unavailable for temporary simulation integration tests: ${error.name}`);
        return;
    }
    t.after(async () => {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    });

    await Promise.all([
        Device.syncIndexes(),
        MitreDetection.syncIndexes(),
        SecurityEvent.syncIndexes(),
        SimulationSession.syncIndexes(),
        Threat.syncIndexes(),
        SecurityLog.syncIndexes()
    ]);

    const owner = new mongoose.Types.ObjectId();
    const foreignOwner = new mongoose.Types.ObjectId();
    const windows = await Device.create({
        owner,
        hostName: 'SIM-WINDOWS-PC',
        osName: 'Windows 11',
        osVersion: '10.0.22631',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash: crypto.randomBytes(32).toString('hex')
    });
    const linux = await Device.create({
        owner,
        hostName: 'LINUX-HOST',
        osName: 'Linux',
        osVersion: 'Ubuntu 24.04',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash: crypto.randomBytes(32).toString('hex')
    });
    await Device.create({
        owner: foreignOwner,
        hostName: 'OTHER-WINDOWS-PC',
        osName: 'Windows 10',
        osVersion: '10.0.19045',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash: crypto.randomBytes(32).toString('hex')
    });

    const emitted = [];
    const app = express();
    app.use(express.json());
    app.set('io', {
        to(room) {
            return { emit: (name, value) => emitted.push({ room, name, value }) };
        }
    });
    app.use('/api/simulations', simulationRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));
    const base = `http://127.0.0.1:${server.address().port}/api/simulations`;

    const nonWindows = await fetch(base, {
        method: 'POST',
        headers: { ...headers(owner), 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true, deviceId: String(linux._id), techniqueIds: ['T1082'] })
    });
    assert.equal(nonWindows.status, 400);

    const techniqueIds = ['T1082', 'T1033', 'T1087.001', 'T1018', 'T1053.005', 'T1547.001', 'T1016', 'T1057'];
    const response = await fetch(base, {
        method: 'POST',
        headers: { ...headers(owner), 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true, deviceId: String(windows._id), techniqueIds })
    });
    assert.equal(response.status, 201);
    const session = await response.json();
    assert.equal(session.isSimulation, true);
    assert.equal(session.eventsGenerated, 8);
    assert.equal(session.detectionsGenerated, 8);
    assert.equal(session.status, 'completed');
    assert.deepEqual(session.report.finalSummary.techniquesSimulated, techniqueIds);
    assert.equal(session.report.finalSummary.detectionCoverage, '8/8');
    assert.equal(session.report.detectionAnalysis.length, 8);
    assert.ok(session.report.securityImpactAssessment.syntheticScenarioOnly);
    assert.equal(session.report.securityImpactAssessment.actualCompromise, false);

    assert.equal(await SecurityEvent.countDocuments({ owner, sourceKind: 'DEMO' }), 8);
    assert.equal(await MitreDetection.countDocuments({ owner, eventOrigin: 'SIMULATED_EVENT' }), 8);
    assert.equal(await Threat.countDocuments({ owner, sourceKind: 'DEMO' }), 8);
    assert.ok(emitted.some((item) => item.name === 'simulation:started'));
    assert.ok(emitted.some((item) => item.name === 'simulation:detection'));
    assert.ok(emitted.some((item) => item.name === 'simulation:completed'));
    assert.ok(emitted.every((item) => item.room === `user:${owner}`));
});
