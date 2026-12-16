const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const SecurityLog = require('../models/SecurityLog');
const securityLogRoutes = require('../routes/securityLogs');
const { publishSecurityLog } = require('../services/securityLogs');

test('security logs require authentication and validate query and demo inputs', async (t) => {
    const app = express();
    app.use(express.json());
    app.set('io', { to: () => ({ emit: () => {} }) });
    app.use('/api/logs', securityLogRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const endpoint = `http://127.0.0.1:${server.address().port}/api/logs`;
    assert.equal((await fetch(endpoint)).status, 401);

    const token = jwt.sign({ id: new mongoose.Types.ObjectId().toString() }, JWT_SECRET);
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
    const invalidFilter = await fetch(`${endpoint}?category=untrusted`, { headers });
    assert.equal(invalidFilter.status, 400);

    const invalidSimulation = await fetch(`${endpoint}/simulation-events`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ simId: 'not-valid', scenario: 'injection', type: 'detection', ts: Date.now(), message: 'invalid' })
    });
    assert.equal(invalidSimulation.status, 400);

    const invalidResponseAction = await fetch(`${endpoint}/response-actions`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ action: 'block-ip', target: 'not-an-ip' })
    });
    assert.equal(invalidResponseAction.status, 400);
});

test('security log schema stores UTC event time, severity, and source references', async () => {
    const log = new SecurityLog({
        owner: new mongoose.Types.ObjectId(),
        eventId: new mongoose.Types.ObjectId().toString(),
        sourceType: 'simulation',
        sourceId: 'simulation-run:event',
        category: 'system',
        severity: 'informational',
        eventType: 'simulation.detection',
        source: 'Attack Simulation (DEMO)',
        description: 'DEMO simulation event.',
        occurredAt: new Date('2026-12-11T00:00:00.000Z'),
        sourceKind: 'DEMO',
        responseStatus: 'not_executed',
        details: { action: 'simulated' }
    });
    await log.validate();
    assert.equal(log.occurredAt.toISOString(), '2026-12-11T00:00:00.000Z');
    assert.equal(log.sourceKind, 'DEMO');
    assert.ok(SecurityLog.schema.indexes().some(([index, options]) => (
        index.owner === 1 && index.sourceType === 1 && index.sourceId === 1 && options.unique
    )));
});

test('new log notifications are broadcast only to the owner room', () => {
    const events = [];
    const io = {
        to(room) {
            events.push({ room });
            return {
                emit(eventName, payload) {
                    events.push({ eventName, payload });
                }
            };
        }
    };
    const owner = new mongoose.Types.ObjectId().toString();
    const payload = { eventId: 'event-1', category: 'endpoint' };
    publishSecurityLog(io, owner, payload);
    assert.deepEqual(events, [
        { room: `user:${owner}` },
        { eventName: 'security-log:new', payload }
    ]);
});
