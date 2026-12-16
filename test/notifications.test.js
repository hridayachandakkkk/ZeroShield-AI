const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const NotificationState = require('../models/NotificationState');
const notificationRoutes = require('../routes/notifications');

test('notification API requires authentication and validates read identifiers', async (t) => {
    const app = express();
    app.use(express.json());
    app.use('/api/notifications', notificationRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const url = `http://127.0.0.1:${server.address().port}/api/notifications`;
    const unauthenticated = await fetch(url);
    assert.equal(unauthenticated.status, 401);

    const token = jwt.sign({ id: new mongoose.Types.ObjectId().toString() }, JWT_SECRET);
    const invalidRead = await fetch(`${url}/read`, {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ id: 'not-a-notification-id' })
    });
    assert.equal(invalidRead.status, 400);
});

test('notification read-state schema scopes state to an owner and source record', async () => {
    const state = new NotificationState({
        owner: new mongoose.Types.ObjectId(),
        sourceType: 'threat',
        sourceId: new mongoose.Types.ObjectId()
    });
    await state.validate();
    assert.equal(state.toObject().sourceType, 'threat');
    assert.ok(state.toObject().readAt instanceof Date);
});
