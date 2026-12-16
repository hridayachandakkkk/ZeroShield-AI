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
const AnalysisHistory = require('../models/AnalysisHistory');
const Notification = require('../models/Notification');
const NotificationPreference = require('../models/NotificationPreference');
const IncidentAudit = require('../models/IncidentAudit');
const threatRoutes = require('../routes/threats');
const analysisRoutes = require('../routes/analysis');
const agentRoutes = require('../routes/agent');
const notificationRoutes = require('../routes/notifications');
const { markStaleDevicesOffline } = require('../routes/devicePresence');
const notificationService = require('../services/notifications');
const emailNotifications = require('../services/emailNotifications');

function authHeaders(id) {
    return { Authorization: `Bearer ${jwt.sign({ id: String(id) }, JWT_SECRET, { expiresIn: '5m' })}` };
}

test('incident lifecycle, owner scoping, persistence, real-time delivery, preferences, and email idempotency', async (t) => {
    const databaseName = `zeroshield_phase6_${crypto.randomBytes(6).toString('hex')}`;
    const mongoUri = `mongodb://127.0.0.1:27017/${databaseName}`;
    try {
        await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 3000 });
    } catch (error) {
        t.skip(`Local MongoDB is unavailable for temporary integration tests: ${error.name}`);
        return;
    }
    t.after(async () => {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    });

    await Promise.all([
        User.syncIndexes(),
        Device.syncIndexes(),
        Threat.syncIndexes(),
        SecurityEvent.syncIndexes(),
        AnalysisHistory.syncIndexes(),
        Notification.syncIndexes(),
        NotificationPreference.syncIndexes(),
        IncidentAudit.syncIndexes()
    ]);

    const ownerA = new mongoose.Types.ObjectId();
    const ownerB = new mongoose.Types.ObjectId();
    await User.collection.insertMany([
        { _id: ownerA, name: 'Owner A', email: 'owner-a@example.invalid', password: 'not-used', role: 'admin' },
        { _id: ownerB, name: 'Owner B', email: 'owner-b@example.invalid', password: 'not-used', role: 'admin' }
    ]);
    const credential = crypto.randomBytes(32).toString('base64url');
    const device = await Device.create({
        owner: ownerA,
        hostName: 'OWNER-A-PC',
        osName: 'Windows 11',
        osVersion: '10.0',
        architecture: 'x64',
        agentVersion: 'test',
        credentialHash: crypto.createHash('sha256').update(credential).digest('hex'),
        status: 'online',
        lastHeartbeat: new Date(Date.now() - 3 * 60 * 1000)
    });
    const incidentA = await Threat.create({
        title: 'Repeated authentication failures',
        category: 'LOGIN',
        severity: 'High',
        riskScore: 70,
        evidenceQuality: 'medium',
        threatClass: 'Potential threat',
        owner: ownerA,
        device: device._id,
        status: 'New',
        explanation: 'Stored login evidence requires review.',
        matchedRules: ['LOGIN-001'],
        relatedEventIds: ['login-event-1'],
        detectedAt: new Date()
    });
    const incidentB = await Threat.create({
        title: 'Owner B incident',
        category: 'PROCESS',
        severity: 'High',
        riskScore: 70,
        evidenceQuality: 'medium',
        threatClass: 'Potential threat',
        owner: ownerB,
        device: new mongoose.Types.ObjectId(),
        status: 'New',
        explanation: 'Private incident.',
        matchedRules: ['PROC-001'],
        relatedEventIds: [],
        detectedAt: new Date()
    });
    await SecurityEvent.create({
        eventId: 'login-event-1',
        device: device._id,
        deviceId: String(device._id),
        hostName: device.hostName,
        owner: ownerA,
        category: 'login',
        eventType: 'repeated-authentication-failures',
        severity: 'high',
        occurredAt: new Date(),
        source: 'Windows Security Log',
        payload: { failureCount: 6, timeWindowMinutes: 10 }
    });
    const ownerBHistory = await AnalysisHistory.create({
        owner: ownerB,
        threat: incidentB._id,
        analysisType: 'threat-investigation',
        status: 'completed',
        summary: 'Private investigation',
        report: { executiveSummary: 'Private' },
        startedAt: new Date()
    });

    const delivered = [];
    const io = {
        to(room) {
            return { emit: (event, payload) => delivered.push({ room, event, payload }) };
        }
    };
    const app = express();
    app.use(express.json());
    app.set('io', io);
    app.use('/api/threats', threatRoutes);
    app.use('/api/analysis', analysisRoutes);
    app.use('/api/agent', agentRoutes);
    app.use('/api/notifications', notificationRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));
    const baseUrl = `http://127.0.0.1:${server.address().port}/api`;
    const ownerAHeaders = authHeaders(ownerA);
    const ownerBHeaders = authHeaders(ownerB);

    const expired = await fetch(`${baseUrl}/threats/incidents/${incidentA._id}`, {
        headers: { Authorization: `Bearer ${jwt.sign({ id: String(ownerA) }, JWT_SECRET, { expiresIn: -1 })}` }
    });
    assert.equal(expired.status, 401);
    const unauthenticated = await fetch(`${baseUrl}/threats/incidents/${incidentA._id}`);
    assert.equal(unauthenticated.status, 401);

    const privateIncident = await fetch(`${baseUrl}/threats/incidents/${incidentB._id}`, { headers: ownerAHeaders });
    assert.equal(privateIncident.status, 404);
    const privateUpdate = await fetch(`${baseUrl}/threats/${incidentB._id}/status`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'Investigating' })
    });
    assert.equal(privateUpdate.status, 404);
    const privateNote = await fetch(`${baseUrl}/threats/${incidentB._id}/notes`, {
        method: 'POST',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: 'Unauthorized note' })
    });
    assert.equal(privateNote.status, 404);
    const privateHistory = await fetch(`${baseUrl}/analysis/history/${ownerBHistory._id}`, { headers: ownerAHeaders });
    assert.equal(privateHistory.status, 404);

    const defaultPreferences = await fetch(`${baseUrl}/notifications/preferences`, { headers: ownerAHeaders });
    assert.equal(defaultPreferences.status, 200);
    assert.equal((await defaultPreferences.json()).emailEnabled, false);
    const preferenceUpdate = await fetch(`${baseUrl}/notifications/preferences`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ minimumSeverity: 'critical', endpointOfflineEnabled: false })
    });
    assert.equal(preferenceUpdate.status, 200);
    assert.equal(await notificationService.notifyEndpointPresence({
        device,
        online: false,
        occurredAt: new Date(),
        io
    }), null);
    assert.equal(await notificationService.createOwnerNotification({
        owner: ownerA,
        type: 'incident_created',
        dedupeKey: 'below-minimum-severity',
        title: 'Low incident',
        message: 'Should be filtered.',
        severity: 'high',
        device: device._id,
        deviceName: device.hostName,
        incident: incidentA._id,
        link: `/app/threats?incident=${incidentA._id}`,
        io
    }), null);
    const disableInApp = await fetch(`${baseUrl}/notifications/preferences`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ inAppEnabled: false })
    });
    assert.equal(disableInApp.status, 200);
    const hiddenNotification = await fetch(`${baseUrl}/notifications`, { headers: ownerAHeaders });
    assert.deepEqual((await hiddenNotification.json()).items, []);
    assert.equal(await notificationService.notifyIncidentCreated({ threat: incidentA, device, io }), null);
    const restorePreferences = await fetch(`${baseUrl}/notifications/preferences`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ minimumSeverity: 'high', endpointOfflineEnabled: true, inAppEnabled: true })
    });
    assert.equal(restorePreferences.status, 200);

    const createdNotification = await notificationService.notifyIncidentCreated({ threat: incidentA, device, io });
    assert.ok(createdNotification);
    const duplicateNotification = await notificationService.notifyIncidentCreated({ threat: incidentA, device, io });
    assert.equal(duplicateNotification, null);
    assert.equal(delivered.filter((item) => item.event === 'notification:new').length, 1);
    assert.equal(delivered.find((item) => item.event === 'notification:new').room, `user:${ownerA}`);
    const ownerNotifications = await fetch(`${baseUrl}/notifications?limit=20`, { headers: ownerAHeaders });
    const ownerNotificationData = await ownerNotifications.json();
    assert.equal(ownerNotificationData.items.length, 1);
    assert.equal(ownerNotificationData.unreadCount, 1);
    const otherOwnerNotifications = await fetch(`${baseUrl}/notifications`, { headers: ownerBHeaders });
    assert.equal((await otherOwnerNotifications.json()).items.length, 0);

    const markedRead = await fetch(`${baseUrl}/notifications/read`, {
        method: 'POST',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: String(createdNotification._id) })
    });
    assert.equal(markedRead.status, 200);
    assert.equal((await (await fetch(`${baseUrl}/notifications`, { headers: ownerAHeaders })).json()).unreadCount, 0);
    const otherOwnerRead = await fetch(`${baseUrl}/notifications/read`, {
        method: 'POST',
        headers: { ...ownerBHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: String(createdNotification._id) })
    });
    assert.equal(otherOwnerRead.status, 404);

    const invalidTransition = await fetch(`${baseUrl}/threats/${incidentA._id}/status`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'Contained' })
    });
    assert.equal(invalidTransition.status, 409);
    const openIncident = await fetch(`${baseUrl}/threats/${incidentA._id}/status`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'Open' })
    });
    assert.equal(openIncident.status, 200);
    const investigatingIncident = await fetch(`${baseUrl}/threats/${incidentA._id}/status`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'Investigating' })
    });
    assert.equal(investigatingIncident.status, 200);
    const addNote = await fetch(`${baseUrl}/threats/${incidentA._id}/notes`, {
        method: 'POST',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: 'Validated account owner with approved team.' })
    });
    assert.equal(addNote.status, 201);
    const falsePositive = await fetch(`${baseUrl}/threats/${incidentA._id}/status`, {
        method: 'PUT',
        headers: { ...ownerAHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'False Positive' })
    });
    assert.equal(falsePositive.status, 200);
    const audit = await IncidentAudit.find({ owner: ownerA, incident: incidentA._id }).sort({ occurredAt: 1 }).lean();
    assert.deepEqual(audit.map((item) => item.action), ['status_changed', 'status_changed', 'note_added', 'status_changed']);
    assert.equal(audit[0].previousStatus, 'New');
    assert.equal(audit[0].newStatus, 'Open');
    assert.equal(audit[1].newStatus, 'Investigating');
    assert.equal(audit[2].note, 'Validated account owner with approved team.');
    assert.ok(await Notification.exists({ owner: ownerA, type: 'incident_false_positive', incident: incidentA._id }));

    const incidentDetailsResponse = await fetch(`${baseUrl}/threats/incidents/${incidentA._id}`, { headers: ownerAHeaders });
    const incidentDetails = await incidentDetailsResponse.json();
    assert.equal(incidentDetailsResponse.status, 200);
    assert.equal(incidentDetails.timeline[0].eventId, 'login-event-1');
    assert.equal(incidentDetails.auditHistory.length, 4);
    assert.ok(incidentDetails.investigations);

    const offlineNotified = await markStaleDevicesOffline(io);
    assert.equal(offlineNotified, undefined);
    const offlineNotification = await Notification.findOne({ owner: ownerA, type: 'endpoint_offline', endpointId: String(device._id) }).lean();
    assert.ok(offlineNotification);
    const heartbeat = await fetch(`${baseUrl}/agent/heartbeat`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${credential}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
            telemetry: {
                cpuPercent: 12.5,
                memoryTotalBytes: 16000000000,
                memoryAvailableBytes: 8000000000,
                memoryUsagePercent: 50,
                diskTotalBytes: 1000000000000,
                diskAvailableBytes: 600000000000,
                diskUsagePercent: 40,
                uptimeSeconds: 1000,
                networkStatus: 'connected',
                networkInterfaces: [{ name: 'Ethernet', addresses: [{ address: '192.0.2.4', family: 'IPv4', internal: false }] }]
            }
        })
    });
    assert.equal(heartbeat.status, 200);
    assert.ok(await Notification.exists({ owner: ownerA, type: 'endpoint_reconnected', endpointId: String(device._id) }));

    const secondNotification = await notificationService.createOwnerNotification({
        owner: ownerA,
        type: 'endpoint_offline',
        dedupeKey: 'manual-unread-test',
        title: 'Endpoint offline test',
        message: 'A device stopped sending heartbeats.',
        severity: 'medium',
        device: device._id,
        deviceName: device.hostName,
        endpointId: String(device._id),
        link: `/app/endpoints?device=${device._id}`,
        io
    });
    assert.ok(secondNotification);
    const readAll = await fetch(`${baseUrl}/notifications/read-all`, {
        method: 'POST',
        headers: ownerAHeaders
    });
    assert.equal(readAll.status, 200);
    assert.equal((await (await fetch(`${baseUrl}/notifications`, { headers: ownerAHeaders })).json()).unreadCount, 0);

    const originalEmailConfig = {
        host: process.env.SMTP_HOST,
        port: process.env.SMTP_PORT,
        user: process.env.SMTP_USER,
        password: process.env.SMTP_PASSWORD,
        from: process.env.SMTP_FROM,
        secure: process.env.SMTP_SECURE
    };
    const originalIsConfigured = emailNotifications.isEmailConfigured;
    const originalSendEmail = emailNotifications.sendNotificationEmail;
    t.after(() => {
        for (const [key, value] of Object.entries({
            SMTP_HOST: originalEmailConfig.host,
            SMTP_PORT: originalEmailConfig.port,
            SMTP_USER: originalEmailConfig.user,
            SMTP_PASSWORD: originalEmailConfig.password,
            SMTP_FROM: originalEmailConfig.from,
            SMTP_SECURE: originalEmailConfig.secure
        })) {
            if (value === undefined) delete process.env[key];
            else process.env[key] = value;
        }
        emailNotifications.isEmailConfigured = originalIsConfigured;
        emailNotifications.sendNotificationEmail = originalSendEmail;
    });
    for (const name of ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASSWORD', 'SMTP_FROM']) delete process.env[name];
    assert.equal(emailNotifications.isEmailConfigured(), false);
    await NotificationPreference.findOneAndUpdate(
        { owner: ownerA },
        { $set: { emailEnabled: true } },
        { upsert: true }
    );
    Object.assign(process.env, {
        SMTP_HOST: 'smtp.example.invalid',
        SMTP_PORT: '587',
        SMTP_USER: 'unit-test',
        SMTP_PASSWORD: 'not-a-real-password',
        SMTP_FROM: 'alerts@example.invalid'
    });
    emailNotifications.isEmailConfigured = () => true;
    let sendCount = 0;
    emailNotifications.sendNotificationEmail = async () => {
        sendCount += 1;
        throw new Error('mock transport failure');
    };
    const emailRecord = await Notification.create({
        owner: ownerA,
        dedupeKey: 'email-provider-failure',
        type: 'incident_created',
        title: 'Critical incident detected',
        message: 'A stored incident requires review.',
        severity: 'critical',
        device: device._id,
        deviceName: device.hostName,
        incident: incidentA._id,
        link: `/app/threats?incident=${incidentA._id}`,
        emailStatus: 'pending'
    });
    const emailFailure = await notificationService.deliverNotificationEmail(emailRecord._id);
    assert.equal(emailFailure.reason, 'provider_error');
    assert.equal((await Notification.findById(emailRecord._id).lean()).emailStatus, 'failed');
    const duplicateEmail = await notificationService.deliverNotificationEmail(emailRecord._id);
    assert.equal(duplicateEmail.reason, 'already_claimed_or_not_pending');
    assert.equal(sendCount, 1);
    emailNotifications.sendNotificationEmail = async () => {
        sendCount += 1;
        return { sent: true };
    };
    const successfulEmail = await Notification.create({
        owner: ownerA,
        dedupeKey: 'email-provider-success',
        type: 'incident_created',
        title: 'Critical incident detected',
        message: 'A stored incident requires review.',
        severity: 'critical',
        device: device._id,
        deviceName: device.hostName,
        incident: incidentA._id,
        link: `/app/threats?incident=${incidentA._id}`,
        emailStatus: 'pending'
    });
    assert.deepEqual(await notificationService.deliverNotificationEmail(successfulEmail._id), { sent: true });
    assert.equal((await Notification.findById(successfulEmail._id).lean()).emailStatus, 'sent');
    assert.equal((await notificationService.deliverNotificationEmail(successfulEmail._id)).reason, 'already_claimed_or_not_pending');
    assert.equal(sendCount, 2);
});
