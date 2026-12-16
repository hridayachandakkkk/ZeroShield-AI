const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const Threat = require('../models/Threat');
const ResponseAction = require('../models/ResponseAction');
const { requireUser } = require('../middleware/userAuth');
const { recordSecurityLogSafely } = require('../services/securityLogs');

const router = express.Router();
router.use(requireUser);

const ACTIONS = [
    'notify_owner',
    'run_security_check',
    'approved_defender_scan',
    'approved_security_config_change',
    'recommend_isolation'
];

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Response action storage is temporarily unavailable.' });
    return false;
}

async function auditResponse(req, action, eventType, description) {
    let sourceKind = 'LIVE';
    if (action.incident) {
        const incident = await Threat.findById(action.incident).select('sourceKind').lean();
        if (incident?.sourceKind === 'DEMO') sourceKind = 'DEMO';
    }
    await recordSecurityLogSafely({
        owner: action.owner,
        sourceType: 'response',
        sourceId: String(action._id),
        category: 'response',
        severity: 'informational',
        eventType,
        source: 'Controlled Response Engine',
        description,
        occurredAt: new Date(),
        device: action.device,
        detectionMethod: 'Owner-approved response workflow',
        responseStatus: action.status,
        relatedIncidentId: action.incident ? String(action.incident) : null,
        sourceKind,
        details: { action: action.action, status: action.status }
    }, req.app.get('io'), 'Response action');
}

router.get('/', async (req, res) => {
    if (!databaseReady(res)) return;
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 50, 1), 200);
    const items = await ResponseAction.find({ owner: req.userId })
        .populate('device', 'hostName osName status')
        .populate('incident', 'title severity status')
        .sort({ createdAt: -1 })
        .limit(limit)
        .lean();
    return res.json({ items, limit });
});

router.post('/', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (!ACTIONS.includes(body.action)) return res.status(400).json({ error: 'Unsupported response action.' });
    if (!mongoose.isValidObjectId(body.deviceId)) return res.status(400).json({ error: 'A valid deviceId is required.' });
    if (typeof body.rationale !== 'string' || !body.rationale.trim() || body.rationale.length > 4000) {
        return res.status(400).json({ error: 'A rationale between 1 and 4000 characters is required.' });
    }
    if (body.rollbackInstructions !== undefined &&
        (typeof body.rollbackInstructions !== 'string' || body.rollbackInstructions.length > 4000)) {
        return res.status(400).json({ error: 'Rollback instructions are invalid.' });
    }
    if (body.incidentId !== undefined && body.incidentId !== null && !mongoose.isValidObjectId(body.incidentId)) {
        return res.status(400).json({ error: 'The incidentId is invalid.' });
    }
    try {
        const device = await Device.findOne({ _id: body.deviceId, owner: req.userId, revokedAt: null }).select('_id');
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        let incident = null;
        if (body.incidentId) {
            incident = await Threat.findOne({ _id: body.incidentId, owner: req.userId, device: device._id }).select('_id sourceKind');
            if (!incident) return res.status(404).json({ error: 'Incident not found for this device.' });
            if (incident.sourceKind === 'DEMO' && body.action !== 'notify_owner') {
                return res.status(400).json({ error: 'Simulated incidents cannot trigger endpoint response actions. Use owner notification only.' });
            }
        }
        const consequential = body.action !== 'notify_owner';
        const action = await ResponseAction.create({
            owner: req.userId,
            device: device._id,
            incident: incident?._id || null,
            action: body.action,
            status: consequential ? 'Pending approval' : 'Recommended',
            target: body.target && typeof body.target === 'string' ? body.target.slice(0, 240) : null,
            rationale: body.rationale.trim(),
            rollbackInstructions: typeof body.rollbackInstructions === 'string' ? body.rollbackInstructions.trim() : '',
            approvalRequired: consequential,
            auditKey: `response:${req.userId}:${crypto.randomUUID()}`
        });
        await auditResponse(req, action, 'response.requested', `Response ${action.action} was requested for the owned device.`);
        req.app.get('io')?.to(`user:${req.userId}`).emit('response:updated', action.toObject());
        return res.status(201).json(action);
    } catch (error) {
        console.error('[RESPONSES] Request failed:', error.message);
        return res.status(500).json({ error: 'A response action could not be requested.' });
    }
});

router.post('/:actionId/approve', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.actionId)) return res.status(404).json({ error: 'Response action not found.' });
    try {
        const action = await ResponseAction.findOne({ _id: req.params.actionId, owner: req.userId });
        if (!action) return res.status(404).json({ error: 'Response action not found.' });
        if (!action.approvalRequired) return res.status(409).json({ error: 'This alert-only action does not require approval.' });
        if (action.status !== 'Pending approval') return res.status(409).json({ error: `Response action is ${action.status}.` });
        action.status = 'Approved';
        action.approvedAt = new Date();
        action.approvedBy = req.userId;
        action.timeoutAt = new Date(Date.now() + 15 * 60 * 1000);
        await action.save();
        await auditResponse(req, action, 'response.approved', `Owner approved the ${action.action} response action.`);
        req.app.get('io')?.to(`user:${req.userId}`).emit('response:updated', action.toObject());
        return res.json(action);
    } catch (error) {
        console.error('[RESPONSES] Approval failed:', error.message);
        return res.status(500).json({ error: 'Response approval could not be recorded.' });
    }
});

router.post('/:actionId/cancel', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.actionId)) return res.status(404).json({ error: 'Response action not found.' });
    try {
        const action = await ResponseAction.findOne({ _id: req.params.actionId, owner: req.userId });
        if (!action) return res.status(404).json({ error: 'Response action not found.' });
        if (!['Recommended', 'Pending approval', 'Approved'].includes(action.status)) {
            return res.status(409).json({ error: `Response action is ${action.status}.` });
        }
        action.status = 'Cancelled';
        action.executionCompletedAt = new Date();
        action.executionResult = 'Cancelled by the owner before execution.';
        await action.save();
        await auditResponse(req, action, 'response.cancelled', `Owner cancelled the ${action.action} response action.`);
        req.app.get('io')?.to(`user:${req.userId}`).emit('response:updated', action.toObject());
        return res.json(action);
    } catch (error) {
        console.error('[RESPONSES] Cancellation failed:', error.message);
        return res.status(500).json({ error: 'Response action could not be cancelled.' });
    }
});

module.exports = router;
