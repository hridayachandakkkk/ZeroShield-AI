const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const MitreDetection = require('../models/MitreDetection');
const { requireUser, createRateLimiter } = require('../middleware/userAuth');
const {
    SIMULATION_EVIDENCE,
    TECHNIQUES,
    TECHNIQUES_BY_ID
} = require('../detection-engine/mitre');

const router = express.Router();
router.use(requireUser);
router.use(createRateLimiter({
    windowMs: 60 * 1000,
    max: 60,
    message: 'Too many MITRE detection requests. Retry shortly.'
}));

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'MITRE detection storage is temporarily unavailable.' });
    return false;
}

function parseBoundedInteger(value, fallback, maximum) {
    if (value === undefined) return fallback;
    if (!/^[1-9]\d*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed <= maximum ? parsed : null;
}

function validateFilters(query, owner) {
    const filter = { owner };
    if (query.techniqueId !== undefined) {
        if (!TECHNIQUES_BY_ID.has(query.techniqueId)) return { error: 'Unknown MITRE technique.' };
        filter.techniqueId = query.techniqueId;
    }
    if (query.deviceId !== undefined) {
        if (!mongoose.isValidObjectId(query.deviceId)) return { error: 'Invalid deviceId.' };
        filter.device = query.deviceId;
    }
    if (query.tactic !== undefined) {
        if (!['Discovery', 'Persistence'].includes(query.tactic)) return { error: 'Invalid tactic.' };
        filter.tactic = query.tactic;
    }
    if (query.severity !== undefined) {
        if (!['Informational', 'Low', 'Medium', 'High', 'Critical'].includes(query.severity)) {
            return { error: 'Invalid severity.' };
        }
        filter.severity = query.severity;
    }
    if (query.eventOrigin !== undefined) {
        if (!['REAL_EVENT', 'SIMULATED_EVENT'].includes(query.eventOrigin)) return { error: 'Invalid eventOrigin.' };
        filter.eventOrigin = query.eventOrigin;
    }
    return { filter };
}

async function loadDetections(req, res, extraFilter = {}) {
    if (!databaseReady(res)) return;
    const page = parseBoundedInteger(req.query.page, 1, 100000);
    const limit = parseBoundedInteger(req.query.limit, 50, 100);
    if (page === null || limit === null) return res.status(400).json({ error: 'Invalid page or limit.' });
    const validated = validateFilters(req.query, req.userId);
    if (validated.error) return res.status(400).json({ error: validated.error });
    try {
        if (validated.filter.device) {
            const ownedDevice = await Device.findOne({
                _id: validated.filter.device,
                owner: req.userId
            }).select('_id');
            if (!ownedDevice) return res.status(404).json({ error: 'Device not found.' });
        }
        const filter = { ...validated.filter, ...extraFilter };
        const [items, total] = await Promise.all([
            MitreDetection.find(filter)
                .populate('device', 'hostName osName osVersion')
                .sort({ occurredAt: -1 })
                .skip((page - 1) * limit)
                .limit(limit)
                .lean(),
            MitreDetection.countDocuments(filter)
        ]);
        return res.json({ items, page, limit, total });
    } catch (error) {
        console.error('[MITRE] Detection retrieval failed:', error.message);
        return res.status(500).json({ error: 'MITRE detections could not be loaded.' });
    }
}

router.get('/techniques', (_req, res) => {
    return res.json(TECHNIQUES);
});

router.get('/detections', (req, res) => loadDetections(req, res));

router.get('/devices/:deviceId/detections', async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    if (!databaseReady(res)) return;
    try {
        const device = await Device.findOne({ _id: req.params.deviceId, owner: req.userId }).select('_id');
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        return loadDetections(req, res, { device: device._id });
    } catch (error) {
        console.error('[MITRE] Device detection lookup failed:', error.message);
        return res.status(500).json({ error: 'Device detections could not be loaded.' });
    }
});

router.get('/techniques/:techniqueId/detections', (req, res) => {
    if (!TECHNIQUES_BY_ID.has(req.params.techniqueId)) return res.status(404).json({ error: 'Technique not found.' });
    return loadDetections(req, res, { techniqueId: req.params.techniqueId });
});

router.get('/simulations', (req, res) => loadDetections(req, res, { eventOrigin: 'SIMULATED_EVENT' }));

router.get('/stats', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const owner = new mongoose.Types.ObjectId(req.userId);
        const [total, realEvents, simulatedEvents, severities, techniques] = await Promise.all([
            MitreDetection.countDocuments({ owner }),
            MitreDetection.countDocuments({ owner, eventOrigin: 'REAL_EVENT' }),
            MitreDetection.countDocuments({ owner, eventOrigin: 'SIMULATED_EVENT' }),
            MitreDetection.aggregate([
                { $match: { owner } },
                { $group: { _id: '$severity', count: { $sum: 1 } } }
            ]),
            MitreDetection.aggregate([
                { $match: { owner } },
                { $group: { _id: { techniqueId: '$techniqueId', eventOrigin: '$eventOrigin' }, count: { $sum: 1 } } }
            ])
        ]);
        return res.json({
            total,
            realEvents,
            simulatedEvents,
            severities: Object.fromEntries(severities.map((item) => [item._id, item.count])),
            techniques: techniques.map((item) => ({
                techniqueId: item._id.techniqueId,
                eventOrigin: item._id.eventOrigin,
                count: item.count
            }))
        });
    } catch (error) {
        console.error('[MITRE] Detection statistics failed:', error.message);
        return res.status(500).json({ error: 'MITRE detection statistics could not be loaded.' });
    }
});

router.post('/simulate', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (body.mode !== 'SIMULATED' || body.confirm !== true) {
        return res.status(400).json({ error: 'Explicit simulation mode and confirmation are required.' });
    }
    if (!mongoose.isValidObjectId(body.deviceId)) return res.status(400).json({ error: 'A valid enrolled deviceId is required.' });
    const technique = TECHNIQUES_BY_ID.get(body.techniqueId);
    if (!technique) return res.status(400).json({ error: 'Select one of the supported MITRE techniques.' });

    try {
        const device = await Device.findOne({
            _id: body.deviceId,
            owner: req.userId,
            revokedAt: null
        }).select('_id hostName osName osVersion windowsEdition');
        if (!device) return res.status(404).json({ error: 'An active device owned by this account is required.' });
        if (!/windows/i.test(`${device.osName || ''} ${device.osVersion || ''} ${device.windowsEdition || ''}`)) {
            return res.status(400).json({ error: 'Attack simulations require an enrolled Windows device.' });
        }

        const now = new Date();
        const simulationWindow = Math.floor(now.getTime() / (5 * 60 * 1000));
        const dedupeKey = `simulation:${req.userId}:${device._id}:${technique.techniqueId}:${simulationWindow}`;
        const synthetic = SIMULATION_EVIDENCE[technique.techniqueId];
        const persistence = technique.tactic === 'Persistence';
        const detection = await MitreDetection.create({
            owner: req.userId,
            device: device._id,
            techniqueId: technique.techniqueId,
            techniqueName: technique.techniqueName,
            tactic: technique.tactic,
            eventCategory: technique.eventCategory,
            detectionMethod: 'Owner-triggered synthetic detection test',
            occurredAt: now,
            eventId: `sim-${crypto.randomUUID()}`,
            eventOrigin: 'SIMULATED_EVENT',
            isSimulated: true,
            detectionStatus: 'Simulated',
            investigationStatus: 'Not applicable',
            severity: persistence ? 'Medium' : 'Low',
            riskScore: persistence ? 45 : 25,
            confidenceScore: 100,
            evidence: [{
                indicator: synthetic.indicator,
                summary: synthetic.summary,
                synthetic: true
            }],
            explanation: `${synthetic.summary} This is a synthetic test event, not endpoint telemetry or a security incident.`,
            recommendedAction: 'Verify the simulated label, filter, and owner dashboard delivery. No endpoint action was performed.',
            dedupeKey
        });
        const value = {
            ...detection.toObject(),
            device: { _id: device._id, hostName: device.hostName }
        };
        req.app.get('io')?.to(`user:${req.userId}`).emit('mitre:simulation', value);
        return res.status(201).json(value);
    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({ error: 'A simulation for this device and technique was already recorded in the current five-minute window.' });
        }
        console.error('[MITRE] Simulation could not be recorded:', error.message);
        return res.status(500).json({ error: 'The synthetic detection event could not be recorded.' });
    }
});

module.exports = router;
module.exports.validateFilters = validateFilters;
