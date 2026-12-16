const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const SecurityEvent = require('../models/SecurityEvent');
const Threat = require('../models/Threat');
const AnalysisHistory = require('../models/AnalysisHistory');
const { requireUser } = require('../middleware/userAuth');
const { analyzeEvents } = require('../detection-engine/engine');
const DeviceBaseline = require('../models/DeviceBaseline');
const { runPython } = require('../detection-engine/ml');
const { recordSecurityLogSafely } = require('../services/securityLogs');
const { runIncidentInvestigation } = require('../services/aiAnalysis');
const IncidentAudit = require('../models/IncidentAudit');
const { notifyIncidentCreated, notifyIncidentStatus } = require('../services/notifications');

const router = express.Router();
router.use(requireUser);

const INCIDENT_TRANSITIONS = {
    New: ['Open', 'Investigating', 'Resolved', 'False Positive'],
    Open: ['Investigating', 'Resolved', 'False Positive'],
    Investigating: ['Open', 'Resolved', 'False Positive'],
    'Under Investigation': ['Open', 'Investigating', 'Resolved', 'False Positive'],
    Resolved: ['Open', 'Investigating'],
    'False Positive': ['Open', 'Investigating'],
    Contained: []
};

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Threat storage is temporarily unavailable.' });
    return false;
}

async function runAutomaticIncidentAnalysis({ req, threat, device, events }) {
    if (!['High', 'Critical'].includes(threat.severity)) return;
    const behavioralItems = (events || [])
        .filter((event) => event.payload?.anomalyDetected === true)
        .map((event) => ({ eventId: event.eventId, anomalyDetected: true }));
    try {
        const investigation = await runIncidentInvestigation({
            owner: threat.owner,
            threat,
            device,
            events,
            behavioral: {
                status: behavioralItems.length ? 'ready' : 'not_ready',
                items: behavioralItems
            },
            riskAssessment: {
                score: threat.riskScore,
                level: threat.severity,
                factors: [],
                methodology: 'The automatic incident report used the detection engine risk score and stored incident evidence.'
            },
            force: false,
            io: req.app.get('io')
        });
        if (!investigation.skipped) {
            req.app.get('io')?.to(`user:${req.userId}`).emit('analysis:completed', {
                _id: String(investigation.analysis._id),
                analysisType: 'threat-investigation',
                status: 'completed',
                summary: investigation.analysis.summary,
                completedAt: investigation.analysis.completedAt
            });
        }
    } catch (error) {
        console.error('[AI ANALYSIS] Automatic incident investigation failed:', error.name);
    }
}

function parseLimit(value, fallback, maximum) {
    if (value === undefined) return fallback;
    if (!/^[1-9][0-9]*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed >= 1 && parsed <= maximum ? parsed : null;
}

router.get('/events', async (req, res) => {
    if (!databaseReady(res)) return;
    const page = parseLimit(req.query.page, 1, 100000);
    const limit = parseLimit(req.query.limit, 50, 500);
    if (page === null || limit === null) return res.status(400).json({ error: 'Invalid page or limit.' });
    const filter = { owner: req.userId };
    if (req.query.device) {
        if (!mongoose.isValidObjectId(req.query.device)) return res.status(400).json({ error: 'Invalid device filter.' });
        filter.device = req.query.device;
    }
    if (req.query.sourceKind !== undefined) {
        if (!['LIVE', 'DEMO'].includes(req.query.sourceKind)) return res.status(400).json({ error: 'Invalid source kind.' });
        filter.sourceKind = req.query.sourceKind;
    }
    if (req.query.category) {
        const categories = ['process', 'network', 'login', 'file', 'malware', 'behaviour', 'agent'];
        if (!categories.includes(req.query.category)) return res.status(400).json({ error: 'Invalid category filter.' });
        filter.category = req.query.category;
    }
    if (req.query.from || req.query.to) {
        filter.occurredAt = {};
        if (req.query.from) {
            const value = new Date(req.query.from);
            if (Number.isNaN(value.getTime())) return res.status(400).json({ error: 'Invalid from date.' });
            filter.occurredAt.$gte = value;
        }
        if (req.query.to) {
            const value = new Date(req.query.to);
            if (Number.isNaN(value.getTime())) return res.status(400).json({ error: 'Invalid to date.' });
            filter.occurredAt.$lte = value;
        }
    }
    const [items, total] = await Promise.all([
        SecurityEvent.find(filter).sort({ occurredAt: -1 }).skip((page - 1) * limit).limit(limit).populate('device', 'hostName osName').lean(),
        SecurityEvent.countDocuments(filter)
    ]);
    return res.json({ items, page, limit, total });
});

router.get('/', async (req, res) => {
    if (!databaseReady(res)) return;
    const page = parseLimit(req.query.page, 1, 100000);
    const limit = parseLimit(req.query.limit, 50, 500);
    if (page === null || limit === null) return res.status(400).json({ error: 'Invalid page or limit.' });
    const filter = { owner: req.userId };
    if (req.query.device) {
        if (!mongoose.isValidObjectId(req.query.device)) return res.status(400).json({ error: 'Invalid device filter.' });
        filter.device = req.query.device;
    }
    if (req.query.severity) {
        if (!['Low', 'Medium', 'High', 'Critical'].includes(req.query.severity)) return res.status(400).json({ error: 'Invalid severity filter.' });
        filter.severity = req.query.severity;
    }
    if (req.query.category) {
        if (!['PROCESS', 'NETWORK', 'LOGIN', 'FILE', 'MALWARE', 'BEHAVIOR'].includes(req.query.category)) return res.status(400).json({ error: 'Invalid category filter.' });
        filter.category = req.query.category;
    }
    if (req.query.status) {
        if (!['New', 'Open', 'Investigating', 'Contained', 'Resolved', 'False Positive', 'Under Investigation'].includes(req.query.status)) return res.status(400).json({ error: 'Invalid status filter.' });
        filter.status = req.query.status;
    }
    if (req.query.active !== undefined) {
        if (!['true', 'false'].includes(req.query.active)) return res.status(400).json({ error: 'Invalid active incident filter.' });
        if (req.query.active === 'true') {
            if (req.query.status) return res.status(400).json({ error: 'The active filter cannot be combined with a status filter.' });
            filter.status = { $nin: ['Resolved', 'False Positive'] };
        }
    }
    if (req.query.sourceKind !== undefined) {
        if (!['LIVE', 'DEMO'].includes(req.query.sourceKind)) return res.status(400).json({ error: 'Invalid source kind.' });
        filter.sourceKind = req.query.sourceKind;
    }
    if (req.query.from || req.query.to) {
        filter.detectedAt = {};
        if (req.query.from) {
            const value = new Date(req.query.from);
            if (Number.isNaN(value.getTime())) return res.status(400).json({ error: 'Invalid from date.' });
            filter.detectedAt.$gte = value;
        }
        if (req.query.to) {
            const value = new Date(req.query.to);
            if (Number.isNaN(value.getTime())) return res.status(400).json({ error: 'Invalid to date.' });
            filter.detectedAt.$lte = value;
        }
    }
    const [items, total] = await Promise.all([
        Threat.find(filter).sort({ detectedAt: -1 }).skip((page - 1) * limit).limit(limit).populate('device', 'hostName osName status lastHeartbeat').lean(),
        Threat.countDocuments(filter)
    ]);
    return res.json({ items, page, limit, total });
});

router.get('/incidents/:threatId', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.threatId)) return res.status(404).json({ error: 'Incident not found.' });
    try {
        const incident = await Threat.findOne({ _id: req.params.threatId, owner: req.userId })
            .populate('device', 'hostName osName status lastHeartbeat')
            .lean();
        if (!incident) return res.status(404).json({ error: 'Incident not found.' });
        const eventFilter = {
            owner: req.userId,
            device: incident.device?._id || incident.device,
            eventId: { $in: incident.relatedEventIds || [] }
        };
        let events = (incident.relatedEventIds || []).length
            ? await SecurityEvent.find(eventFilter).sort({ occurredAt: 1 }).limit(200).lean()
            : [];
        if (!events.length) {
            const detectedAt = new Date(incident.detectedAt);
            events = await SecurityEvent.find({
                owner: req.userId,
                device: incident.device?._id || incident.device,
                occurredAt: {
                    $gte: new Date(detectedAt.getTime() - 30 * 60 * 1000),
                    $lte: new Date(detectedAt.getTime() + 30 * 60 * 1000)
                }
            }).sort({ occurredAt: 1 }).limit(200).lean();
        }
        const [investigations, auditHistory] = await Promise.all([
            AnalysisHistory.find({
                owner: req.userId,
                threat: incident._id,
                analysisType: 'threat-investigation'
            }).sort({ startedAt: -1 }).limit(50).lean(),
            IncidentAudit.find({ owner: req.userId, incident: incident._id }).sort({ occurredAt: -1 }).limit(200).lean()
        ]);
        return res.json({
            incident,
            timeline: events,
            investigations,
            auditHistory
        });
    } catch (error) {
        console.error('[THREATS] Incident detail retrieval failed:', error.name);
        return res.status(500).json({ error: 'Incident details could not be loaded.' });
    }
});

router.get('/:threatId', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.threatId)) return res.status(404).json({ error: 'Threat not found.' });
    const threat = await Threat.findOne({ _id: req.params.threatId, owner: req.userId }).populate('device', 'hostName osName status lastHeartbeat').lean();
    if (!threat) return res.status(404).json({ error: 'Threat not found.' });
    return res.json(threat);
});

router.put('/:threatId/status', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.threatId)) return res.status(404).json({ error: 'Threat not found.' });
    const status = req.body && req.body.status;
    const analystNotes = req.body && req.body.analystNotes;
    if (!['New', 'Open', 'Investigating', 'Contained', 'Resolved', 'False Positive'].includes(status)) return res.status(400).json({ error: 'Invalid incident status.' });
    if (status === 'Contained') {
        return res.status(409).json({ error: 'Contained status requires verified containment, which is not available.' });
    }
    if (analystNotes !== undefined && (typeof analystNotes !== 'string' || analystNotes.length > 5000)) return res.status(400).json({ error: 'Analyst notes are invalid.' });
    try {
        const current = await Threat.findOne({ _id: req.params.threatId, owner: req.userId }).lean();
        if (!current) return res.status(404).json({ error: 'Threat not found.' });
        if (status !== current.status && !INCIDENT_TRANSITIONS[current.status]?.includes(status)) {
            return res.status(409).json({ error: `Incident cannot transition from ${current.status} to ${status}.` });
        }
        const now = new Date();
        const update = {
            status,
            'investigation.updatedAt': now,
            'investigation.updatedBy': req.userId,
            'investigation.resolvedAt': ['Resolved', 'False Positive'].includes(status) ? now : null
        };
        if (typeof analystNotes === 'string') update['investigation.analystNotes'] = analystNotes;
        const auditEntries = [];
        if (current.status !== status) {
            auditEntries.push({
                incident: current._id,
                owner: req.userId,
                actor: req.userId,
                previousStatus: current.status,
                newStatus: status,
                action: 'status_changed',
                occurredAt: now
            });
        }
        if (typeof analystNotes === 'string' && analystNotes !== (current.investigation?.analystNotes || '')) {
            auditEntries.push({
                incident: current._id,
                owner: req.userId,
                actor: req.userId,
                previousStatus: current.status,
                newStatus: status,
                action: 'note_added',
                note: analystNotes,
                occurredAt: now
            });
        }
        const insertedAudit = auditEntries.length ? await IncidentAudit.insertMany(auditEntries) : [];
        let threat;
        try {
            threat = await Threat.findOneAndUpdate(
                { _id: current._id, owner: req.userId, status: current.status },
                { $set: update },
                { returnDocument: 'after', runValidators: true }
            );
        } catch (error) {
            if (insertedAudit.length) {
                try {
                    await IncidentAudit.deleteMany({ _id: { $in: insertedAudit.map((entry) => entry._id) } });
                } catch (auditError) {
                    console.error('[THREATS] Failed status update left an unapplied audit entry:', auditError.name);
                }
            }
            throw error;
        }
        if (!threat) {
            if (insertedAudit.length) {
                await IncidentAudit.deleteMany({ _id: { $in: insertedAudit.map((entry) => entry._id) } });
            }
            return res.status(409).json({ error: 'Incident changed while this update was being applied. Reload and retry.' });
        }
        await recordSecurityLogSafely({
            owner: threat.owner,
            sourceType: 'threat',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'threat',
            severity: String(threat.severity).toLowerCase(),
            eventType: 'threat.status.changed',
            source: 'Threat Detection',
            description: `Incident status changed from ${current.status} to ${status}.`,
            occurredAt: now,
            device: threat.device,
            detectionMethod: 'Administrator incident update',
            responseStatus: 'not_applicable',
            relatedIncidentId: String(threat._id),
            sourceKind: threat.sourceKind,
            details: { status, threatTitle: threat.title }
        }, req.app.get('io'), 'Threat status update');
        req.app.get('io')?.to(`user:${req.userId}`).emit('threat:updated', threat.toObject());
        await notifyIncidentStatus({
            threat,
            previousStatus: current.status,
            newStatus: status,
            io: req.app.get('io')
        }).catch((error) => console.error('[NOTIFICATIONS] Incident status notification failed:', error.name));
        return res.json(threat);
    } catch (error) {
        console.error('[THREATS] Incident status update failed:', error.name);
        return res.status(500).json({ error: 'Incident status could not be updated.' });
    }
});

router.post('/:threatId/notes', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.threatId)) return res.status(404).json({ error: 'Incident not found.' });
    const note = req.body && req.body.note;
    if (typeof note !== 'string' || !note.trim() || note.length > 5000) {
        return res.status(400).json({ error: 'A note between 1 and 5000 characters is required.' });
    }
    try {
        const incident = await Threat.findOne({ _id: req.params.threatId, owner: req.userId }).select('_id status').lean();
        if (!incident) return res.status(404).json({ error: 'Incident not found.' });
        const entry = await IncidentAudit.create({
            incident: incident._id,
            owner: req.userId,
            actor: req.userId,
            previousStatus: incident.status,
            newStatus: incident.status,
            action: 'note_added',
            note: note.trim(),
            occurredAt: new Date()
        });
        return res.status(201).json(entry);
    } catch (error) {
        console.error('[THREATS] Incident note could not be recorded:', error.name);
        return res.status(500).json({ error: 'Incident note could not be saved.' });
    }
});

router.post('/analyze', async (req, res) => {
    if (!databaseReady(res)) return;
    const startedAt = new Date();
    const history = await AnalysisHistory.create({
        owner: req.userId,
        status: 'completed',
        summary: 'Analysis started.',
        startedAt
    });
    try {
        const filter = { owner: req.userId };
        if (req.body?.deviceId) {
            if (!mongoose.isValidObjectId(req.body.deviceId)) return res.status(400).json({ error: 'Invalid device filter.' });
            const owned = await Device.findOne({ _id: req.body.deviceId, owner: req.userId }).select('_id');
            if (!owned) return res.status(404).json({ error: 'Device not found.' });
            filter.device = owned._id;
            history.device = owned._id;
        }
        const events = await SecurityEvent.find(filter).sort({ occurredAt: -1 }).limit(1000).lean();
        const devices = await Device.find({ owner: req.userId }).select('_id hostName').lean();
        history.devices = [...new Set(events.map((event) => String(event.device)))];
        const devicesById = new Map(devices.map((device) => [String(device._id), device]));
        const mlResults = [];
        let mlStatus = 'not_ready';
        for (const device of devices) {
            if (filter.device && String(device._id) !== String(filter.device)) continue;
            const baseline = await DeviceBaseline.findOne({ device: device._id, owner: req.userId }).lean();
            if (!baseline || baseline.status !== 'ready' || !baseline.modelPath) continue;
            const deviceEvents = events.filter((event) => String(event.device) === String(device._id));
            try {
                const result = await runPython('score', deviceEvents, { model: baseline.modelPath });
                if (result.modelReady) mlStatus = 'ready';
                mlResults.push(...(result.results || []));
            } catch (error) {
                mlStatus = 'failed';
                console.error('[ML] Scoring failed:', error.message);
            }
        }
        const mlByEventId = new Map(mlResults.map((result) => [result.eventId, result]));
        const mlAnnotatedEvents = events.map((event) => {
            const result = mlByEventId.get(event.eventId);
            if (!result) return event;
            return {
                ...event,
                payload: {
                    ...(event.payload || {}),
                    anomalyDetected: result.anomalyDetected,
                    evidenceStrength: result.anomalyDetected ? 0.75 : 0
                }
            };
        });
        const detections = await analyzeEvents(mlAnnotatedEvents, devicesById);
        let threatsCreated = 0;
        let duplicatesPrevented = 0;
        for (const detection of detections) {
            const existing = await Threat.findOne({
                owner: req.userId,
                device: detection.device,
                category: detection.category,
                status: { $nin: ['Resolved', 'False Positive'] },
                detectedAt: { $gte: new Date(Date.now() - 30 * 60 * 1000) }
            });
            if (existing) {
                duplicatesPrevented += 1;
                existing.relatedEventIds = [...new Set([...(existing.relatedEventIds || []), ...detection.relatedEventIds])];
                existing.riskScore = Math.max(existing.riskScore, detection.riskScore);
                existing.severity = existing.riskScore >= 85 ? 'Critical' : existing.riskScore >= 65 ? 'High' : existing.riskScore >= 40 ? 'Medium' : 'Low';
                existing.updatedAt = new Date();
                await existing.save();
                void runAutomaticIncidentAnalysis({
                    req,
                    threat: existing,
                    device: devicesById.get(String(existing.device)),
                    events: mlAnnotatedEvents.filter((event) => existing.relatedEventIds.includes(event.eventId))
                });
            } else {
                const created = await Threat.create(detection);
                threatsCreated += 1;
                await notifyIncidentCreated({
                    threat: created,
                    device: devicesById.get(String(created.device)),
                    io: req.app.get('io')
                }).catch((error) => console.error('[NOTIFICATIONS] Incident notification failed:', error.name));
                if (created.sourceKind === 'LIVE') {
                    req.app.get('io')?.to(`user:${req.userId}`).emit('mitre:incident-created', {
                        incidentId: String(created._id),
                        deviceId: String(created.device),
                        title: created.title,
                        severity: created.severity
                    });
                }
                void runAutomaticIncidentAnalysis({
                    req,
                    threat: created,
                    device: devicesById.get(String(created.device)),
                    events: mlAnnotatedEvents.filter((event) => created.relatedEventIds.includes(event.eventId))
                });
                await recordSecurityLogSafely({
                    owner: created.owner,
                    sourceType: 'threat',
                    sourceId: String(created._id),
                    category: 'threat',
                    severity: String(created.severity).toLowerCase(),
                    eventType: 'threat.detected',
                    source: 'Threat Detection',
                    description: created.explanation || created.title,
                    occurredAt: created.detectedAt,
                    device: created.device,
                    detectionMethod: (created.matchedRules || []).join(', ') || 'Hybrid detection engine',
                    riskScore: created.riskScore,
                    relatedIncidentId: String(created._id),
                    sourceKind: created.sourceKind,
                    details: {
                        title: created.title,
                        category: created.category,
                        evidenceQuality: created.evidenceQuality,
                        evidence: created.evidence
                    }
                }, req.app.get('io'), 'Threat detection');
                req.app.get('io').to(`user:${req.userId}`).emit('threat:detected', created.toObject());
            }
        }
        history.status = 'completed';
        history.eventsEligible = events.length;
        history.threatsCreated = threatsCreated;
        history.duplicateThreatsPrevented = duplicatesPrevented;
        history.mlStatus = mlStatus;
        history.summary = `Rule analysis completed for ${events.length} eligible event(s). ${threatsCreated} threat record(s) created; ${duplicatesPrevented} duplicate incident(s) prevented.`;
        history.completedAt = new Date();
        await history.save();
        await recordSecurityLogSafely({
            owner: history.owner,
            sourceType: 'analysis',
            sourceId: String(history._id),
            category: 'ai_analysis',
            severity: history.riskLevel ? String(history.riskLevel).toLowerCase() : 'informational',
            eventType: `analysis.${history.analysisType}`,
            source: 'AI Analysis',
            description: history.summary,
            occurredAt: history.completedAt,
            device: history.device,
            detectionMethod: 'Hybrid detection and anomaly analysis',
            riskScore: history.riskScore,
            sourceKind: 'LIVE',
            details: {
                status: history.status,
                mlStatus: history.mlStatus,
                eventsEligible: history.eventsEligible,
                threatsCreated: history.threatsCreated
            }
        }, req.app.get('io'), 'Threat analysis');
        req.app.get('io').to(`user:${req.userId}`).emit('analysis:completed', history.toObject());
        return res.json({ historyId: String(history._id), ...history.toObject() });
    } catch (error) {
        history.status = 'failed';
        history.summary = 'Analysis could not be completed.';
        history.completedAt = new Date();
        await history.save().catch(() => {});
        console.error('[THREAT ANALYSIS] Failed:', error.message);
        return res.status(500).json({ error: 'Threat analysis could not be completed.' });
    }
});

router.post('/analysis/train', async (req, res) => {
    if (!databaseReady(res)) return;
    const deviceId = req.body && req.body.deviceId;
    if (!mongoose.isValidObjectId(deviceId)) return res.status(400).json({ error: 'A valid deviceId is required.' });
    const device = await Device.findOne({ _id: deviceId, owner: req.userId }).select('_id');
    if (!device) return res.status(404).json({ error: 'Device not found.' });
    const cutoff = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    const events = await SecurityEvent.find({
        owner: req.userId,
        device: device._id,
        occurredAt: { $gte: cutoff }
    }).sort({ occurredAt: -1 }).limit(10000).lean();
    try {
        const modelDir = process.env.ML_MODEL_DIR || `ml-models/${deviceId}`;
        const result = await runPython('train', events, { modelDir });
        await DeviceBaseline.findOneAndUpdate(
            { device: device._id, owner: req.userId },
            {
                $set: {
                    status: result.modelReady ? 'ready' : 'insufficient_data',
                    sampleCount: result.sampleCount || result.available || 0,
                    featureNames: result.featureNames || [],
                    featureMeans: result.featureMeans || [],
                    featureStd: result.featureStd || [],
                    modelVersion: result.modelVersion || null,
                    modelPath: result.modelPath || null,
                    trainingStartedAt: new Date(),
                    trainedAt: result.modelReady ? new Date() : null,
                    lastError: result.modelReady ? '' : String(result.reason || 'insufficient_clean_history')
                }
            },
            { upsert: true, returnDocument: 'after' }
        );
        return res.json(result);
    } catch (error) {
        await DeviceBaseline.findOneAndUpdate(
            { device: device._id, owner: req.userId },
            { $set: { status: 'insufficient_data', lastError: error.message } },
            { upsert: true }
        );
        return res.status(500).json({ error: 'The baseline model could not be trained.' });
    }
});

router.get('/analysis/history', async (req, res) => {
    if (!databaseReady(res)) return;
    const limit = parseLimit(req.query.limit, 50, 200);
    if (limit === null) return res.status(400).json({ error: 'Invalid limit.' });
    const items = await AnalysisHistory.find({ owner: req.userId }).sort({ startedAt: -1 }).limit(limit).lean();
    return res.json({ items, limit });
});

router.get('/device/:deviceId/health', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!mongoose.isValidObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    const device = await Device.findOne({ _id: req.params.deviceId, owner: req.userId }).lean();
    if (!device) return res.status(404).json({ error: 'Device not found.' });
    return res.json({
        deviceId: String(device._id),
        hostName: device.hostName,
        status: device.status,
        networkStatus: device.networkStatus,
        lastHeartbeat: device.lastHeartbeat,
        latestTelemetry: device.latestTelemetry
    });
});

module.exports = router;
