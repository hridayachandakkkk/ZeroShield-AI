const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const SecurityEvent = require('../models/SecurityEvent');
const Threat = require('../models/Threat');
const DeviceBaseline = require('../models/DeviceBaseline');
const AnalysisHistory = require('../models/AnalysisHistory');
const { requireUser, createRateLimiter } = require('../middleware/userAuth');
const { runPython } = require('../detection-engine/ml');
const { fromAnalysis, recordSecurityLogSafely } = require('../services/securityLogs');
const SimulationSession = require('../models/SimulationSession');
const {
    calculateRiskAssessment,
    correlateTimeline,
    evidenceSearchScore,
    generateAssistantAnswer,
    runIncidentInvestigation,
    summarizeReport
} = require('../services/aiAnalysis');

const router = express.Router();
router.use(requireUser);
router.use(createRateLimiter({
    windowMs: 60 * 1000,
    max: 60,
    message: 'Too many analysis requests. Retry shortly.'
}));

const ALLOWED_CATEGORIES = ['PROCESS', 'NETWORK', 'LOGIN', 'FILE', 'MALWARE', 'BEHAVIOR'];
const ALLOWED_LEVELS = ['Unavailable', 'Low', 'Medium', 'High', 'Critical'];
const ALLOWED_STATUSES = ['completed', 'failed', 'not_ready'];

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Analysis storage is temporarily unavailable.' });
    return false;
}

function validObjectId(value) {
    return mongoose.isValidObjectId(value);
}

function parseBoundedInteger(value, fallback, maximum) {
    if (value === undefined) return fallback;
    if (!/^[1-9]\d*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed <= maximum ? parsed : null;
}

function parseDate(value, label) {
    if (value === undefined) return { value: undefined };
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return { error: `Invalid ${label} date.` };
    return { value: parsed };
}

function buildDateFilter(from, to, field) {
    if (!from && !to) return { filter: {} };
    const range = {};
    if (from) {
        const parsed = parseDate(from, 'from');
        if (parsed.error) return parsed;
        range.$gte = parsed.value;
    }
    if (to) {
        const parsed = parseDate(to, 'to');
        if (parsed.error) return parsed;
        range.$lte = parsed.value;
    }
    return { filter: { [field]: range } };
}

async function emitAnalysisCompleted(req, history) {
    await recordSecurityLogSafely(
        fromAnalysis(history),
        req.app.get('io'),
        'AI analysis'
    );
    req.app.get('io')?.to(`user:${req.userId}`).emit('analysis:completed', {
        _id: String(history._id),
        analysisType: history.analysisType,
        status: history.status,
        summary: history.summary,
        completedAt: history.completedAt
    });
}

async function recordAnalysisFailure(req, { analysisType, summary, device = null, threat = null, category = null }) {
    try {
        const now = new Date();
        const history = await AnalysisHistory.create({
            owner: req.userId,
            device,
            devices: device ? [device] : [],
            threat,
            analysisType,
            category,
            status: 'failed',
            summary,
            startedAt: now,
            completedAt: now
        });
        await emitAnalysisCompleted(req, history);
    } catch (historyError) {
        console.error('[AI ANALYSIS] Failed run could not be recorded:', historyError.message);
    }
}

async function loadOwnedThreatContext(owner, threatId) {
    const threat = await Threat.findOne({ _id: threatId, owner })
        .populate('device', 'hostName osName status lastHeartbeat')
        .lean();
    if (!threat) return null;
    const deviceId = threat.device?._id || threat.device;
    const linkedIds = Array.isArray(threat.relatedEventIds) ? threat.relatedEventIds : [];
    let events = linkedIds.length
        ? await SecurityEvent.find({ owner, device: deviceId, eventId: { $in: linkedIds } }).sort({ occurredAt: 1 }).limit(200).lean()
        : [];
    if (events.length === 0) {
        const at = new Date(threat.detectedAt);
        events = await SecurityEvent.find({
            owner,
            device: deviceId,
            occurredAt: { $gte: new Date(at.getTime() - 30 * 60 * 1000), $lte: new Date(at.getTime() + 30 * 60 * 1000) }
        }).sort({ occurredAt: 1 }).limit(200).lean();
    }
    return { threat, deviceId, events };
}

async function scoreBehavior(owner, deviceId, events) {
    const baseline = await DeviceBaseline.findOne({ owner, device: deviceId }).lean();
    const eventInfo = new Map(events.map((event) => [event.eventId, {
        category: event.category,
        eventType: event.eventType,
        occurredAt: event.occurredAt,
        sourceKind: event.sourceKind || 'LIVE'
    }]));
    if (!baseline || baseline.status !== 'ready' || !baseline.modelPath) {
        return {
            status: 'not_ready',
            note: 'This device has no trained behavioral baseline; telemetry trends are shown without ML anomaly scoring.',
            items: events.filter((event) => event.payload?.anomalyDetected === true).map((event) => ({
                eventId: event.eventId,
                anomalyDetected: true,
                source: 'stored-event',
                ...eventInfo.get(event.eventId),
                sourceKind: event.sourceKind || 'LIVE'
            }))
        };
    }
    try {
        const result = await runPython('score', events, { model: baseline.modelPath });
        return {
            status: result.modelReady ? 'ready' : 'not_ready',
            modelVersion: baseline.modelVersion,
            sampleCount: baseline.sampleCount,
            items: (result.results || []).filter((item) => item.anomalyDetected).map((item) => ({
                ...item,
                source: 'isolation-forest',
                ...eventInfo.get(item.eventId),
                sourceKind: eventInfo.get(item.eventId)?.sourceKind || 'LIVE'
            }))
        };
    } catch (error) {
        console.error('[AI ANALYSIS] Behavioral scoring failed:', error.message);
        return {
            status: 'failed',
            note: 'The saved baseline could not be loaded. Stored telemetry remains available without ML scoring.',
            items: events.filter((event) => event.payload?.anomalyDetected === true).map((event) => ({
                eventId: event.eventId,
                anomalyDetected: true,
                source: 'stored-event',
                ...eventInfo.get(event.eventId),
                sourceKind: event.sourceKind || 'LIVE'
            }))
        };
    }
}

function emptyRiskAssessment() {
    return {
        score: null,
        level: 'Unavailable',
        factors: [],
        methodology: 'No threat or security-event records were available; risk was not assessed.'
    };
}

router.get('/overview', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const owner = req.userId;
        const [totalAnalyses, devicesAnalysed, threatsInvestigated, highRiskFindings, recentHistory] = await Promise.all([
            AnalysisHistory.countDocuments({ owner }),
            AnalysisHistory.distinct('devices', { owner, status: 'completed' }),
            AnalysisHistory.distinct('threat', { owner, analysisType: 'threat-investigation', threat: { $ne: null } }),
            Threat.countDocuments({
                owner,
                $or: [
                    { riskScore: { $gte: 65 } },
                    { severity: { $in: ['High', 'Critical'] } }
                ]
            }),
            AnalysisHistory.find({ owner }).sort({ startedAt: -1 }).limit(8)
                .populate('device', 'hostName')
                .populate('threat', 'title category severity')
                .lean()
        ]);
        return res.json({
            totalAnalyses,
            devicesAnalysed: devicesAnalysed.filter(Boolean).length,
            threatsInvestigated: threatsInvestigated.filter(Boolean).length,
            highRiskFindings,
            history: recentHistory
        });
    } catch (error) {
        console.error('[AI ANALYSIS] Overview retrieval failed:', error.message);
        return res.status(500).json({ error: 'Analysis overview could not be loaded.' });
    }
});

router.get('/threats', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const limit = parseBoundedInteger(req.query.limit, 100, 200);
        if (limit === null) return res.status(400).json({ error: 'Invalid limit.' });
        const filter = { owner: req.userId };
        if (req.query.deviceId) {
            if (!validObjectId(req.query.deviceId)) return res.status(400).json({ error: 'Invalid device ID.' });
            filter.device = req.query.deviceId;
        }
        const items = await Threat.find(filter).sort({ detectedAt: -1 }).limit(limit)
            .populate('device', 'hostName osName status')
            .lean();
        return res.json({ items });
    } catch (error) {
        console.error('[AI ANALYSIS] Threat list retrieval failed:', error.message);
        return res.status(500).json({ error: 'Detected threats could not be loaded.' });
    }
});

router.post('/threats/:threatId/investigate', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!validObjectId(req.params.threatId)) return res.status(404).json({ error: 'Threat not found.' });
    try {
        const context = await loadOwnedThreatContext(req.userId, req.params.threatId);
        if (!context) return res.status(404).json({ error: 'Threat not found.' });
        const { threat, deviceId, events } = context;
        const otherActiveThreatCount = await Threat.countDocuments({
            owner: req.userId,
            device: deviceId,
            _id: { $ne: threat._id },
            status: { $nin: ['Resolved', 'False Positive'] }
        });
        const behaviorEvents = events.filter((event) => (
            event.category === 'behaviour' || ['process', 'network', 'login', 'file'].includes(event.category)
        ));
        const behavioral = await scoreBehavior(req.userId, deviceId, behaviorEvents);
        const riskAssessment = calculateRiskAssessment({
            threat,
            events,
            behavior: behavioral.items,
            deviceRiskPoints: Math.min(15, otherActiveThreatCount * 5),
            deviceRiskBasis: `${otherActiveThreatCount} other unresolved threat record(s) on the device; 5 points each, capped at 15.`
        });
        const device = threat.device && typeof threat.device === 'object'
            ? threat.device
            : await Device.findOne({ _id: deviceId, owner: req.userId }).select('hostName osName status').lean();
        const investigation = await runIncidentInvestigation({
            owner: req.userId,
            threat,
            device: device ? {
                _id: deviceId,
                deviceId: String(deviceId),
                hostName: device.hostName,
                osName: device.osName,
                status: device.status
            } : null,
            events,
            behavioral,
            riskAssessment,
            force: true,
            io: req.app.get('io')
        });
        const history = investigation.analysis;
        await emitAnalysisCompleted(req, history);
        return res.json({ analysisId: String(history._id), ...investigation.report, providerStatus: investigation.providerStatus });
    } catch (error) {
        console.error('[AI ANALYSIS] Threat investigation failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'threat-investigation',
            summary: 'Threat investigation failed before an evidence-backed report could be completed.'
        });
        return res.status(500).json({ error: 'Threat investigation could not be completed.' });
    }
});

router.post('/correlate', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (body.deviceId && !validObjectId(body.deviceId)) return res.status(400).json({ error: 'Invalid device ID.' });
    if (body.eventIds !== undefined && (!Array.isArray(body.eventIds) || body.eventIds.length > 100)) {
        return res.status(400).json({ error: 'eventIds must be an array containing at most 100 IDs.' });
    }
    if (body.eventIds && body.eventIds.some((id) => typeof id !== 'string' || id.length > 128)) {
        return res.status(400).json({ error: 'One or more event IDs are invalid.' });
    }
    const dateRange = buildDateFilter(body.from, body.to, 'occurredAt');
    if (dateRange.error) return res.status(400).json({ error: dateRange.error });
    try {
        const filter = { owner: req.userId, ...dateRange.filter };
        if (body.deviceId) {
            const device = await Device.findOne({ _id: body.deviceId, owner: req.userId }).select('_id').lean();
            if (!device) return res.status(404).json({ error: 'Device not found.' });
            filter.device = device._id;
        }
        if (body.eventIds?.length) filter.eventId = { $in: [...new Set(body.eventIds)] };
        const events = await SecurityEvent.find(filter).sort({ occurredAt: -1 }).limit(500).lean();
        const anchors = body.eventIds?.length ? body.eventIds : [];
        const timeline = correlateTimeline(events, anchors);
        const history = await AnalysisHistory.create({
            owner: req.userId,
            device: body.deviceId || null,
            devices: [...new Set(events.map((event) => String(event.device)))],
            analysisType: 'correlation',
            status: 'completed',
            eventsEligible: events.length,
            summary: `Correlated ${events.length} authorized security event(s). Relationships are labeled confirmed only when event IDs or process/hash metadata directly match.`,
            sourceEventIds: events.map((event) => event.eventId),
            report: { timeline },
            startedAt: new Date(),
            completedAt: new Date()
        });
        await emitAnalysisCompleted(req, history);
        return res.json({
            analysisId: String(history._id),
            eventCount: events.length,
            timeline,
            relationshipDefinitions: {
                confirmed: 'Direct event reference or matching process ID/file hash.',
                possible: 'Same device and within 15 minutes, without a direct identity link.',
                unrelated: 'No relationship could be inferred from the available fields.'
            }
        });
    } catch (error) {
        console.error('[AI ANALYSIS] Event correlation failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'correlation',
            summary: 'Event correlation failed before a timeline could be completed.'
        });
        return res.status(500).json({ error: 'Security events could not be correlated.' });
    }
});

router.post('/ask', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (typeof body.question !== 'string' || body.question.trim().length < 3 || body.question.length > 2000) {
        return res.status(400).json({ error: 'Enter a question between 3 and 2000 characters.' });
    }
    if (body.deviceId && !validObjectId(body.deviceId)) return res.status(400).json({ error: 'Invalid device ID.' });
    if (body.threatId && !validObjectId(body.threatId)) return res.status(400).json({ error: 'Invalid threat ID.' });
    try {
        const broadQuestion = /threat|alert|incident|risky|risk|recent|summari[sz]|unusual|activity|occurred|investigat|priorit|first|correlat|related/i.test(body.question);
        let device = null;
        if (body.deviceId) {
            device = await Device.findOne({ _id: body.deviceId, owner: req.userId }).select('_id hostName').lean();
            if (!device) return res.status(404).json({ error: 'Device not found.' });
        }
        let selectedThreats = [];
        if (body.threatId) {
            const threat = await Threat.findOne({ _id: body.threatId, owner: req.userId })
                .populate('device', '_id hostName')
                .lean();
            if (!threat) return res.status(404).json({ error: 'Threat not found.' });
            if (device && String(threat.device?._id || threat.device) !== String(device._id)) {
                return res.status(400).json({ error: 'The selected threat does not belong to the selected device.' });
            }
            if (!device) device = threat.device;
            selectedThreats = [threat];
        } else {
            const filter = { owner: req.userId };
            if (device) filter.device = device._id;
            const candidates = await Threat.find(filter).sort({ detectedAt: -1 }).limit(100).lean();
            selectedThreats = candidates
                .map((threat) => ({ threat, score: evidenceSearchScore(body.question, JSON.stringify(threat)) }))
                .filter((entry) => entry.score > 0)
                .sort((a, b) => b.score - a.score)
                .slice(0, 5)
                .map((entry) => entry.threat);
            if (!selectedThreats.length && broadQuestion) {
                selectedThreats = candidates.slice(0, 5);
            }
        }

        const eventFilter = { owner: req.userId };
        if (device) eventFilter.device = device._id;
        let eventCandidates;
        if (selectedThreats.length === 1) {
            const selected = selectedThreats[0];
            const linkedIds = selected.relatedEventIds || [];
            if (linkedIds.length) {
                eventCandidates = await SecurityEvent.find({
                    owner: req.userId,
                    device: selected.device?._id || selected.device,
                    eventId: { $in: linkedIds }
                }).sort({ occurredAt: -1 }).limit(100).lean();
            }
            if (!eventCandidates?.length) {
                eventCandidates = await SecurityEvent.find({
                    ...eventFilter,
                    occurredAt: {
                        $gte: new Date(new Date(selected.detectedAt).getTime() - 30 * 60 * 1000),
                        $lte: new Date(new Date(selected.detectedAt).getTime() + 30 * 60 * 1000)
                    }
                }).sort({ occurredAt: -1 }).limit(100).lean();
            }
        } else {
            eventCandidates = await SecurityEvent.find(eventFilter).sort({ occurredAt: -1 }).limit(300).lean();
        }
        const selectedEventIds = new Set(selectedThreats.flatMap((threat) => threat.relatedEventIds || []));
        const rankedEvents = eventCandidates
            .map((event) => ({
                event,
                score: (selectedEventIds.has(event.eventId) ? 10 : 0) + evidenceSearchScore(body.question, JSON.stringify(event))
            }))
            .filter((entry) => entry.score > 0)
            .sort((a, b) => b.score - a.score || new Date(b.event.occurredAt) - new Date(a.event.occurredAt))
            .slice(0, 20)
            .map((entry) => entry.event);
        const events = rankedEvents.length
            ? rankedEvents
            : (selectedThreats.length || broadQuestion ? eventCandidates.slice(0, 8) : []);
        const correlations = correlateTimeline(
            events,
            selectedThreats.flatMap((threat) => threat.relatedEventIds || [])
        );
        const answer = await generateAssistantAnswer({
            question: body.question.trim(),
            threats: selectedThreats,
            events,
            deviceName: device?.hostName,
            correlations
        });
        const usedDevices = [...new Set([
            ...selectedThreats.map((threat) => String(threat.device?._id || threat.device)),
            ...events.map((event) => String(event.device))
        ])];
        const history = await AnalysisHistory.create({
            owner: req.userId,
            device: device?._id || null,
            devices: usedDevices,
            threat: selectedThreats.length === 1 ? selectedThreats[0]._id : null,
            analysisType: 'assistant-query',
            category: selectedThreats.length === 1 ? selectedThreats[0].category : null,
            status: 'completed',
            eventsEligible: events.length,
            summary: `Answered an administrator question using ${selectedThreats.length} threat record(s) and ${events.length} event record(s).`,
            question: body.question.trim(),
            answer,
            sourceEventIds: events.map((event) => event.eventId),
            startedAt: new Date(),
            completedAt: new Date()
        });
        await emitAnalysisCompleted(req, history);
        return res.json({
            analysisId: String(history._id),
            answer,
            evidence: {
                threatCount: selectedThreats.length,
                eventCount: events.length,
                threatIds: selectedThreats.map((threat) => String(threat._id)),
                eventIds: events.map((event) => event.eventId),
                sourceKinds: [...new Set([
                    ...selectedThreats.map((threat) => threat.sourceKind || 'LIVE'),
                    ...events.map((event) => event.sourceKind || 'LIVE')
                ])]
            }
        });
    } catch (error) {
        console.error('[AI ANALYSIS] Assistant request failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'assistant-query',
            summary: 'Assistant analysis failed before an evidence-backed answer could be completed.'
        });
        return res.status(500).json({ error: 'The security assistant could not answer this question.' });
    }
});

router.get('/behavior', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!req.query.deviceId || !validObjectId(req.query.deviceId)) {
        return res.status(400).json({ error: 'A valid deviceId is required.' });
    }
    const days = parseBoundedInteger(req.query.days, 30, 90);
    if (days === null) return res.status(400).json({ error: 'days must be between 1 and 90.' });
    try {
        const device = await Device.findOne({ _id: req.query.deviceId, owner: req.userId })
            .select('_id hostName osName status')
            .lean();
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
        const events = await SecurityEvent.find({
            owner: req.userId,
            device: device._id,
            occurredAt: { $gte: since }
        }).sort({ occurredAt: 1 }).limit(10000).lean();
        const behavioral = await scoreBehavior(req.userId, device._id, events);
        const anomalyIds = new Set(behavioral.items.map((item) => item.eventId));
        const dayMap = new Map();
        for (const event of events) {
            const date = new Date(event.occurredAt).toISOString().slice(0, 10);
            if (!dayMap.has(date)) dayMap.set(date, { date, total: 0, process: 0, network: 0, login: 0, file: 0, behavior: 0, anomalies: 0 });
            const item = dayMap.get(date);
            item.total += 1;
            if (event.category === 'process') item.process += 1;
            if (event.category === 'network') item.network += 1;
            if (event.category === 'login') item.login += 1;
            if (event.category === 'file') item.file += 1;
            if (event.category === 'behaviour') item.behavior += 1;
            if (anomalyIds.has(event.eventId)) item.anomalies += 1;
        }
        const history = await AnalysisHistory.create({
            owner: req.userId,
            device: device._id,
            devices: [device._id],
            analysisType: 'behavioral-analysis',
            status: 'completed',
            mlStatus: behavioral.status,
            eventsEligible: events.length,
            summary: `Reviewed ${events.length} historical event(s) for ${device.hostName}; baseline status: ${behavioral.status}.`,
            sourceEventIds: events.map((event) => event.eventId),
            report: { behavioralAnalysis: behavioral, trends: [...dayMap.values()] },
            startedAt: new Date(),
            completedAt: new Date()
        });
        await emitAnalysisCompleted(req, history);
        return res.json({
            analysisId: String(history._id),
            device,
            days,
            eventCount: events.length,
            baseline: {
                status: behavioral.status,
                modelVersion: behavioral.modelVersion || null,
                sampleCount: behavioral.sampleCount || 0,
                note: behavioral.note || (behavioral.status === 'ready'
                    ? 'Isolation Forest scored events against this device baseline. Anomaly scores are not probabilities.'
                    : 'No trained model was available; counts reflect stored telemetry only.')
            },
            anomalyCount: behavioral.items.length,
            anomalies: behavioral.items,
            trends: [...dayMap.values()],
            categories: ['process', 'network', 'login', 'file', 'behaviour'].map((category) => ({
                category,
                count: events.filter((event) => event.category === category).length
            }))
        });
    } catch (error) {
        console.error('[AI ANALYSIS] Behavioral insights failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'behavioral-analysis',
            summary: 'Behavioral analysis failed before telemetry trends could be completed.'
        });
        return res.status(500).json({ error: 'Behavioral insights could not be loaded.' });
    }
});

router.get('/history', async (req, res) => {
    if (!databaseReady(res)) return;
    const page = parseBoundedInteger(req.query.page, 1, 100000);
    const limit = parseBoundedInteger(req.query.limit, 20, 100);
    if (page === null || limit === null) return res.status(400).json({ error: 'Invalid pagination values.' });
    const filter = { owner: req.userId };
    if (req.query.deviceId) {
        if (!validObjectId(req.query.deviceId)) return res.status(400).json({ error: 'Invalid device ID.' });
        filter.devices = req.query.deviceId;
    }
    if (req.query.category) {
        if (!ALLOWED_CATEGORIES.includes(req.query.category)) return res.status(400).json({ error: 'Invalid category.' });
        filter.category = req.query.category;
    }
    if (req.query.riskLevel) {
        if (!ALLOWED_LEVELS.includes(req.query.riskLevel)) return res.status(400).json({ error: 'Invalid risk level.' });
        filter.riskLevel = req.query.riskLevel;
    }
    if (req.query.status) {
        if (!ALLOWED_STATUSES.includes(req.query.status)) return res.status(400).json({ error: 'Invalid analysis status.' });
        filter.status = req.query.status;
    }
    const dateRange = buildDateFilter(req.query.from, req.query.to, 'startedAt');
    if (dateRange.error) return res.status(400).json({ error: dateRange.error });
    Object.assign(filter, dateRange.filter);
    try {
        const [items, total] = await Promise.all([
            AnalysisHistory.find(filter).sort({ startedAt: -1 }).skip((page - 1) * limit).limit(limit)
                .populate('device', 'hostName')
                .populate('threat', 'title category severity')
                .lean(),
            AnalysisHistory.countDocuments(filter)
        ]);
        return res.json({ items, page, limit, total });
    } catch (error) {
        console.error('[AI ANALYSIS] History retrieval failed:', error.message);
        return res.status(500).json({ error: 'Analysis history could not be loaded.' });
    }
});

router.get('/history/:analysisId', async (req, res) => {
    if (!databaseReady(res)) return;
    if (!validObjectId(req.params.analysisId)) return res.status(404).json({ error: 'Analysis report not found.' });
    try {
        const analysis = await AnalysisHistory.findOne({ _id: req.params.analysisId, owner: req.userId })
            .populate('device', 'hostName osName')
            .populate('threat', 'title category severity')
            .lean();
        if (!analysis) return res.status(404).json({ error: 'Analysis report not found.' });
        return res.json(analysis);
    } catch (error) {
        console.error('[AI ANALYSIS] Report retrieval failed:', error.message);
        return res.status(500).json({ error: 'The analysis report could not be loaded.' });
    }
});

router.post('/simulations/:simulationId/analyze', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const session = await SimulationSession.findOne({
            owner: req.userId,
            simulationId: req.params.simulationId
        }).populate('device', 'hostName osName osVersion');
        if (!session) return res.status(404).json({ error: 'Simulation report not found.' });
        const report = session.report;
        if (!report) return res.status(409).json({ error: 'The simulation report is not ready.' });

        const detectedCount = report.finalSummary?.techniquesDetected?.length || 0;
        const totalCount = report.finalSummary?.techniquesSimulated?.length || 0;
        const gaps = report.finalSummary?.detectionGaps || [];
        const summary = `SIMULATED ACTIVITY ONLY: This analysis uses the stored report for ${session.simulationId}. ${detectedCount} of ${totalCount} selected techniques produced a synthetic detection. ${gaps.length ? `Detection gaps: ${gaps.join(', ')}.` : 'No detection gaps were recorded.'} No real compromise or endpoint response is implied.`;
        const history = await AnalysisHistory.create({
            owner: req.userId,
            device: session.device?._id || session.device,
            devices: session.device ? [session.device._id || session.device] : [],
            analysisType: 'security-report',
            status: 'completed',
            eventsEligible: session.eventsGenerated,
            threatsCreated: session.detectionsGenerated,
            riskScore: session.detectionsGenerated
                ? Math.max(...(report.detectionAnalysis || []).map((item) => item.riskScore || 0))
                : 0,
            riskLevel: session.detectionsGenerated ? 'Medium' : 'Unavailable',
            summary,
            sourceEventIds: session.syntheticEventIds,
            report: {
                simulatedActivity: true,
                simulationId: session.simulationId,
                simulationReport: report,
                executiveSummary: summary,
                detectedCount,
                totalCount,
                detectionGaps: gaps
            },
            startedAt: new Date(),
            completedAt: new Date()
        });
        await emitAnalysisCompleted(req, history);
        return res.status(201).json({
            analysisId: String(history._id),
            simulatedActivity: true,
            simulationId: session.simulationId,
            summary,
            report: history.report
        });
    } catch (error) {
        console.error('[AI ANALYSIS] Simulation report analysis failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'security-report',
            summary: 'Simulation report analysis failed before a report could be completed.'
        });
        return res.status(500).json({ error: 'The simulation report could not be analyzed.' });
    }
});

router.post('/reports', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (body.deviceIds !== undefined && (!Array.isArray(body.deviceIds) || body.deviceIds.length > 50)) {
        return res.status(400).json({ error: 'deviceIds must contain at most 50 device IDs.' });
    }
    if (body.deviceIds?.some((id) => !validObjectId(id))) return res.status(400).json({ error: 'One or more device IDs are invalid.' });
    if (body.threatIds !== undefined && (!Array.isArray(body.threatIds) || body.threatIds.length > 100)) {
        return res.status(400).json({ error: 'threatIds must contain at most 100 threat IDs.' });
    }
    if (body.threatIds?.some((id) => !validObjectId(id))) return res.status(400).json({ error: 'One or more threat IDs are invalid.' });
    const dateRange = buildDateFilter(body.from, body.to, 'occurredAt');
    if (dateRange.error) return res.status(400).json({ error: dateRange.error });
    try {
        const deviceFilter = { owner: req.userId };
        if (body.deviceIds?.length) deviceFilter._id = { $in: body.deviceIds };
        const devices = await Device.find(deviceFilter).select('_id hostName osName status').lean();
        if (body.deviceIds?.length && devices.length !== new Set(body.deviceIds).size) {
            return res.status(404).json({ error: 'One or more devices were not found.' });
        }
        const threatFilter = { owner: req.userId };
        if (body.deviceIds?.length) threatFilter.device = { $in: devices.map((device) => device._id) };
        if (body.threatIds?.length) threatFilter._id = { $in: body.threatIds };
        if (body.category) {
            if (!ALLOWED_CATEGORIES.includes(body.category)) return res.status(400).json({ error: 'Invalid category.' });
            threatFilter.category = body.category;
        }
        const threatDateRange = buildDateFilter(body.from, body.to, 'detectedAt');
        if (threatDateRange.error) return res.status(400).json({ error: threatDateRange.error });
        Object.assign(threatFilter, threatDateRange.filter);
        const threats = await Threat.find(threatFilter).sort({ detectedAt: -1 }).limit(500).lean();
        if (body.threatIds?.length && threats.length !== new Set(body.threatIds).size) {
            return res.status(404).json({ error: 'One or more threats were not found in your workspace.' });
        }
        const reportDevices = body.threatIds?.length && !body.deviceIds?.length
            ? await Device.find({
                owner: req.userId,
                _id: { $in: [...new Set(threats.map((threat) => String(threat.device)))] }
            }).select('_id hostName osName status').lean()
            : devices;
        const eventFilter = { owner: req.userId, ...dateRange.filter };
        if (body.deviceIds?.length || body.threatIds?.length) {
            eventFilter.device = { $in: reportDevices.map((device) => device._id) };
        }
        const events = await SecurityEvent.find(eventFilter).sort({ occurredAt: -1 }).limit(5000).lean();
        const threatCountsByDevice = threats.reduce((counts, threat) => {
            if (['Resolved', 'False Positive'].includes(threat.status)) return counts;
            const key = String(threat.device);
            counts.set(key, (counts.get(key) || 0) + 1);
            return counts;
        }, new Map());
        const additionalDeviceThreats = [...threatCountsByDevice.values()]
            .reduce((total, count) => total + Math.max(0, count - 1), 0);
        const riskAssessment = threats.length || events.length
            ? calculateRiskAssessment({
                threat: threats.reduce((highest, threat) => (!highest || threat.riskScore > highest.riskScore ? threat : highest), null),
                events,
                behavior: events.filter((event) => event.payload?.anomalyDetected),
                deviceRiskPoints: Math.min(15, additionalDeviceThreats * 5),
                deviceRiskBasis: `${additionalDeviceThreats} additional threat record(s) across the same device(s); 5 points each, capped at 15.`
            })
            : emptyRiskAssessment();
        const report = summarizeReport({ threats, events, devices: reportDevices, riskAssessment });
        const history = await AnalysisHistory.create({
            owner: req.userId,
            devices: reportDevices.map((device) => device._id),
            analysisType: 'security-report',
            status: 'completed',
            eventsEligible: events.length,
            threatsCreated: 0,
            riskScore: riskAssessment.score,
            riskLevel: riskAssessment.level,
            summary: report.executiveSummary,
            sourceEventIds: events.map((event) => event.eventId),
            report,
            startedAt: new Date(),
            completedAt: new Date()
        });
        await emitAnalysisCompleted(req, history);
        return res.status(201).json({ reportId: String(history._id), report });
    } catch (error) {
        console.error('[AI ANALYSIS] Report generation failed:', error.message);
        await recordAnalysisFailure(req, {
            analysisType: 'security-report',
            summary: 'Security report generation failed before a report could be saved.'
        });
        return res.status(500).json({ error: 'The security report could not be generated.' });
    }
});

module.exports = router;
