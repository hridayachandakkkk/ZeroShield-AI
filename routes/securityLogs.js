const net = require('net');
const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const SecurityLog = require('../models/SecurityLog');
const { requireUser } = require('../middleware/userAuth');
const { ensureOwnerLogsBackfilled, recordSecurityLog } = require('../services/securityLogs');

const router = express.Router();
const CATEGORIES = ['api', 'auth', 'system', 'threat', 'endpoint', 'ai_analysis', 'response'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];
router.use(requireUser);

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Security log storage is temporarily unavailable.' });
    return false;
}

function parseBoundedInteger(value, fallback, maximum) {
    if (value === undefined) return fallback;
    if (!/^[1-9]\d*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed <= maximum ? parsed : null;
}

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildFilter(query, owner) {
    const filter = { owner };
    if (query.category !== undefined) {
        if (typeof query.category !== 'string' || !CATEGORIES.includes(query.category)) {
            return { error: 'Invalid log category.' };
        }
        filter.category = query.category;
    }
    if (query.severity !== undefined) {
        if (typeof query.severity !== 'string' || !SEVERITIES.includes(query.severity)) {
            return { error: 'Invalid log severity.' };
        }
        filter.severity = query.severity;
    }
    if (query.from !== undefined || query.to !== undefined) {
        const range = {};
        if (query.from !== undefined) {
            if (typeof query.from !== 'string' || Number.isNaN(Date.parse(query.from))) {
                return { error: 'Invalid start date.' };
            }
            range.$gte = new Date(query.from);
        }
        if (query.to !== undefined) {
            if (typeof query.to !== 'string' || Number.isNaN(Date.parse(query.to))) {
                return { error: 'Invalid end date.' };
            }
            range.$lte = new Date(query.to);
        }
        if (range.$gte && range.$lte && range.$gte > range.$lte) {
            return { error: 'Start date must be before end date.' };
        }
        filter.occurredAt = range;
    }
    if (query.search !== undefined) {
        if (typeof query.search !== 'string' || query.search.length > 200) {
            return { error: 'Search text must be 200 characters or fewer.' };
        }
        const search = query.search.trim();
        if (search) {
            const expression = new RegExp(escapeRegex(search), 'i');
            filter.$or = [
                { eventId: expression },
                { eventType: expression },
                { source: expression },
                { sourceIP: expression },
                { description: expression }
            ];
        }
    }
    return { filter };
}

function validateQuery(query, owner, exportMode = false) {
    const built = buildFilter(query, owner);
    if (built.error) return built;
    const page = parseBoundedInteger(query.page, 1, 100000);
    const limit = parseBoundedInteger(query.limit, exportMode ? 10000 : 50, exportMode ? 10000 : 100);
    if (page === null || limit === null) return { error: 'Invalid page or page size.' };
    return { filter: built.filter, page, limit };
}

function sendValidationError(res, error) {
    return res.status(400).json({ error });
}

router.get('/export', async (req, res) => {
    const query = validateQuery(req.query, req.userId, true);
    if (query.error) return sendValidationError(res, query.error);
    if (!databaseReady(res)) return;
    try {
        await ensureOwnerLogsBackfilled(req.userId);
        const [items, total] = await Promise.all([
            SecurityLog.find(query.filter).sort({ occurredAt: -1 }).limit(query.limit).populate('device', 'hostName osName').lean(),
            SecurityLog.countDocuments(query.filter)
        ]);
        return res.json({ items, total, truncated: total > items.length });
    } catch (error) {
        console.error('[SECURITY LOGS] Export retrieval failed:', error.message);
        return res.status(500).json({ error: 'Security logs could not be exported.' });
    }
});

router.post('/response-actions', async (req, res) => {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return sendValidationError(res, 'A response action is required.');
    }
    if (!['isolate-service', 'block-ip'].includes(body.action)) {
        return sendValidationError(res, 'Unsupported response action.');
    }
    if (typeof body.target !== 'string' || !body.target.trim() || body.target.length > 160) {
        return sendValidationError(res, 'A valid response target is required.');
    }
    if (body.action === 'block-ip' && net.isIP(body.target.trim()) === 0) {
        return sendValidationError(res, 'The target must be a valid IP address.');
    }
    if (!databaseReady(res)) return;

    try {
        const target = body.target.trim();
        const actionName = body.action === 'block-ip' ? 'IP block' : 'service isolation';
        const log = await recordSecurityLog({
            owner: req.userId,
            sourceType: 'response_demo',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'response',
            severity: 'informational',
            eventType: 'response.action.requested',
            source: 'Response Engine (DEMO)',
            description: `DEMO: ${actionName} was requested for ${target}; no endpoint or network change was performed.`,
            occurredAt: new Date(),
            sourceIP: null,
            detectionMethod: 'Operator initiated demo control',
            responseStatus: 'not_executed',
            sourceKind: 'DEMO',
            details: { action: body.action, target, executed: false }
        }, req.app.get('io'));
        if (!log) return res.status(409).json({ error: 'Response action audit record already exists.' });
        return res.status(201).json(log);
    } catch (error) {
        console.error('[SECURITY LOGS] Response audit write failed:', error.message);
        return res.status(500).json({ error: 'Response action could not be audited.' });
    }
});

router.post('/simulation-events', async (req, res) => {
    const body = req.body;
    const eventTypes = ['attack_started', 'rate_sample', 'detection', 'response', 'attack_ended'];
    const scenarios = ['injection', 'ddos', 'bruteforce'];
    if (
        !body ||
        typeof body !== 'object' ||
        Array.isArray(body) ||
        typeof body.simId !== 'string' ||
        !/^sim-[A-Za-z0-9-]{1,100}$/.test(body.simId) ||
        !scenarios.includes(body.scenario) ||
        !eventTypes.includes(body.type) ||
        !Number.isSafeInteger(body.ts) ||
        body.ts <= 0 ||
        Number.isNaN(new Date(body.ts).getTime()) ||
        typeof body.message !== 'string' ||
        body.message.trim().length === 0 ||
        body.message.length > 1000 ||
        (body.action !== undefined && (typeof body.action !== 'string' || body.action.length > 120)) ||
        (body.rps !== undefined && (!Number.isFinite(body.rps) || body.rps < 0))
    ) {
        return sendValidationError(res, 'Simulation event is invalid.');
    }
    if (!databaseReady(res)) return;

    try {
        const sourceId = `simulation-${crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex')}`;
        const isResponse = body.type === 'response';
        const log = await recordSecurityLog({
            owner: req.userId,
            sourceType: 'simulation',
            sourceId,
            category: 'system',
            severity: 'informational',
            eventType: `simulation.${body.type}`,
            source: 'Attack Simulation (DEMO)',
            description: `DEMO simulation event: ${body.message.trim()}`,
            occurredAt: new Date(body.ts),
            detectionMethod: 'Controlled local simulation',
            responseStatus: isResponse ? 'not_executed' : 'not_applicable',
            sourceKind: 'DEMO',
            details: {
                simId: body.simId,
                scenario: body.scenario,
                type: body.type,
                action: body.action || null,
                rps: body.rps ?? null
            }
        }, req.app.get('io'));
        if (!log) return res.status(200).json({ duplicate: true });
        return res.status(201).json(log);
    } catch (error) {
        console.error('[SECURITY LOGS] Simulation event write failed:', error.message);
        return res.status(500).json({ error: 'Simulation event could not be recorded.' });
    }
});

router.get('/', async (req, res) => {
    const query = validateQuery(req.query, req.userId);
    if (query.error) return sendValidationError(res, query.error);
    if (!databaseReady(res)) return;
    try {
        await ensureOwnerLogsBackfilled(req.userId);
        const [items, total] = await Promise.all([
            SecurityLog.find(query.filter)
                .sort({ occurredAt: -1 })
                .skip((query.page - 1) * query.limit)
                .limit(query.limit)
                .populate('device', 'hostName osName')
                .lean(),
            SecurityLog.countDocuments(query.filter)
        ]);
        return res.json({ items, page: query.page, limit: query.limit, total });
    } catch (error) {
        console.error('[SECURITY LOGS] Retrieval failed:', error.message);
        return res.status(500).json({ error: 'Security logs could not be loaded.' });
    }
});

module.exports = router;
