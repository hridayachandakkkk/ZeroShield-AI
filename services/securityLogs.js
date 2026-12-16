const mongoose = require('mongoose');
const AnalysisHistory = require('../models/AnalysisHistory');
const DeviceSecurityEvent = require('../models/DeviceSecurityEvent');
const SecurityEvent = require('../models/SecurityEvent');
const SecurityLog = require('../models/SecurityLog');
const Threat = require('../models/Threat');

const backfillByOwner = new Map();

function normalizeSeverity(value) {
    const severity = String(value || '').toLowerCase();
    if (severity === 'critical') return 'critical';
    if (severity === 'high') return 'high';
    if (severity === 'medium' || severity === 'warning') return 'medium';
    if (severity === 'low') return 'low';
    return 'informational';
}

function publishSecurityLog(io, owner, log) {
    if (!io || !owner || !log) return;
    io.to(`user:${owner}`).emit('security-log:new', log);
}

async function recordSecurityLog(log, io) {
    const record = {
        ...log,
        eventId: log.eventId || new mongoose.Types.ObjectId().toString(),
        occurredAt: log.occurredAt || new Date()
    };

    try {
        const created = await SecurityLog.create(record);
        await created.populate('device', 'hostName osName');
        const value = created.toObject();
        publishSecurityLog(io, String(record.owner), value);
        return value;
    } catch (error) {
        if (error.code === 11000) return null;
        throw error;
    }
}

async function recordSecurityLogSafely(log, io, context) {
    try {
        return await recordSecurityLog(log, io);
    } catch (error) {
        console.error(`[SECURITY LOG] ${context} could not be recorded:`, error.message);
        return null;
    }
}

function fromEndpointEvent(event) {
    return {
        owner: event.owner,
        sourceType: 'endpoint_event',
        sourceId: String(event._id),
        category: 'endpoint',
        severity: normalizeSeverity(event.severity),
        eventType: event.eventType,
        source: event.source,
        description: `${event.eventType} reported by ${event.source}.`,
        occurredAt: event.occurredAt,
        device: event.device,
        sourceIP: event.payload?.sourceIP || event.payload?.remoteAddress || null,
        detectionMethod: 'Endpoint telemetry',
        sourceKind: event.sourceKind || 'LIVE',
        details: event.payload || {}
    };
}

function fromDeviceEvent(event) {
    return {
        owner: event.owner,
        sourceType: 'device_event',
        sourceId: String(event._id),
        category: 'endpoint',
        severity: normalizeSeverity(event.severity),
        eventType: event.eventType,
        source: event.source,
        description: event.message,
        occurredAt: event.occurredAt,
        device: event.device,
        detectionMethod: event.category,
        sourceKind: event.sourceKind || 'LIVE',
        details: {
            status: event.status,
            category: event.category,
            sourceDetails: event.details || {}
        }
    };
}

function fromThreat(threat) {
    return {
        owner: threat.owner,
        sourceType: 'threat',
        sourceId: String(threat._id),
        category: 'threat',
        severity: normalizeSeverity(threat.severity),
        eventType: 'threat.detected',
        source: 'Threat Detection',
        description: threat.explanation || threat.title,
        occurredAt: threat.detectedAt,
        device: threat.device,
        detectionMethod: (threat.matchedRules || []).join(', ') || 'Hybrid detection engine',
        riskScore: threat.riskScore,
        relatedIncidentId: String(threat._id),
        sourceKind: threat.sourceKind || 'LIVE',
        details: {
            title: threat.title,
            category: threat.category,
            evidenceQuality: threat.evidenceQuality,
            evidence: threat.evidence,
            status: threat.status
        }
    };
}

function fromAnalysis(analysis) {
    return {
        owner: analysis.owner,
        sourceType: 'analysis',
        sourceId: String(analysis._id),
        category: 'ai_analysis',
        severity: normalizeSeverity(analysis.riskLevel),
        eventType: `analysis.${analysis.analysisType}`,
        source: 'AI Analysis',
        description: analysis.summary,
        occurredAt: analysis.completedAt || analysis.startedAt,
        device: analysis.device,
        detectionMethod: analysis.analysisType,
        riskScore: analysis.riskScore,
        relatedIncidentId: analysis.threat ? String(analysis.threat) : null,
        sourceKind: 'LIVE',
        details: {
            status: analysis.status,
            mlStatus: analysis.mlStatus,
            eventsEligible: analysis.eventsEligible,
            threatsCreated: analysis.threatsCreated
        }
    };
}

function backfillOperations(records) {
    return records.map((record) => ({
        updateOne: {
            filter: {
                owner: record.owner,
                sourceType: record.sourceType,
                sourceId: record.sourceId
            },
            update: {
                $setOnInsert: {
                    ...record,
                    eventId: new mongoose.Types.ObjectId().toString()
                }
            },
            upsert: true
        }
    }));
}

async function backfillCursor(cursor, mapRecord) {
    let operations = [];
    for await (const document of cursor) {
        operations.push(...backfillOperations([mapRecord(document)]));
        if (operations.length >= 500) {
            await SecurityLog.bulkWrite(operations, { ordered: false });
            operations = [];
        }
    }
    if (operations.length) await SecurityLog.bulkWrite(operations, { ordered: false });
}

async function backfillOwnerLogs(owner) {
    await backfillCursor(
        SecurityEvent.find({ owner }).sort({ occurredAt: -1 }).cursor({ batchSize: 500 }),
        fromEndpointEvent
    );
    await backfillCursor(
        DeviceSecurityEvent.find({ owner }).sort({ occurredAt: -1 }).cursor({ batchSize: 500 }),
        fromDeviceEvent
    );
    await backfillCursor(
        Threat.find({ owner }).sort({ detectedAt: -1 }).cursor({ batchSize: 500 }),
        fromThreat
    );
    await backfillCursor(
        AnalysisHistory.find({ owner }).sort({ startedAt: -1 }).cursor({ batchSize: 500 }),
        fromAnalysis
    );
}

function ensureOwnerLogsBackfilled(owner) {
    const key = String(owner);
    if (backfillByOwner.has(key)) return backfillByOwner.get(key);
    const pending = backfillOwnerLogs(owner).catch((error) => {
        backfillByOwner.delete(key);
        throw error;
    });
    backfillByOwner.set(key, pending);
    return pending;
}

module.exports = {
    ensureOwnerLogsBackfilled,
    fromAnalysis,
    fromDeviceEvent,
    fromEndpointEvent,
    fromThreat,
    normalizeSeverity,
    publishSecurityLog,
    recordSecurityLog,
    recordSecurityLogSafely
};
