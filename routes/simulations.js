const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const SecurityEvent = require('../models/SecurityEvent');
const MitreDetection = require('../models/MitreDetection');
const SimulationSession = require('../models/SimulationSession');
const Threat = require('../models/Threat');
const AnalysisHistory = require('../models/AnalysisHistory');
const SecurityLog = require('../models/SecurityLog');
const { requireUser } = require('../middleware/userAuth');
const { TECHNIQUES, detectMitreSimulationEvents } = require('../detection-engine/mitre');
const { recordSecurityLogSafely } = require('../services/securityLogs');

const router = express.Router();
router.use(requireUser);

const TECHNIQUE_BY_ID = new Map(TECHNIQUES.map((technique) => [technique.techniqueId, technique]));
const SCENARIOS = {
    T1082: {
        name: 'System Information Discovery',
        description: 'Generate synthetic system inventory discovery evidence.',
        techniqueIds: ['T1082']
    },
    T1033: {
        name: 'System Owner/User Discovery',
        description: 'Generate synthetic current-user discovery evidence.',
        techniqueIds: ['T1033']
    },
    'T1087.001': {
        name: 'Local Account Discovery',
        description: 'Generate synthetic local-account enumeration evidence.',
        techniqueIds: ['T1087.001']
    },
    T1018: {
        name: 'Remote System Discovery',
        description: 'Generate synthetic remote-system discovery evidence without any network request.',
        techniqueIds: ['T1018']
    },
    'T1053.005': {
        name: 'Scheduled Task Discovery',
        description: 'Generate synthetic scheduled-task audit evidence without creating or changing a task.',
        techniqueIds: ['T1053.005']
    },
    'T1547.001': {
        name: 'Run-Key Persistence Check',
        description: 'Generate synthetic Registry Run-key evidence without reading or changing the registry.',
        techniqueIds: ['T1547.001']
    },
    T1016: {
        name: 'Network Configuration Discovery',
        description: 'Generate synthetic network configuration discovery evidence.',
        techniqueIds: ['T1016']
    },
    T1057: {
        name: 'Process Discovery',
        description: 'Generate synthetic process inventory discovery evidence.',
        techniqueIds: ['T1057']
    },
    discovery_sweep: {
        name: 'Discovery Technique Sweep',
        description: 'Generate synthetic evidence for the six approved Discovery techniques.',
        techniqueIds: ['T1082', 'T1033', 'T1087.001', 'T1018', 'T1016', 'T1057']
    },
    persistence_check: {
        name: 'Persistence Safety Check',
        description: 'Generate synthetic scheduled-task and Registry Run-key evidence without changing persistence.',
        techniqueIds: ['T1053.005', 'T1547.001']
    },
    full_coverage: {
        name: 'Full ATT&CK Simulation',
        description: 'Generate synthetic evidence for all eight approved ATT&CK techniques.',
        techniqueIds: ['T1082', 'T1033', 'T1087.001', 'T1018', 'T1053.005', 'T1547.001', 'T1016', 'T1057']
    }
};

const ACTIVITY = {
    'T1082': 'Synthetic system information discovery process indicator.',
    'T1033': 'Synthetic current-user discovery process indicator.',
    'T1087.001': 'Synthetic local account enumeration process indicator.',
    'T1018': 'Synthetic remote-system discovery process indicator with no network request.',
    'T1053.005': 'Synthetic Windows scheduled-task audit record with no task created.',
    'T1547.001': 'Synthetic Registry Run-key audit record with no registry value changed.',
    'T1016': 'Synthetic network configuration discovery process indicator.',
    'T1057': 'Synthetic process inventory query indicator.'
};

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Simulation storage is temporarily unavailable.' });
    return false;
}

function isWindowsDevice(device) {
    return /windows/i.test(`${device.osName || ''} ${device.osVersion || ''} ${device.windowsEdition || ''}`);
}

function parseLimit(value, fallback = 50, maximum = 100) {
    if (value === undefined) return fallback;
    if (!/^[1-9]\d*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed <= maximum ? parsed : null;
}

function syntheticEvent(simulationId, device, techniqueId, occurredAt) {
    const base = {
        eventId: `sim-${simulationId}-${techniqueId}-${crypto.randomUUID()}`.slice(0, 128),
        device: device._id,
        deviceId: String(device._id),
        hostName: device.hostName,
        owner: device.owner,
        occurredAt: occurredAt,
        sourceKind: 'DEMO',
        severity: 'info'
    };
    if (['T1082', 'T1033', 'T1087.001', 'T1018', 'T1016', 'T1057'].includes(techniqueId)) {
        const indicators = {
            'T1082': 'systeminfo',
            'T1033': 'whoami',
            'T1087.001': 'get-localuser',
            'T1018': 'net-view',
            'T1016': 'ipconfig',
            'T1057': 'tasklist'
        };
        return {
            ...base,
            category: 'agent',
            eventType: 'mitre-synthetic-process',
            source: 'ZeroShield Synthetic Simulation',
            payload: {
                simulationId,
                synthetic: true,
                auditEventId: 4688,
                logName: 'Security',
                provider: 'Synthetic Security Audit',
                commandIndicator: indicators[techniqueId],
                processName: 'simulated-audit.exe'
            }
        };
    }
    if (techniqueId === 'T1053.005') {
        return {
            ...base,
            category: 'agent',
            eventType: 'mitre-synthetic-task',
            source: 'ZeroShield Synthetic Simulation',
            payload: {
                simulationId,
                synthetic: true,
                auditEventId: 4698,
                logName: 'Security',
                provider: 'Synthetic Security Audit',
                taskName: '\\Synthetic\\ZeroShield-Detection-Test',
                suspiciousLocation: false
            }
        };
    }
    return {
        ...base,
        category: 'agent',
        eventType: 'mitre-synthetic-run-key',
        source: 'ZeroShield Synthetic Simulation',
        payload: {
            simulationId,
            synthetic: true,
            auditEventId: 13,
            logName: 'Microsoft-Windows-Sysmon/Operational',
            provider: 'Synthetic Sysmon Audit',
            targetKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ZeroShield-Synthetic-Test',
            suspiciousLocation: false
        }
    };
}

function recommendedActions(techniqueId) {
    const actions = {
        'T1082': 'Review Windows system-enumeration process activity and authorized inventory tools.',
        'T1033': 'Review current-user discovery commands and validate who requested them.',
        'T1087.001': 'Review local account inventory activity and account-management audit logs.',
        'T1018': 'Review remote-system discovery activity and local network authorization.',
        'T1053.005': 'Review scheduled-task inventory, task creators, actions, and unexpected persistence.',
        'T1547.001': 'Review authorized Startup and Run/RunOnce configuration; verify startup value provenance.',
        'T1016': 'Review network configuration discovery commands and authorized administration activity.',
        'T1057': 'Review process inventory activity and correlate process IDs with account context.'
    };
    return actions[techniqueId];
}

function buildReport({ session, device, techniqueDetails, detections, threats }) {
    const detectedIds = new Set(detections.map((detection) => detection.techniqueId));
    const severityDistribution = { Informational: 0, Low: 0, Medium: 0, High: 0, Critical: 0 };
    detections.forEach((detection) => {
        severityDistribution[detection.severity] = (severityDistribution[detection.severity] || 0) + 1;
    });
    const detectedDetails = techniqueDetails.map((technique) => ({
        ...technique,
        actualDetection: detectedIds.has(technique.techniqueId),
        detectedAt: detections.find((detection) => detection.techniqueId === technique.techniqueId)?.occurredAt || null,
        eventTimestamp: session.report?.attackScenarioDetails?.find((item) => item.techniqueId === technique.techniqueId)?.eventTimestamp || null
    }));
    const detectionGaps = detectedDetails.filter((item) => !item.actualDetection).map((item) => item.techniqueId);
    const coverage = techniqueDetails.length ? `${detectedDetails.filter((item) => item.actualDetection).length}/${techniqueDetails.length}` : '0/0';
    return {
        simulationOverview: {
            simulationId: session.simulationId,
            simulationName: session.name,
            selectedDevice: device.hostName,
            deviceId: String(device._id),
            operatingSystem: `${device.osName || 'Unavailable'} ${device.osVersion || ''}`.trim(),
            startTime: session.startedAt,
            endTime: session.endedAt,
            durationMs: session.durationMs,
            simulationStatus: session.status,
            techniquesSimulated: techniqueDetails.length,
            eventsGenerated: session.eventsGenerated,
            detectionsGenerated: detections.length
        },
        attackScenarioDetails: detectedDetails,
        detectionAnalysis: detections.map((detection) => ({
            detectionId: String(detection._id),
            threatName: `SIMULATED: ${detection.techniqueName}`,
            techniqueId: detection.techniqueId,
            severity: detection.severity,
            riskScore: detection.riskScore,
            confidenceScore: detection.confidenceScore,
            detectionMethod: detection.detectionMethod,
            detectionRule: `MITRE-${detection.techniqueId}`,
            supportingSyntheticEvidence: detection.evidence,
            detectionExplanation: detection.explanation,
            detectionTimestamp: detection.occurredAt
        })),
        securityImpactAssessment: {
            syntheticScenarioOnly: true,
            actualCompromise: false,
            description: 'These records represent synthetic ATT&CK behavior, not observed activity or an actual compromise.',
            representedRisk: 'A real endpoint could expose system, identity, network, process, or persistence information if discovery or persistence behavior is unauthorized.',
            relevantControls: ['Windows audit logging', 'Sysmon where deployed', 'Local account governance', 'Scheduled-task review', 'Startup configuration review', 'Endpoint process monitoring'],
            detectionSucceeded: detections.length === techniqueDetails.length,
            detectionGaps
        },
        recommendedActions: [...new Set(techniqueDetails.map((item) => recommendedActions(item.techniqueId)))],
        finalSummary: {
            status: session.status,
            techniquesSimulated: techniqueDetails.map((item) => item.techniqueId),
            techniquesDetected: techniqueDetails.filter((item) => detectedIds.has(item.techniqueId)).map((item) => item.techniqueId),
            detectionCoverage: coverage,
            detectionGaps,
            overallAssessment: detectionGaps.length
                ? 'The simulation completed, but one or more selected techniques did not produce a synthetic detection.'
                : 'The simulation completed and every selected technique produced a synthetic detection.',
            recommendations: [...new Set(techniqueDetails.map((item) => recommendedActions(item.techniqueId)))]
        },
        severityDistribution
    };
}

router.get('/techniques', (_req, res) => {
    return res.json({
        techniques: TECHNIQUES.map((technique) => ({
            ...technique,
            description: ACTIVITY[technique.techniqueId],
            simulatedActivity: ACTIVITY[technique.techniqueId]
        })),
        scenarios: Object.entries(SCENARIOS).map(([id, scenario]) => ({ id, ...scenario }))
    });
});

router.post('/', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    if (body.confirm !== true) return res.status(400).json({ error: 'Simulation confirmation is required.' });
    if (!mongoose.isValidObjectId(body.deviceId)) return res.status(400).json({ error: 'A valid enrolled device is required.' });

    let selectedIds = [];
    if (Array.isArray(body.techniqueIds)) selectedIds = [...new Set(body.techniqueIds)];
    if (body.scenarioId) {
        if (!SCENARIOS[body.scenarioId]) return res.status(400).json({ error: 'Unknown simulation scenario.' });
        selectedIds = [...new Set([...selectedIds, ...SCENARIOS[body.scenarioId].techniqueIds])];
    }
    if (selectedIds.length < 1 || selectedIds.length > 8) {
        return res.status(400).json({ error: 'Select between one and eight techniques.' });
    }
    if (selectedIds.some((id) => !TECHNIQUE_BY_ID.has(id))) {
        return res.status(400).json({ error: 'One or more MITRE technique selections are invalid.' });
    }

    try {
        const device = await Device.findOne({ _id: body.deviceId, owner: req.userId, revokedAt: null })
            .select('_id owner hostName osName osVersion windowsEdition');
        if (!device) return res.status(404).json({ error: 'Active owned device not found.' });
        if (!isWindowsDevice(device)) return res.status(400).json({ error: 'Attack simulations require an enrolled Windows device.' });

        const startedAt = new Date();
        const simulationId = `sim-${crypto.randomUUID()}`;
        const scenario = body.scenarioId ? SCENARIOS[body.scenarioId] : null;
        const session = await SimulationSession.create({
            owner: req.userId,
            simulationId,
            name: scenario?.name || (body.name && typeof body.name === 'string' ? body.name.slice(0, 240) : 'MITRE ATT&CK Synthetic Simulation'),
            scenarioId: body.scenarioId || null,
            device: device._id,
            startedAt,
            status: 'running',
            progress: 10,
            isSimulation: true,
            selectedTechniques: selectedIds.map((techniqueId) => {
                const technique = TECHNIQUE_BY_ID.get(techniqueId);
                return {
                    techniqueId,
                    techniqueName: technique.techniqueName,
                    tactic: technique.tactic,
                    description: ACTIVITY[techniqueId],
                    simulatedActivity: ACTIVITY[techniqueId],
                    detected: false
                };
            })
        });

        req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:started', {
            simulationId,
            name: session.name,
            device: { _id: device._id, hostName: device.hostName },
            techniques: selectedIds,
            status: 'running',
            progress: 10
        });

        const syntheticEvents = [];
        for (let index = 0; index < selectedIds.length; index += 1) {
            const occurredAt = new Date(startedAt.getTime() + (index + 1) * 100);
            syntheticEvents.push(syntheticEvent(simulationId, device, selectedIds[index], occurredAt));
            session.progress = 10 + Math.round(((index + 1) / selectedIds.length) * 45);
            await session.save();
            req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:progress', {
                simulationId,
                progress: session.progress,
                eventsGenerated: syntheticEvents.length
            });
        }

        const storedEvents = [];
        for (const event of syntheticEvents) {
            try {
                const stored = await SecurityEvent.create(event);
                storedEvents.push(stored);
            } catch (error) {
                if (error.code !== 11000) throw error;
            }
        }
        session.syntheticEventIds = storedEvents.map((event) => event.eventId);
        session.eventsGenerated = storedEvents.length;
        session.progress = 70;
        await session.save();

        const detections = detectMitreSimulationEvents(storedEvents, device, simulationId);
        const storedDetections = [];
        const threatIds = [];
        for (const finding of detections) {
            const detection = await MitreDetection.create(finding);
            storedDetections.push(detection);
            const threat = await Threat.create({
                title: `SIMULATED: ${detection.techniqueName}`,
                category: 'BEHAVIOR',
                severity: detection.severity,
                riskScore: detection.riskScore,
                evidenceQuality: 'high',
                threatClass: 'Suspicious activity',
                owner: req.userId,
                device: device._id,
                status: 'New',
                explanation: `Synthetic simulation detection for ${detection.techniqueName}. No real compromise occurred.`,
                evidence: detection.evidence,
                matchedRules: [`MITRE-${detection.techniqueId}`],
                relatedEventIds: [detection.eventId],
                recommendations: [detection.recommendedAction],
                sourceKind: 'DEMO',
                detectedAt: detection.occurredAt
            });
            threatIds.push(threat._id);
            req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:detection', {
                simulationId,
                techniqueId: detection.techniqueId,
                techniqueName: detection.techniqueName,
                detectionId: String(detection._id),
                threatId: String(threat._id),
                severity: detection.severity,
                riskScore: detection.riskScore,
                eventOrigin: 'SIMULATED_EVENT'
            });
            req.app.get('io')?.to(`user:${req.userId}`).emit('threat:detected', threat.toObject());
        }

        const techniqueDetails = session.selectedTechniques.map((item) => ({
            techniqueId: item.techniqueId,
            techniqueName: item.techniqueName,
            tactic: item.tactic,
            description: item.description,
            simulatedActivity: item.simulatedActivity,
            eventTimestamp: syntheticEvents.find((event) =>
                (event.payload.commandIndicator && TECHNIQUE_BY_ID.get(item.techniqueId)) &&
                (event.payload.commandIndicator === {
                    'T1082': 'systeminfo',
                    'T1033': 'whoami',
                    'T1087.001': 'get-localuser',
                    'T1018': 'net-view',
                    'T1016': 'ipconfig',
                    'T1057': 'tasklist'
                }[item.techniqueId])
            )?.occurredAt || syntheticEvents.find((event) =>
                item.techniqueId === 'T1053.005' && event.eventType === 'mitre-synthetic-task'
            )?.occurredAt || syntheticEvents.find((event) =>
                item.techniqueId === 'T1547.001' && event.eventType === 'mitre-synthetic-run-key'
            )?.occurredAt || null,
            targetDevice: device.hostName,
            expectedDetection: true,
            actualDetection: storedDetections.some((detection) => detection.techniqueId === item.techniqueId)
        }));

        for (const item of session.selectedTechniques) {
            const detection = storedDetections.find((finding) => finding.techniqueId === item.techniqueId);
            item.detected = Boolean(detection);
            item.detectionId = detection?._id || null;
            item.eventId = syntheticEvents.find((event) => {
                if (detection && event.eventType === 'mitre-synthetic-process') {
                    return item.techniqueId === ({
                        systeminfo: 'T1082',
                        whoami: 'T1033',
                        'get-localuser': 'T1087.001',
                        'net-view': 'T1018',
                        ipconfig: 'T1016',
                        tasklist: 'T1057'
                    })[event.payload.commandIndicator];
                }
                return item.techniqueId === 'T1053.005' && event.eventType === 'mitre-synthetic-task' ||
                    item.techniqueId === 'T1547.001' && event.eventType === 'mitre-synthetic-run-key';
            })?.eventId || null;
            item.detectedAt = detection?.occurredAt || null;
        }

        const endedAt = new Date();
        session.detectionIds = storedDetections.map((detection) => detection._id);
        session.threatIds = threatIds;
        session.detectionsGenerated = storedDetections.length;
        session.status = storedDetections.length === selectedIds.length ? 'completed' : 'failed';
        session.endedAt = endedAt;
        session.durationMs = Math.max(0, endedAt.getTime() - startedAt.getTime());
        session.progress = 100;

        const report = buildReport({ session, device, techniqueDetails, detections: storedDetections, threats: threatIds });
        session.report = report;
        session.severityDistribution = report.severityDistribution;
        await session.save();

        await recordSecurityLogSafely({
            owner: req.userId,
            sourceType: 'simulation',
            sourceId: simulationId,
            category: 'system',
            severity: 'informational',
            eventType: 'simulation.completed',
            source: 'Attack Simulation (SIMULATED)',
            description: `Synthetic ATT&CK simulation ${simulationId} completed with ${storedDetections.length} of ${selectedIds.length} detections.`,
            occurredAt: endedAt,
            device: device._id,
            detectionMethod: 'Synthetic detection pipeline',
            responseStatus: 'not_executed',
            sourceKind: 'DEMO',
            details: { simulationId, techniques: selectedIds, synthetic: true }
        }, req.app.get('io'), 'Simulation');

        req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:completed', {
            simulationId,
            status: session.status,
            progress: 100,
            eventsGenerated: session.eventsGenerated,
            detectionsGenerated: session.detectionsGenerated,
            report
        });
        return res.status(201).json(session);
    } catch (error) {
        console.error('[SIMULATION] Simulation failed:', error.message);
        return res.status(500).json({ error: 'The synthetic simulation could not be completed.' });
    }
});

router.get('/history', async (req, res) => {
    if (!databaseReady(res)) return;
    const limit = parseLimit(req.query.limit);
    if (limit === null) return res.status(400).json({ error: 'Invalid limit.' });
    try {
        const items = await SimulationSession.find({ owner: req.userId })
            .populate('device', 'hostName osName osVersion')
            .sort({ startedAt: -1 })
            .limit(limit)
            .lean();
        return res.json({ items, limit });
    } catch (error) {
        console.error('[SIMULATION] History retrieval failed:', error.message);
        return res.status(500).json({ error: 'Simulation history could not be loaded.' });
    }
});

router.get('/:simulationId', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const session = await SimulationSession.findOne({
            owner: req.userId,
            simulationId: req.params.simulationId
        }).populate('device', 'hostName osName osVersion status lastHeartbeat');
        if (!session) return res.status(404).json({ error: 'Simulation not found.' });
        return res.json(session);
    } catch (error) {
        console.error('[SIMULATION] Report retrieval failed:', error.message);
        return res.status(500).json({ error: 'Simulation report could not be loaded.' });
    }
});

router.post('/:simulationId/stop', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const session = await SimulationSession.findOne({
            owner: req.userId,
            simulationId: req.params.simulationId,
            status: 'running'
        });
        if (!session) return res.status(404).json({ error: 'Running simulation not found.' });
        const endedAt = new Date();
        session.status = 'stopped';
        session.endedAt = endedAt;
        session.durationMs = Math.max(0, endedAt.getTime() - session.startedAt.getTime());
        await session.save();
        req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:stopped', {
            simulationId: session.simulationId,
            status: 'stopped',
            progress: session.progress
        });
        return res.json(session);
    } catch (error) {
        console.error('[SIMULATION] Stop failed:', error.message);
        return res.status(500).json({ error: 'Simulation could not be stopped.' });
    }
});

router.delete('/:simulationId', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const session = await SimulationSession.findOne({
            owner: req.userId,
            simulationId: req.params.simulationId
        });
        if (!session) return res.status(404).json({ error: 'Simulation not found.' });

        await Promise.all([
            MitreDetection.deleteMany({ owner: req.userId, _id: { $in: session.detectionIds }, eventOrigin: 'SIMULATED_EVENT' }),
            Threat.deleteMany({ owner: req.userId, _id: { $in: session.threatIds }, sourceKind: 'DEMO' }),
            SecurityEvent.deleteMany({ owner: req.userId, device: session.device, eventId: { $in: session.syntheticEventIds }, sourceKind: 'DEMO' }),
            AnalysisHistory.deleteMany({
                owner: req.userId,
                'report.simulationId': session.simulationId
            }),
            SecurityLog.deleteMany({
                owner: req.userId,
                sourceType: 'simulation',
                sourceId: session.simulationId,
                sourceKind: 'DEMO'
            })
        ]);
        await SimulationSession.deleteOne({ _id: session._id, owner: req.userId });
        req.app.get('io')?.to(`user:${req.userId}`).emit('simulation:deleted', { simulationId: session.simulationId });
        return res.status(204).end();
    } catch (error) {
        console.error('[SIMULATION] History deletion failed:', error.message);
        return res.status(500).json({ error: 'Simulation history could not be deleted.' });
    }
});

module.exports = router;
