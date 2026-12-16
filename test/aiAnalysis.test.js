const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const AnalysisHistory = require('../models/AnalysisHistory');
const analysisRoutes = require('../routes/analysis');
const {
    buildDeterministicIncidentReport,
    calculateRiskAssessment,
    correlateTimeline,
    deterministicAssistantAnswer,
    generateIncidentInvestigation,
    runIncidentInvestigation,
    validateIncidentInvestigation,
    summarizeReport
} = require('../services/aiAnalysis');

function fixtureEvent({
    eventId,
    device = 'device-a',
    category = 'process',
    occurredAt = '2026-12-10T10:00:00Z',
    payload = {}
}) {
    return {
        eventId,
        device,
        category,
        eventType: `${category}-observed`,
        source: 'test-fixture',
        sourceKind: 'DEMO',
        severity: 'info',
        occurredAt: new Date(occurredAt),
        payload
    };
}

test('investigation risk assessment is documented, bounded, and does not infer compromise', () => {
    const assessment = calculateRiskAssessment({
        threat: { riskScore: 70, evidenceQuality: 'medium' },
        events: [{ category: 'process' }, { category: 'network' }],
        behavior: [{ anomalyDetected: true }]
    });
    assert.equal(assessment.score, 83);
    assert.equal(assessment.level, 'High');
    assert.match(assessment.methodology, /not a probability or confirmation/);
    assert.equal(assessment.factors.length, 5);
});

test('event correlation distinguishes metadata matches from time-only possibilities', () => {
    const events = [
        fixtureEvent({ eventId: 'proc-1', payload: { processId: 55 } }),
        fixtureEvent({ eventId: 'net-1', category: 'network', occurredAt: '2026-12-10T10:03:00Z', payload: { processId: 55 } }),
        fixtureEvent({ eventId: 'login-1', category: 'login', occurredAt: '2026-12-10T10:06:00Z' }),
        fixtureEvent({ eventId: 'other-device', device: 'device-b', occurredAt: '2026-12-10T10:06:00Z', payload: { processId: 55 } })
    ];
    const timeline = correlateTimeline(events);
    assert.equal(timeline.find((item) => item.eventId === 'net-1').relationship, 'confirmed');
    assert.equal(timeline.find((item) => item.eventId === 'login-1').relationship, 'possible');
    assert.equal(timeline.find((item) => item.eventId === 'other-device').relationship, 'unrelated');
});

test('assistant and report templates explicitly report missing evidence without fabricating findings', () => {
    const answer = deterministicAssistantAnswer({
        question: 'Explain this device risk',
        threats: [],
        events: []
    });
    assert.match(answer, /could not find matching authorized/);

    const report = summarizeReport({
        threats: [],
        events: [fixtureEvent({
            eventId: 'live-network-event',
            category: 'network',
            payload: { connectionCount: 3, destination: '192.0.2.10', bytesSent: 1200 }
        })],
        devices: [],
        riskAssessment: { level: 'Low', score: 0 },
        createdAt: new Date('2026-12-10T00:00:00Z')
    });
    assert.match(report.executiveSummary, /Reviewed 0 detected threat record\(s\) and 1 security event\(s\)/);
    assert.equal(report.supportingEvidence.length, 1);
    assert.equal(report.supportingEvidence[0].observedFields.destination, '192.0.2.10');
    assert.equal(report.historicalTrends.eventCount, 1);
});

test('structured incident analysis uses real evidence and explicitly marks unavailable fields', () => {
    const threat = {
        title: 'Suspicious process origin',
        category: 'PROCESS',
        severity: 'High',
        riskScore: 70,
        evidenceQuality: 'medium',
        threatClass: 'Potential threat',
        sourceKind: 'LIVE',
        matchedRules: ['PROC-001'],
        relatedEventIds: ['process-1'],
        evidence: [{ eventId: 'process-1', description: 'Process "sample.exe" was observed.' }],
        explanation: 'A temporary executable was observed.',
        status: 'New'
    };
    const report = buildDeterministicIncidentReport({
        threat,
        device: { _id: '507f1f77bcf86cd799439011', deviceId: '507f1f77bcf86cd799439011', hostName: 'LAB-PC' },
        events: [fixtureEvent({
            eventId: 'process-1',
            payload: { processName: 'sample.exe', processId: 1234, executablePath: 'C:\\Temp\\sample.exe' }
        })],
        behavioral: { status: 'not_ready', items: [] },
        riskAssessment: { level: 'High', score: 70 },
        threatIntelMatches: []
    });
    assert.match(report.executiveSummary, /LAB-PC/);
    assert.equal(report.confirmedFacts.length > 0, true);
    assert.equal(report.suspiciousObservations.some((item) => item.includes('Not available') || item.includes('process=sample.exe')), true);
    assert.ok(report.falsePositiveConsiderations.length);
    assert.equal(validateIncidentInvestigation(report).valid, true);
});

test('ML anomaly fallback is not treated as confirmed malware', () => {
    const report = buildDeterministicIncidentReport({
        threat: {
            title: 'Extreme resource deviation',
            category: 'BEHAVIOR',
            severity: 'Medium',
            riskScore: 40,
            evidenceQuality: 'low',
            threatClass: 'Suspicious activity',
            matchedRules: ['BEH-001'],
            relatedEventIds: ['behavior-1'],
            evidence: [],
            status: 'New'
        },
        device: { deviceId: 'device-a', hostName: 'LAB-PC' },
        events: [fixtureEvent({ eventId: 'behavior-1', category: 'behaviour', payload: { anomalyDetected: true } })],
        behavioral: { status: 'ready', items: [{ eventId: 'behavior-1', anomalyDetected: true }] },
        riskAssessment: { level: 'Medium', score: 40 }
    });
    assert.match(report.executiveSummary, /not confirmation of compromise/);
    assert.ok(report.possibleExplanations.some((item) => /ML anomaly is not proof/.test(item)));
});

test('valid AI provider JSON is accepted and malformed output falls back', async (t) => {
    const originalUrl = process.env.LLM_API_URL;
    const originalKey = process.env.LLM_API_KEY;
    const originalModel = process.env.LLM_MODEL;
    t.after(() => {
        process.env.LLM_API_URL = originalUrl;
        process.env.LLM_API_KEY = originalKey;
        process.env.LLM_MODEL = originalModel;
    });
    process.env.LLM_API_URL = 'https://llm.example.test/v1/chat/completions';
    process.env.LLM_API_KEY = 'test-only';
    process.env.LLM_MODEL = 'test-model';
    const fallback = buildDeterministicIncidentReport({
        threat: { title: 'Test incident', category: 'NETWORK', severity: 'High', riskScore: 65, evidenceQuality: 'medium', matchedRules: ['NET-001'], relatedEventIds: [], evidence: [], status: 'New' },
        device: { deviceId: 'device-a', hostName: 'LAB-PC' },
        events: [],
        behavioral: { status: 'not_ready', items: [] },
        riskAssessment: { level: 'High', score: 65 }
    });
    const valid = {
        executiveSummary: 'A network rule matched stored evidence.',
        incidentClassification: 'Potential network activity incident',
        severityAssessment: { severity: 'High', rationale: 'The stored rule and score support High priority.' },
        confidence: { level: 'Medium', score: 55 },
        whatHappened: 'The endpoint reported an unexpected destination.',
        confirmedFacts: ['The stored event exists.'],
        suspiciousObservations: ['The destination was unexpected.'],
        possibleExplanations: ['The destination may be legitimate.'],
        evidenceSupportingConclusion: ['Matched rule NET-001.'],
        potentialImpact: 'Potential data exposure, not confirmed.',
        recommendedInvestigationSteps: ['Review the destination and process context.'],
        recommendedContainmentActions: ['Require owner approval before containment.'],
        falsePositiveConsiderations: ['The destination may be approved infrastructure.']
    };
    const accepted = await generateIncidentInvestigation({
        context: {},
        fallbackReport: fallback,
        fetchImpl: async () => ({
            ok: true,
            status: 200,
            json: async () => ({ choices: [{ message: { content: JSON.stringify(valid) } }] })
        })
    });
    assert.equal(accepted.providerStatus, 'completed');
    assert.equal(accepted.report.executiveSummary, valid.executiveSummary);

    const malformed = await generateIncidentInvestigation({
        context: {},
        fallbackReport: fallback,
        fetchImpl: async () => ({
            ok: true,
            status: 200,
            json: async () => ({ choices: [{ message: { content: '{"executiveSummary":"missing required fields"}' } }] })
        })
    });
    assert.equal(malformed.providerStatus, 'invalid_response');
    assert.equal(malformed.report.executiveSummary, fallback.executiveSummary);
});

test('AI provider unavailable, timeout, and rate-limit responses fall back safely', async (t) => {
    const originalUrl = process.env.LLM_API_URL;
    const originalKey = process.env.LLM_API_KEY;
    const originalModel = process.env.LLM_MODEL;
    t.after(() => {
        process.env.LLM_API_URL = originalUrl;
        process.env.LLM_API_KEY = originalKey;
        process.env.LLM_MODEL = originalModel;
    });
    process.env.LLM_API_URL = 'https://llm.example.test/v1/chat/completions';
    process.env.LLM_API_KEY = 'test-only';
    process.env.LLM_MODEL = 'test-model';
    const fallback = buildDeterministicIncidentReport({
        threat: { title: 'Test', category: 'BEHAVIOR', severity: 'High', riskScore: 65, evidenceQuality: 'low', matchedRules: [], relatedEventIds: [], evidence: [], status: 'New' },
        device: { deviceId: 'device-a', hostName: 'LAB-PC' },
        events: [],
        behavioral: { status: 'not_ready', items: [] },
        riskAssessment: { level: 'High', score: 65 }
    });

    const unavailable = await generateIncidentInvestigation({ context: {}, fallbackReport: fallback, fetchImpl: async () => ({ ok: false, status: 503 }) });
    assert.equal(unavailable.providerStatus, 'unavailable');
    assert.equal(unavailable.report.executiveSummary, fallback.executiveSummary);

    const limited = await generateIncidentInvestigation({ context: {}, fallbackReport: fallback, fetchImpl: async () => ({ ok: false, status: 429 }) });
    assert.equal(limited.providerStatus, 'rate_limited');

    const timedOut = await generateIncidentInvestigation({
        context: {},
        fallbackReport: fallback,
        timeoutMs: 1000,
        fetchImpl: async () => { throw new DOMException('aborted', 'AbortError'); }
    });
    assert.equal(timedOut.providerStatus, 'timeout');
});

test('automatic investigation is deduplicated by cooldown and manual reruns can bypass it', async (t) => {
    const originalFindOne = AnalysisHistory.findOne;
    const originalCreate = AnalysisHistory.create;
    t.after(() => {
        AnalysisHistory.findOne = originalFindOne;
        AnalysisHistory.create = originalCreate;
    });
    const recent = new Date();
    AnalysisHistory.findOne = () => ({
        sort: () => ({ lean: async () => ({ startedAt: recent }) })
    });
    AnalysisHistory.create = async (value) => ({
        _id: new mongoose.Types.ObjectId(),
        ...value,
        save: async function save() { return this; }
    });
    process.env.AI_INVESTIGATION_COOLDOWN_SECONDS = '900';
    const threat = {
        _id: new mongoose.Types.ObjectId(),
        owner: new mongoose.Types.ObjectId(),
        device: new mongoose.Types.ObjectId(),
        title: 'Repeated authentication failures',
        category: 'LOGIN',
        severity: 'High',
        riskScore: 65,
        evidenceQuality: 'medium',
        threatClass: 'Potential threat',
        sourceKind: 'LIVE',
        matchedRules: ['LOGIN-001'],
        relatedEventIds: [],
        evidence: []
    };
    const automatic = await runIncidentInvestigation({
        owner: threat.owner,
        threat,
        device: { _id: threat.device, hostName: 'LAB-PC' },
        events: [],
        force: false,
        riskAssessment: { level: 'High', score: 65 }
    });
    assert.equal(automatic.skipped, true);
    assert.match(automatic.reason, /cooldown/i);

    const manual = await runIncidentInvestigation({
        owner: threat.owner,
        threat,
        device: { _id: threat.device, hostName: 'LAB-PC' },
        events: [],
        force: true,
        riskAssessment: { level: 'High', score: 65 }
    });
    assert.equal(manual.skipped, false);
    assert.equal(manual.analysis.analysisType, 'threat-investigation');
});

test('analysis history schema accepts report and evidence references for MongoDB persistence', async () => {
    const history = new AnalysisHistory({
        owner: new mongoose.Types.ObjectId(),
        devices: [new mongoose.Types.ObjectId()],
        analysisType: 'security-report',
        status: 'completed',
        riskScore: 0,
        riskLevel: 'Low',
        summary: 'Stored report fixture',
        sourceEventIds: ['event-fixture'],
        report: {
            executiveSummary: 'Evidence-backed fixture report',
            supportingEvidence: []
        }
    });
    await history.validate();
    assert.equal(history.toObject().analysisType, 'security-report');
    assert.equal(history.toObject().report.executiveSummary, 'Evidence-backed fixture report');
});

test('analysis APIs require authentication and report unavailable storage explicitly', async (t) => {
    const app = express();
    app.use(express.json());
    app.use('/api/analysis', analysisRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const endpoint = `http://127.0.0.1:${server.address().port}/api/analysis/overview`;
    const unauthenticated = await fetch(endpoint);
    assert.equal(unauthenticated.status, 401);

    const token = jwt.sign({ id: '507f1f77bcf86cd799439011' }, JWT_SECRET, { expiresIn: '1m' });
    const authenticated = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(authenticated.status, 503);
    assert.match((await authenticated.json()).error, /storage/);
});
