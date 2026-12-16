const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const {
    SIMULATION_EVIDENCE,
    TECHNIQUES,
    detectMitreEvents
} = require('../detection-engine/mitre');

const OWNER = new mongoose.Types.ObjectId();
const DEVICE = { _id: new mongoose.Types.ObjectId(), owner: OWNER };

function auditEvent(eventId, eventType, auditEventId, extra = {}) {
    return {
        eventId,
        owner: OWNER,
        device: DEVICE._id,
        category: 'agent',
        eventType,
        source: 'Windows Audit Log',
        sourceKind: 'LIVE',
        occurredAt: new Date(),
        payload: {
            auditEventId,
            logName: eventType === 'windows-registry-audit'
                ? 'Microsoft-Windows-Sysmon/Operational'
                : 'Security',
            recordId: eventId,
            ...extra
        }
    };
}

test('all eight approved ATT&CK identifiers map to their official names and tactics', () => {
    assert.deepEqual(TECHNIQUES.map((item) => item.techniqueId), [
        'T1082', 'T1033', 'T1087.001', 'T1018', 'T1053.005', 'T1547.001', 'T1016', 'T1057'
    ]);
    assert.deepEqual(TECHNIQUES.map((item) => item.techniqueName), [
        'System Information Discovery',
        'System Owner/User Discovery',
        'Account Discovery: Local Account',
        'Remote System Discovery',
        'Scheduled Task/Job: Scheduled Task',
        'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder',
        'System Network Configuration Discovery',
        'Process Discovery'
    ]);
    assert.equal(TECHNIQUES.filter((item) => item.tactic === 'Persistence').length, 2);
    assert.equal(TECHNIQUES.filter((item) => item.tactic === 'Discovery').length, 6);
});

test('authenticated Windows audit evidence maps to all eight real techniques with transparent evidence', () => {
    const processIndicators = ['systeminfo', 'whoami', 'get-localuser', 'net-view', 'ipconfig', 'tasklist'];
    const processEvents = processIndicators.map((indicator, index) =>
        auditEvent(`process-${index}`, 'windows-process-audit', 4688, {
            commandIndicators: [indicator],
            processName: 'audit.exe'
        })
    );
    const events = [
        ...processEvents,
        auditEvent('task-1', 'windows-task-audit', 4698, { taskName: '\\Vendor\\Updater' }),
        auditEvent('registry-1', 'windows-registry-audit', 13, {
            logName: 'Microsoft-Windows-Sysmon/Operational',
            targetKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater'
        })
    ];
    const findings = detectMitreEvents(events, DEVICE);
    assert.equal(findings.length, 8);
    assert.deepEqual(new Set(findings.map((item) => item.techniqueId)), new Set(TECHNIQUES.map((item) => item.techniqueId)));
    assert.ok(findings.every((item) => item.eventOrigin === 'REAL_EVENT' && item.isSimulated === false));
    assert.ok(findings.every((item) => item.owner.equals(OWNER) && item.device.equals(DEVICE._id)));
    assert.ok(findings.every((item) => item.evidence.length > 0 && item.riskScore >= 0 && item.riskScore <= 100));
    assert.ok(findings.every((item) => item.confidenceScore >= 0 && item.confidenceScore <= 100));
    assert.ok(findings.every((item) => item.recommendedAction && item.explanation));
});

test('routine single discovery operations stay low severity and repeated indicators gain context', () => {
    const single = auditEvent('single', 'windows-process-audit', 4688, { commandIndicators: ['whoami'] });
    const [normal] = detectMitreEvents([single], DEVICE);
    assert.equal(normal.techniqueId, 'T1033');
    assert.equal(normal.severity, 'Low');

    const repeatedEvents = [1, 2, 3].map((index) =>
        auditEvent(`repeated-${index}`, 'windows-process-audit', 4688, { commandIndicators: ['whoami'] })
    );
    const [repeated] = detectMitreEvents(repeatedEvents, DEVICE);
    assert.equal(repeated.severity, 'Medium');
    assert.match(repeated.explanation, /not proof of malicious intent/);
});

test('demo events, inventory snapshots, foreign sources, and unrelated registry writes are not real detections', () => {
    const simulated = auditEvent('demo', 'windows-process-audit', 4688, { commandIndicators: ['whoami'] });
    simulated.sourceKind = 'DEMO';
    const inventory = {
        ...auditEvent('inventory', 'mitre-inventory-snapshot', 0),
        payload: { inventory: { readOnly: true } }
    };
    const wrongSource = auditEvent('forged', 'windows-process-audit', 4688, { commandIndicators: ['whoami'] });
    wrongSource.source = 'Endpoint Agent';
    const unrelatedRegistry = auditEvent('registry-other', 'windows-registry-audit', 13, {
        logName: 'Microsoft-Windows-Sysmon/Operational',
        targetKey: 'HKCU\\Software\\Vendor\\Preferences\\Theme'
    });
    assert.deepEqual(detectMitreEvents([simulated, inventory, wrongSource, unrelatedRegistry], DEVICE), []);
});

test('safe simulation templates are synthetic and exist for every approved technique', () => {
    assert.deepEqual(Object.keys(SIMULATION_EVIDENCE).sort(), TECHNIQUES.map((item) => item.techniqueId).sort());
    assert.match(SIMULATION_EVIDENCE['T1053.005'].summary, /no task was created or changed/);
    assert.match(SIMULATION_EVIDENCE['T1547.001'].summary, /no registry value was read or changed/);
    assert.match(SIMULATION_EVIDENCE.T1018.summary, /no network request was made/);
});
