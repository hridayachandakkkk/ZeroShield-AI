const TECHNIQUES = [
    {
        techniqueId: 'T1082',
        techniqueName: 'System Information Discovery',
        tactic: 'Discovery',
        eventCategory: 'system',
        coverage: 'Process-creation audit events; read-only system inventory is collected separately.'
    },
    {
        techniqueId: 'T1033',
        techniqueName: 'System Owner/User Discovery',
        tactic: 'Discovery',
        eventCategory: 'identity',
        coverage: 'Process-creation audit events; owner identity inventory is collected separately.'
    },
    {
        techniqueId: 'T1087.001',
        techniqueName: 'Account Discovery: Local Account',
        tactic: 'Discovery',
        eventCategory: 'identity',
        coverage: 'Process-creation audit events; local account inventory is collected separately.'
    },
    {
        techniqueId: 'T1018',
        techniqueName: 'Remote System Discovery',
        tactic: 'Discovery',
        eventCategory: 'network',
        coverage: 'Process-creation audit events only; no remote discovery is initiated by the agent.'
    },
    {
        techniqueId: 'T1053.005',
        techniqueName: 'Scheduled Task/Job: Scheduled Task',
        tactic: 'Persistence',
        eventCategory: 'persistence',
        coverage: 'Windows Security event IDs 4698/4702 when task auditing is available.'
    },
    {
        techniqueId: 'T1547.001',
        techniqueName: 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder',
        tactic: 'Persistence',
        eventCategory: 'persistence',
        coverage: 'Sysmon registry events 12-14 when Sysmon is installed and configured.'
    },
    {
        techniqueId: 'T1016',
        techniqueName: 'System Network Configuration Discovery',
        tactic: 'Discovery',
        eventCategory: 'network',
        coverage: 'Process-creation audit events; local interface metadata is collected separately.'
    },
    {
        techniqueId: 'T1057',
        techniqueName: 'Process Discovery',
        tactic: 'Discovery',
        eventCategory: 'process',
        coverage: 'Process-creation audit events; read-only process inventory is collected separately.'
    }
];

const TECHNIQUES_BY_ID = new Map(TECHNIQUES.map((item) => [item.techniqueId, item]));

const COMMAND_INDICATORS = {
    'systeminfo': 'T1082',
    'get-computerinfo': 'T1082',
    'cim-os': 'T1082',
    'whoami': 'T1033',
    'query-user': 'T1033',
    'get-localuser': 'T1087.001',
    'net-user-local': 'T1087.001',
    'wmic-useraccount': 'T1087.001',
    'net-view': 'T1018',
    'nltest-dclist': 'T1018',
    'ipconfig': 'T1016',
    'get-netipconfiguration': 'T1016',
    'route-print': 'T1016',
    'tasklist': 'T1057',
    'get-process': 'T1057',
    'wmic-process': 'T1057'
};

const SIMULATION_EVIDENCE = {
    'T1082': { indicator: 'system-information-query', summary: 'Synthetic process-audit evidence for a system information query.' },
    'T1033': { indicator: 'current-user-query', summary: 'Synthetic process-audit evidence for a current-user query.' },
    'T1087.001': { indicator: 'local-account-enumeration', summary: 'Synthetic process-audit evidence for local account enumeration.' },
    'T1018': { indicator: 'remote-system-query', summary: 'Synthetic process-audit evidence for a remote-system discovery indicator; no network request was made.' },
    'T1053.005': { indicator: 'scheduled-task-audit', summary: 'Synthetic Windows task-audit evidence; no task was created or changed.' },
    'T1547.001': { indicator: 'registry-runkey-audit', summary: 'Synthetic registry-audit evidence; no registry value was read or changed.' },
    'T1016': { indicator: 'network-configuration-query', summary: 'Synthetic process-audit evidence for a network configuration query.' },
    'T1057': { indicator: 'process-enumeration-query', summary: 'Synthetic process-audit evidence for process enumeration.' }
};

function detectMitreSimulationEvents(events, device, simulationId) {
    return (Array.isArray(events) ? events : []).flatMap((event) => {
        const payload = event.payload || {};
        let techniqueId = null;
        let indicator = null;
        if (event.eventType === 'mitre-synthetic-process') {
            indicator = payload.commandIndicator;
            techniqueId = COMMAND_INDICATORS[indicator] || null;
        } else if (event.eventType === 'mitre-synthetic-task') {
            techniqueId = 'T1053.005';
        } else if (event.eventType === 'mitre-synthetic-run-key') {
            techniqueId = 'T1547.001';
        }
        if (!techniqueId) return [];
        const technique = TECHNIQUES_BY_ID.get(techniqueId);
        const persistence = technique.tactic === 'Persistence';
        const severity = persistence ? 'Medium' : 'Low';
        const riskScore = persistence ? 45 : 25;
        return [{
            owner: device.owner,
            device: device._id,
            techniqueId,
            techniqueName: technique.techniqueName,
            tactic: technique.tactic,
            eventCategory: technique.eventCategory,
            detectionMethod: `Synthetic ATT&CK detection pipeline (${simulationId})`,
            occurredAt: new Date(event.occurredAt),
            eventId: String(event.eventId),
            eventOrigin: 'SIMULATED_EVENT',
            isSimulated: true,
            detectionStatus: 'Simulated',
            investigationStatus: 'Not applicable',
            severity,
            riskScore,
            confidenceScore: 100,
            evidence: [{
                synthetic: true,
                simulationId,
                sourceEventId: String(event.eventId),
                eventType: event.eventType,
                indicator: indicator || payload.indicator || null,
                taskName: payload.taskName || null,
                targetKey: payload.targetKey || null,
                summary: SIMULATION_EVIDENCE[techniqueId].summary
            }],
            explanation: `The synthetic detection pipeline matched ${technique.techniqueName}. ${SIMULATION_EVIDENCE[techniqueId].summary}`,
            recommendedAction: `Review the defensive controls relevant to ${technique.techniqueName}; no endpoint response was executed.`,
            dedupeKey: `simulation:${simulationId}:${device._id}:${techniqueId}:${event.eventId}`
        }];
    });
}

function evidenceFor(event, indicator) {
    const payload = event.payload || {};
    return {
        sourceEventId: String(event.eventId),
        source: event.source,
        eventType: event.eventType,
        auditEventId: payload.auditEventId ?? null,
        provider: payload.provider || null,
        recordId: payload.recordId || null,
        commandIndicator: indicator || null,
        processName: payload.processName || null,
        taskName: payload.taskName || null,
        targetKey: payload.targetKey || null,
        suspiciousLocation: payload.suspiciousLocation === true
    };
}

function severityFor(techniqueId, payload, repeated = false) {
    if (techniqueId === 'T1053.005') {
        return payload.suspiciousLocation === true ? { severity: 'High', riskScore: 70, confidenceScore: 85 } :
            { severity: 'Low', riskScore: 25, confidenceScore: 80 };
    }
    if (techniqueId === 'T1547.001') {
        return payload.suspiciousLocation === true ? { severity: 'High', riskScore: 75, confidenceScore: 90 } :
            { severity: 'Low', riskScore: 30, confidenceScore: 85 };
    }
    if (repeated) return { severity: 'Medium', riskScore: 45, confidenceScore: 85 };
    return { severity: 'Low', riskScore: 20, confidenceScore: 75 };
}

function createFinding(event, device, techniqueId, indicator, detectionMethod, repeated = false) {
    const technique = TECHNIQUES_BY_ID.get(techniqueId);
    if (!technique) return null;
    const payload = event.payload || {};
    const assessment = severityFor(techniqueId, payload, repeated);
    const suspiciousContext = assessment.severity === 'High';
    const explanation = techniqueId === 'T1053.005'
        ? `A scheduled task ${payload.auditEventId === 4702 ? 'was updated' : 'was created'} in Windows Security audit evidence. Scheduled tasks can be legitimate; review the task name and creator context.`
        : techniqueId === 'T1547.001'
            ? `A registry Run/RunOnce key change was reported by Sysmon. Startup changes can be legitimate; review the value and initiating process.`
            : `Windows process-creation audit evidence matched the ${technique.techniqueName} indicator "${indicator}". This is a behavior observation, not proof of malicious intent.`;

    return {
        owner: device.owner,
        device: device._id,
        techniqueId,
        techniqueName: technique.techniqueName,
        tactic: technique.tactic,
        eventCategory: technique.eventCategory,
        detectionMethod,
        occurredAt: new Date(event.occurredAt),
        eventId: String(event.eventId),
        eventOrigin: 'REAL_EVENT',
        isSimulated: false,
        detectionStatus: 'Detected',
        investigationStatus: 'New',
        severity: assessment.severity,
        riskScore: assessment.riskScore,
        confidenceScore: assessment.confidenceScore,
        evidence: [evidenceFor(event, indicator)],
        explanation,
        recommendedAction: suspiciousContext
            ? 'Review the task or startup value, verify its owner and executable provenance, and investigate related endpoint events.'
            : 'Verify whether this activity is expected for the user and device; correlate with nearby endpoint events before escalation.',
        dedupeKey: `real:${device._id}:${event.eventId}:${techniqueId}`
    };
}

function detectMitreEvents(events, device) {
    const candidates = [];
    for (const event of events) {
        if (event.sourceKind === 'DEMO' || event.category !== 'agent' || event.source !== 'Windows Audit Log') continue;
        const payload = event.payload || {};
        if (event.eventType === 'windows-process-audit' &&
            [4688, 1].includes(payload.auditEventId) &&
            (payload.logName === 'Security' || payload.logName === 'Microsoft-Windows-Sysmon/Operational') &&
            Array.isArray(payload.commandIndicators)) {
            for (const indicator of new Set(payload.commandIndicators)) {
                const techniqueId = COMMAND_INDICATORS[indicator];
                if (techniqueId) candidates.push({ event, techniqueId, indicator, method: 'Windows process-creation audit (Security 4688 or Sysmon 1)' });
            }
        } else if (event.eventType === 'windows-task-audit' &&
            payload.logName === 'Security' &&
            [4698, 4702].includes(payload.auditEventId)) {
            candidates.push({ event, techniqueId: 'T1053.005', indicator: null, method: 'Windows Security scheduled-task audit' });
        } else if (event.eventType === 'windows-registry-audit' &&
            payload.logName === 'Microsoft-Windows-Sysmon/Operational' &&
            [12, 13, 14].includes(payload.auditEventId) &&
            typeof payload.targetKey === 'string' &&
            /\\(?:Run|RunOnce)(?:\\|$)/i.test(payload.targetKey)) {
            candidates.push({ event, techniqueId: 'T1547.001', indicator: null, method: 'Sysmon registry audit (events 12-14)' });
        }
    }
    const counts = new Map();
    for (const candidate of candidates) {
        counts.set(candidate.techniqueId, (counts.get(candidate.techniqueId) || 0) + 1);
    }
    return candidates
        .map((candidate) => createFinding(
            candidate.event,
            device,
            candidate.techniqueId,
            candidate.indicator,
            candidate.method,
            counts.get(candidate.techniqueId) >= 3
        ))
        .filter(Boolean);
}

module.exports = {
    COMMAND_INDICATORS,
    SIMULATION_EVIDENCE,
    TECHNIQUES,
    TECHNIQUES_BY_ID,
    detectMitreEvents,
    detectMitreSimulationEvents
};
