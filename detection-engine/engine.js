const { RULES } = require('./rules');
const { correlateEvents } = require('./correlation');
const { calculateRisk, evidenceQuality, severityFromScore } = require('./scoring');
const { explainThreat } = require('./explanations');

function evidenceForEvent(event) {
    const p = event.payload || {};
    const descriptions = [];
    if (p.processName) descriptions.push(`Process "${p.processName}" was observed${p.processId ? ` (PID ${p.processId})` : ''}.`);
    if (p.processPathInTemp === true) descriptions.push('The process executable was located in a temporary directory.');
    if (p.destination) descriptions.push(`Destination "${p.destination}" was observed.`);
    if (p.remoteAddress && typeof p.remoteAddress === 'object') {
        const remote = `${p.remoteAddress.ip || 'unknown'}${p.remoteAddress.port ? `:${p.remoteAddress.port}` : ''}`;
        descriptions.push(`Remote network address "${remote}" was observed.`);
    }
    if (p.connectionCount) descriptions.push(`${p.connectionCount} connections were reported.`);
    if (p.indicatorCount) descriptions.push(`Windows Defender reported ${p.indicatorCount} threat indicator(s).`);
    if (p.failureCount) descriptions.push(`${p.failureCount} authentication failures were reported.`);
    if (p.changeCount) descriptions.push(`${p.changeCount} protected-file changes were reported.`);
    if (p.hash) descriptions.push(`Observed file hash: ${p.hash}.`);
    if (p.changeCount) descriptions.push(`${p.changeCount} file changes were observed${p.windowSeconds ? ` within ${p.windowSeconds} seconds` : ''}.`);
    if (p.securityControlDisabled === true && p.securityControl) {
        descriptions.push(`${p.securityControl} was reported disabled.`);
    }
    if (p.anomalyDetected === true) descriptions.push('The event was classified as anomalous relative to this device behavior baseline.');
    if (p.cpuPercent !== undefined) descriptions.push(`CPU utilization was ${p.cpuPercent} percent.`);
    if (p.memoryUsagePercent !== undefined) descriptions.push(`Memory utilization was ${p.memoryUsagePercent} percent.`);
    if (p.unknownEvidence) descriptions.push(String(p.unknownEvidence).slice(0, 300));
    return descriptions.map((description) => ({ eventId: String(event.eventId), description }));
}

async function analyzeEvents(events, devicesById) {
    const threats = [];
    const correlatedGroups = correlateEvents(events);

    for (const group of correlatedGroups) {
        const matchedRules = [];
        const evidence = [];
        const relatedEventIds = [];
        let mlAnomaly = false;

        for (const event of group) {
            relatedEventIds.push(String(event.eventId));
            evidence.push(...evidenceForEvent(event));
            if (event.payload && event.payload.anomalyDetected === true) mlAnomaly = true;
            for (const rule of RULES) {
                if (!matchedRules.some((item) => item.ruleId === rule.ruleId) && rule.match(event)) {
                    matchedRules.push(rule);
                }
            }
        }
        if (matchedRules.length === 0) continue;

        const sample = group[0];
        const deviceId = String(sample.device);
        const deviceName = devicesById?.get(deviceId)?.hostName || 'Monitored device';
        const sourceKind = group.some((event) => event.sourceKind === 'DEMO') ? 'DEMO' : 'LIVE';
        const riskScore = calculateRisk({
            matchedRules,
            mlAnomaly,
            evidenceCount: evidence.length,
            correlatedCount: group.length,
            sourceKind
        });
        const category = matchedRules[0].category;
        const severity = matchedRules.some((rule) => rule.severity === 'Critical')
            ? 'Critical'
            : matchedRules.some((rule) => rule.severity === 'High')
                ? 'High'
                : severityFromScore(riskScore);
        const title = matchedRules.map((rule) => rule.name).join(' + ');
        const explanation = await explainThreat({
            title,
            category,
            matchedRules,
            evidence,
            deviceName,
            sourceKind
        });

        threats.push({
            title,
            category,
            severity,
            riskScore,
            evidenceQuality: evidenceQuality(evidence.length, matchedRules.length),
            threatClass: matchedRules.some((rule) => rule.ruleId === 'MAL-001')
                ? 'Suspicious activity'
                : 'Potential threat',
            owner: sample.owner,
            device: sample.device,
            status: 'New',
            explanation,
            evidence,
            matchedRules: matchedRules.map((rule) => rule.ruleId),
            relatedEventIds: [...new Set(relatedEventIds)],
            recommendations: [
                'Review the affected device timeline and the evidence event IDs manually.',
                'Verify process, signer, network destination, login, or file-hash context using approved endpoint tools.',
                'Escalate for incident investigation if activity remains unexplained.',
                'No endpoint action was automatically taken.'
            ],
            sourceKind,
            detectedAt: new Date(Math.max(...group.map((event) => new Date(event.occurredAt).getTime())))
        });
    }
    return threats;
}

module.exports = { analyzeEvents, evidenceForEvent, RULES };
