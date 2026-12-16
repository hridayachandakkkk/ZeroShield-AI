const SEVERITY_POINTS = { Low: 15, Medium: 35, High: 55, Critical: 75 };

function severityFromScore(score) {
    if (score >= 85) return 'Critical';
    if (score >= 65) return 'High';
    if (score >= 40) return 'Medium';
    return 'Low';
}

function calculateRisk({ matchedRules, mlAnomaly, evidenceCount, correlatedCount, sourceKind }) {
    let score = 0;
    for (const rule of matchedRules) score += SEVERITY_POINTS[rule.severity] || 0;
    if (mlAnomaly) score += 12;
    score += Math.min(15, evidenceCount * 3);
    score += Math.min(10, correlatedCount * 2);
    if (sourceKind === 'DEMO') score = Math.min(score, 75);
    return Math.max(0, Math.min(100, score));
}

function evidenceQuality(evidenceCount, matchedRuleCount) {
    if (evidenceCount >= 4 && matchedRuleCount >= 1) return 'high';
    if (evidenceCount >= 2 || matchedRuleCount >= 1) return 'medium';
    return 'low';
}

module.exports = { calculateRisk, evidenceQuality, severityFromScore };
