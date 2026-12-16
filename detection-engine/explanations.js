const CATEGORY_NAMES = {
    PROCESS: 'process threat',
    NETWORK: 'network threat',
    LOGIN: 'authentication anomaly',
    FILE: 'protected-file integrity',
    MALWARE: 'malware indicator',
    BEHAVIOR: 'behavioural anomaly'
};

function deterministicExplanation({ title, category, matchedRules, evidence, deviceName }) {
    const ruleText = matchedRules.length
        ? `Matched rules: ${matchedRules.map((rule) => `${rule.ruleId} (${rule.name})`).join(', ')}.`
        : 'No detection rule matched.';
    const evidenceText = evidence.length
        ? evidence.map((item) => item.description).join(' ')
        : 'No structured supporting evidence was available.';
    return `${title} on ${deviceName || 'the monitored device'} was identified as ${CATEGORY_NAMES[category] || 'suspicious activity'}. ${ruleText} ${evidenceText}`;
}

async function explainThreat(details) {
    return deterministicExplanation(details);
}

module.exports = { explainThreat, deterministicExplanation };
