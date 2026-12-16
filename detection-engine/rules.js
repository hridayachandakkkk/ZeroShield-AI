const RULES = [
    {
        ruleId: 'PROC-001',
        name: 'Suspicious process origin',
        category: 'PROCESS',
        severity: 'High',
        conditions: { eventCategory: 'process', fields: ['processPathInTemp', 'suspiciousSigner'] },
        description: 'A process from a temporary location or with an absent/invalid signer may be executing without normal provenance.',
        match(event) {
            const p = event.payload || {};
            return p.processPathInTemp === true || p.suspiciousSigner === true;
        }
    },
    {
        ruleId: 'NET-001',
        name: 'Repeated external connections',
        category: 'NETWORK',
        severity: 'Medium',
        conditions: { eventCategory: 'network', fields: ['connectionCount', 'unexpectedDestination'] },
        description: 'A device made an unusually repeated connection or contacted an unexpected destination.',
        match(event) {
            const p = event.payload || {};
            return (Number(p.connectionCount) >= 20) || p.unexpectedDestination === true;
        }
    },
    {
        ruleId: 'LOGIN-001',
        name: 'Repeated authentication failures',
        category: 'LOGIN',
        severity: 'High',
        conditions: { eventCategory: 'login', fields: ['failureCount', 'timeWindowMinutes'] },
        description: 'At least five authentication failures occurred within a ten-minute interval.',
        match(event) {
            const p = event.payload || {};
            return Number(p.failureCount) >= 5 && Number(p.timeWindowMinutes || 10) <= 10;
        }
    },
    {
        ruleId: 'FILE-001',
        name: 'Protected file mass change',
        category: 'FILE',
        severity: 'High',
        conditions: { eventCategory: 'file', fields: ['changeCount', 'protectedDirectory'] },
        description: 'Multiple file changes occurred in an administrator-selected protected directory.',
        match(event) {
            const p = event.payload || {};
            return p.protectedDirectory === true && Number(p.changeCount) >= 10;
        }
    },
    {
        ruleId: 'MAL-001',
        name: 'Known malicious hash match',
        category: 'MALWARE',
        severity: 'Critical',
        conditions: { eventCategory: 'malware', fields: ['knownMaliciousHash'] },
        description: 'A monitored file hash matched a configured malicious indicator.',
        match(event) {
            const p = event.payload || {};
            return p.knownMaliciousHash === true;
        }
    },
    {
        ruleId: 'MAL-002',
        name: 'Windows Defender detection',
        category: 'MALWARE',
        severity: 'High',
        conditions: { eventCategory: 'malware', fields: ['indicatorCount'] },
        description: 'Windows Defender reported one or more threat detections on the endpoint.',
        match(event) {
            const p = event.payload || {};
            return event.category === 'malware' &&
                event.eventType === 'windows-defender-detection' &&
                Number(p.indicatorCount) > 0;
        }
    },
    {
        ruleId: 'BEH-001',
        name: 'Extreme resource deviation',
        category: 'BEHAVIOR',
        severity: 'Medium',
        conditions: { eventCategory: 'behaviour', fields: ['anomalyScore', 'deviation'] },
        description: 'Recorded resource or activity behaviour deviated materially from this device baseline.',
        match(event) {
            const p = event.payload || {};
            return p.anomalyDetected === true && Number(p.evidenceStrength || 0) >= 0.75;
        }
    },
    {
        ruleId: 'SEC-001',
        name: 'Endpoint protection control disabled',
        category: 'BEHAVIOR',
        severity: 'Medium',
        conditions: { eventCategory: 'behaviour', fields: ['securityControlDisabled', 'securityControl'] },
        description: 'A reported Windows Defender or Firewall protection control is disabled.',
        match(event) {
            const p = event.payload || {};
            return p.securityControlDisabled === true &&
                ['Windows Defender real-time protection', 'Windows Firewall'].includes(p.securityControl);
        }
    }
];

module.exports = { RULES };
