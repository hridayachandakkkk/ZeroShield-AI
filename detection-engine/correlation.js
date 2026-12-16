function correlateEvents(events) {
    const groups = new Map();
    for (const event of events) {
        const payload = event.payload || {};
        const processIdentity = payload.processId
            ? `process:${payload.processId}`
            : payload.processName
                ? `process-name:${String(payload.processName).toLowerCase()}`
                : 'general';
        const deviceId = String(event.device);
        const occurred = new Date(event.occurredAt).getTime();
        const minuteBucket = Number.isFinite(occurred) ? Math.floor(occurred / (15 * 60 * 1000)) : 0;
        const key = `${deviceId}:${processIdentity}:${minuteBucket}`;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(event);
    }
    return [...groups.values()].filter((group) => group.length > 0);
}

module.exports = { correlateEvents };
