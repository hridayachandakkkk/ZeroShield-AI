const test = require('node:test');
const assert = require('node:assert/strict');

test('dashboard endpoint chart values use actual samples and preserve unavailable metrics', async () => {
    const { getEndpointMetricSeries } = await import('../frontend/src/lib/endpointDashboardMetrics.js');
    const series = getEndpointMetricSeries([
        {
            hostName: 'workstation',
            latestTelemetry: { cpuPercent: 0, memoryUsagePercent: null, diskUsagePercent: 41.5 }
        },
        {
            hostName: 'not-yet-seen',
            latestTelemetry: { cpuPercent: null, memoryUsagePercent: null, diskUsagePercent: null }
        }
    ]);

    assert.deepEqual(series, [{
        name: 'workstation',
        cpu: 0,
        memory: null,
        disk: 41.5
    }]);
});

test('response dashboard derives online status from heartbeat freshness and preserves unavailable values', async () => {
    const {
        DEFAULT_HEARTBEAT_TIMEOUT_MS,
        getAvailableTelemetryValue,
        isEndpointOnline
    } = await import('../frontend/src/lib/responseEngineDashboard.js');
    const now = Date.parse('2026-12-15T12:00:00.000Z');
    assert.equal(isEndpointOnline({
        status: 'offline',
        lastHeartbeat: new Date(now - 1000).toISOString(),
        heartbeatTimeoutMs: DEFAULT_HEARTBEAT_TIMEOUT_MS
    }, now), true);
    assert.equal(isEndpointOnline({
        status: 'online',
        lastHeartbeat: new Date(now - DEFAULT_HEARTBEAT_TIMEOUT_MS).toISOString()
    }, now), false);
    assert.equal(isEndpointOnline({ status: 'online', lastHeartbeat: null }, now), false);
    assert.equal(getAvailableTelemetryValue(null, '%'), 'Unavailable');
    assert.equal(getAvailableTelemetryValue(0, '%'), '0.0%');
});

test('response dashboard excludes prototype controls and generated telemetry', async () => {
    const { readFile } = await import('node:fs/promises');
    const path = require('node:path');
    const source = await readFile(path.join(process.cwd(), 'frontend', 'src', 'pages', 'ResponseEngine.tsx'), 'utf8');
    assert.doesNotMatch(source, /Math\.random|initialServices|blockedIps|Simulate IP block|Simulate isolation/);
    assert.match(source, /No endpoints are enrolled/);
});
