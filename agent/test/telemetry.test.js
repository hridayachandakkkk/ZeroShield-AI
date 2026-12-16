const test = require('node:test');
const assert = require('node:assert/strict');
const {
    calculateCpuPercent,
    calculateProcessCpuPercent,
    collectNetworkInterfaces
} = require('../lib/telemetry');
const { normalizeApiUrl } = require('../lib/api');

test('computes aggregate CPU utilization from sampled counter deltas', () => {
    assert.equal(
        calculateCpuPercent(
            { user: 50, idle: 50 },
            { user: 90, idle: 60 }
        ),
        80
    );
    assert.throws(() => calculateCpuPercent({ idle: 5 }, { idle: 5 }), /could not be sampled/);
});

test('network collection retains adapter status even when a disconnected interface has no IP address', () => {
    const os = require('node:os');
    const original = os.networkInterfaces;
    os.networkInterfaces = () => ({
        Ethernet: [{ address: '192.168.1.20', family: 4, internal: false }]
    });
    try {
        assert.deepEqual(collectNetworkInterfaces([
            { name: 'Ethernet', status: 'Up' },
            { name: 'Wi-Fi', status: 'Disconnected' }
        ]), [
            {
                name: 'Ethernet',
                status: 'up',
                addresses: [{ address: '192.168.1.20', family: 'IPv4', internal: false }]
            },
            { name: 'Wi-Fi', status: 'down', addresses: [] }
        ]);
    } finally {
        os.networkInterfaces = original;
    }
});

test('agent network interface export excludes unrelated adapter data', () => {
    const original = require('node:os').networkInterfaces;
    require('node:os').networkInterfaces = () => ({
        Ethernet: [{
            address: '192.168.1.20',
            family: 4,
            internal: false,
            mac: '00:00:00:00:00:00'
        }]
    });
    try {
        assert.deepEqual(collectNetworkInterfaces(), [{
            name: 'Ethernet',
            status: 'unknown',
            addresses: [{ address: '192.168.1.20', family: 'IPv4', internal: false }]
        }]);
    } finally {
        require('node:os').networkInterfaces = original;
    }
});

test('process CPU is unavailable without a comparable prior sample and bounded when sampled', () => {
    const previous = { cpuSeconds: 2, startedAt: '2026-01-01T00:00:00.000Z' };
    const current = { cpuSeconds: 3, startedAt: previous.startedAt };
    assert.equal(calculateProcessCpuPercent(null, current, 30000, 4), null);
    assert.equal(calculateProcessCpuPercent(previous, current, 30000, 4), 0.8);
    assert.equal(calculateProcessCpuPercent(previous, {
        ...current,
        startedAt: '2026-01-01T00:01:00.000Z'
    }, 30000, 4), null);
});

test('API URL requires HTTPS except for loopback development servers', () => {
    assert.equal(normalizeApiUrl('http://127.0.0.1:3000/api'), 'http://127.0.0.1:3000/api');
    assert.throws(() => normalizeApiUrl('http://10.0.0.20:3000/api'), /requires HTTPS/);
    assert.throws(() => normalizeApiUrl('https://user:pass@example.com/api'), /must not be embedded/);
});
