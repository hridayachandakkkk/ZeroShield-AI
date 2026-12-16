const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const http = require('http');
const ThreatIntelRecord = require('../models/ThreatIntelRecord');
const {
    normalizeCisaKev,
    normalizeNvd,
    normalizeRss,
    parseListFilters,
    fetchNvd
} = require('../services/threatIntelligence');
const threatIntelligenceRoutes = require('../routes/threatIntelligence');

test('normalizes CISA KEV entries and labels only source-confirmed ransomware use', () => {
    const records = normalizeCisaKev({
        vulnerabilities: [
            {
                cveID: 'CVE-2026-1234',
                vulnerabilityName: 'Example product remote code execution',
                shortDescription: 'Source description',
                dateAdded: '2026-11-30',
                knownRansomwareCampaignUse: 'Known'
            },
            { cveID: 'not-a-cve', vulnerabilityName: 'Invalid input' }
        ]
    });

    assert.equal(records.length, 1);
    assert.equal(records[0].source, 'CISA KEV');
    assert.equal(records[0].severity, 'critical');
    assert.equal(records[0].isKev, true);
    assert.deepEqual(records[0].tags, ['ransomware', 'kev']);
    assert.equal(records[0].url, 'https://nvd.nist.gov/vuln/detail/CVE-2026-1234');
});

test('normalizes NVD severity and joins real KEV metadata by CVE identifier', () => {
    const records = normalizeNvd({
        vulnerabilities: [{
            cve: {
                id: 'CVE-2026-1234',
                published: '2026-11-30T00:00:00.000',
                descriptions: [{ lang: 'en', value: 'A reported vulnerability.' }],
                metrics: {
                    cvssMetricV31: [{
                        cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' }
                    }]
                }
            }
        }]
    }, [{
        cveId: 'CVE-2026-1234',
        tags: ['ransomware', 'kev']
    }]);

    assert.equal(records[0].severity, 'critical');
    assert.equal(records[0].cvssScore, 9.8);
    assert.equal(records[0].isKev, true);
    assert.deepEqual(records[0].tags, ['kev', 'ransomware']);
});

test('normalizes RSS source attribution and rejects unsafe external links', () => {
    const records = normalizeRss('The Hacker News', [
        { title: 'Unsafe', link: 'javascript:alert(1)' },
        { title: 'Verified report', link: 'https://thehackernews.com/article', isoDate: '2026-12-01T10:00:00Z' }
    ]);

    assert.equal(records.length, 1);
    assert.equal(records[0].source, 'The Hacker News');
    assert.equal(records[0].type, 'news');
    assert.equal(records[0].severity, 'info');
    assert.equal(records[0].url, 'https://thehackernews.com/article');
});

test('paginates NVD results and sends the optional API key only in its header', async (t) => {
    const originalFetch = global.fetch;
    const originalApiKey = process.env.NVD_API_KEY;
    const requestedOffsets = [];
    process.env.NVD_API_KEY = 'test-key-not-a-real-credential';
    global.fetch = async (url, options) => {
        const parsed = new URL(url);
        requestedOffsets.push(parsed.searchParams.get('startIndex'));
        assert.equal(parsed.searchParams.get('resultsPerPage'), '2000');
        assert.equal(options.headers.apiKey, 'test-key-not-a-real-credential');
        return {
            ok: true,
            text: async () => JSON.stringify({
                totalResults: 2001,
                vulnerabilities: [{
                    cve: {
                        id: `CVE-2026-${Number(parsed.searchParams.get('startIndex')) + 1000}`,
                        descriptions: [{ lang: 'en', value: 'Test vulnerability' }]
                    }
                }]
            })
        };
    };
    t.after(() => {
        global.fetch = originalFetch;
        if (originalApiKey === undefined) delete process.env.NVD_API_KEY;
        else process.env.NVD_API_KEY = originalApiKey;
    });

    const records = await fetchNvd([]);
    assert.deepEqual(requestedOffsets, ['0', '2000']);
    assert.equal(records.length, 2);
});

test('validates pagination, severity, and source filters without coercing malformed input', () => {
    const parsed = parseListFilters({
        page: '2',
        limit: '25',
        severity: 'HIGH',
        source: 'NVD'
    });

    assert.equal(parsed.page, 2);
    assert.equal(parsed.limit, 25);
    assert.deepEqual(parsed.filter, { severity: 'high', source: 'NVD' });
    assert.match(parseListFilters({ limit: '2items' }).error, /limit/);
    assert.match(parseListFilters({ source: 'Unknown' }).error, /source/);
});

test('record model enforces source/external ID uniqueness and query indexes', () => {
    const indexes = ThreatIntelRecord.schema.indexes();
    assert.ok(indexes.some(([keys, options]) => (
        keys.source === 1 && keys.externalId === 1 && options.unique === true
    )));
    assert.ok(indexes.some(([keys]) => keys.type === 1 && keys.publishedAt === -1));
});

test('threat-intelligence routes validate bad queries before requiring MongoDB', async (t) => {
    const app = express();
    app.use('/api/threat-intelligence', threatIntelligenceRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const baseUrl = `http://127.0.0.1:${server.address().port}/api/threat-intelligence`;
    const invalid = await fetch(`${baseUrl}/news?limit=2items`);
    assert.equal(invalid.status, 400);
    assert.match((await invalid.json()).error, /limit/);

    const valid = await fetch(`${baseUrl}/news?limit=10`);
    assert.equal(valid.status, 503);
    assert.match((await valid.json()).error, /storage/);
});
