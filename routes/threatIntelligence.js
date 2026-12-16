const express = require('express');
const mongoose = require('mongoose');
const ThreatIntelRecord = require('../models/ThreatIntelRecord');
const ThreatIntelSource = require('../models/ThreatIntelSource');
const { createRateLimiter } = require('../middleware/userAuth');
const { SOURCES, parseListFilters, runCollectionCycle } = require('../services/threatIntelligence');

const router = express.Router();
const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    message: 'Too many threat intelligence requests. Please retry shortly.'
});
const refreshLimiter = createRateLimiter({
    windowMs: 5 * 60_000,
    max: 1,
    message: 'A manual refresh was recently requested. Please wait before trying again.'
});

router.use(readLimiter);

function databaseUnavailable(res) {
    return res.status(503).json({ error: 'Threat intelligence storage is temporarily unavailable.' });
}

function serializeRecord(record) {
    return {
        id: record.externalId,
        externalId: record.externalId,
        source: record.source,
        type: record.type,
        title: record.title,
        description: record.description,
        severity: record.severity,
        published: record.publishedAt ? record.publishedAt.toISOString() : null,
        url: record.url,
        tags: record.tags.join(','),
        cveId: record.cveId,
        cvssScore: record.cvssScore,
        isKev: record.isKev,
        updatedAt: record.updatedAt ? record.updatedAt.toISOString() : null
    };
}

function readFilter(req, res, type, extraFilter = {}) {
    const parsed = parseListFilters(req.query, type);
    if (parsed.error) {
        res.status(400).json({ error: parsed.error });
        return null;
    }
    return { ...parsed, filter: { ...parsed.filter, ...extraFilter } };
}

async function listRecords(req, res, type, extraFilter = {}) {
    const parsed = readFilter(req, res, type, extraFilter);
    if (!parsed) return;
    if (mongoose.connection.readyState !== 1) return databaseUnavailable(res);
    try {
        const skip = (parsed.page - 1) * parsed.limit;
        const [records, total, latestSource] = await Promise.all([
            ThreatIntelRecord.find(parsed.filter)
                .sort({ publishedAt: -1, updatedAt: -1 })
                .skip(skip)
                .limit(parsed.limit)
                .lean(),
            ThreatIntelRecord.countDocuments(parsed.filter),
            ThreatIntelSource.findOne({ lastSuccessAt: { $ne: null } })
                .sort({ lastSuccessAt: -1 })
                .select('lastSuccessAt')
                .lean()
        ]);
        return res.json({
            items: records.map(serializeRecord),
            total,
            page: parsed.page,
            limit: parsed.limit,
            pages: Math.ceil(total / parsed.limit),
            last_updated: latestSource?.lastSuccessAt?.toISOString() || null
        });
    } catch (error) {
        console.error('[THREAT_INTEL] Record query failed:', error.message);
        return databaseUnavailable(res);
    }
}

router.get('/', (req, res) => listRecords(req, res));

router.get('/stats', async (req, res) => {
    if (mongoose.connection.readyState !== 1) return databaseUnavailable(res);
    const now = new Date();
    const sevenDaysAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const utcToday = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    try {
        const [kevLast7Days, ransomwareLinked, newsToday, vulnerabilityCount, latestSource] = await Promise.all([
            ThreatIntelRecord.countDocuments({
                source: 'CISA KEV',
                type: 'vulnerability',
                publishedAt: { $gte: sevenDaysAgo }
            }),
            ThreatIntelRecord.countDocuments({ source: 'CISA KEV', tags: 'ransomware' }),
            ThreatIntelRecord.countDocuments({ type: 'news', publishedAt: { $gte: utcToday } }),
            ThreatIntelRecord.countDocuments({ type: 'vulnerability' }),
            ThreatIntelSource.findOne({ lastSuccessAt: { $ne: null } })
                .sort({ lastSuccessAt: -1 })
                .select('lastSuccessAt')
                .lean()
        ]);
        return res.json({
            exploited_vulnerabilities_7d: kevLast7Days,
            ransomware_linked: ransomwareLinked,
            news_today: newsToday,
            vulnerability_count: vulnerabilityCount,
            last_updated: latestSource?.lastSuccessAt?.toISOString() || null
        });
    } catch (error) {
        console.error('[THREAT_INTEL] Stats query failed:', error.message);
        return databaseUnavailable(res);
    }
});

router.get('/kev', (req, res) => listRecords(req, res, 'vulnerability', { source: 'CISA KEV' }));
router.get('/vulnerabilities', (req, res) => listRecords(req, res, 'vulnerability'));
router.get('/news', (req, res) => listRecords(req, res, 'news'));

router.get('/status', async (req, res) => {
    if (mongoose.connection.readyState !== 1) return databaseUnavailable(res);
    try {
        const savedStatuses = await ThreatIntelSource.find().lean();
        const statusBySource = new Map(savedStatuses.map((status) => [status.source, status]));
        const sources = SOURCES.map((source) => {
            const status = statusBySource.get(source);
            return {
                source,
                status: status?.status || 'pending',
                lastAttemptAt: status?.lastAttemptAt?.toISOString() || null,
                lastSuccessAt: status?.lastSuccessAt?.toISOString() || null,
                recordCount: status?.recordCount || 0,
                error: status?.error || null
            };
        });
        const latest = sources
            .map((source) => source.lastSuccessAt)
            .filter(Boolean)
            .sort()
            .at(-1) || null;
        return res.json({ sources, last_updated: latest });
    } catch (error) {
        console.error('[THREAT_INTEL] Source status query failed:', error.message);
        return databaseUnavailable(res);
    }
});

router.post('/refresh', refreshLimiter, async (req, res) => {
    if (mongoose.connection.readyState !== 1) return databaseUnavailable(res);
    try {
        return res.json(await runCollectionCycle());
    } catch (error) {
        console.error('[THREAT_INTEL] Manual refresh failed:', error.message);
        return databaseUnavailable(res);
    }
});

module.exports = router;
