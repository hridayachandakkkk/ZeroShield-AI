const crypto = require('crypto');
const mongoose = require('mongoose');
const Parser = require('rss-parser');
const ThreatIntelRecord = require('../models/ThreatIntelRecord');
const ThreatIntelSource = require('../models/ThreatIntelSource');

const SOURCES = Object.freeze([
    'CISA KEV',
    'NVD',
    'The Hacker News',
    'BleepingComputer'
]);
const SOURCE_URLS = Object.freeze({
    'CISA KEV': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    NVD: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
    'The Hacker News': 'https://feeds.feedburner.com/TheHackersNews',
    BleepingComputer: 'https://www.bleepingcomputer.com/feed/'
});
const REQUEST_TIMEOUT_MS = 30_000;
const REFRESH_INTERVAL_MS = 30 * 60 * 1000;
const NVD_RESULTS_PER_PAGE = 2000;
const NVD_MAX_PAGES = 20;
const USER_AGENT = 'ZeroShieldAI-ThreatIntel/1.0 (+https://zeroshield.ai)';
const parser = new Parser();

let refreshInProgress = null;
let schedulerStarted = false;

function parseDate(value) {
    if (!value) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
}

function safeHttpUrl(value) {
    if (typeof value !== 'string' || value.length > 2048) return '';
    try {
        const url = new URL(value);
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return '';
        return url.toString();
    } catch {
        return '';
    }
}

function severityFromNvd(cve) {
    const metrics = cve.metrics || {};
    const metric = [
        ...(metrics.cvssMetricV40 || []),
        ...(metrics.cvssMetricV31 || []),
        ...(metrics.cvssMetricV30 || []),
        ...(metrics.cvssMetricV2 || [])
    ][0];
    const data = metric && metric.cvssData;
    const severity = String((data && data.baseSeverity) || (metric && metric.baseSeverity) || '')
        .toLowerCase();
    const allowed = ['critical', 'high', 'medium', 'low', 'info'];
    const score = data && Number.isFinite(Number(data.baseScore))
        ? Number(data.baseScore)
        : null;
    return {
        severity: allowed.includes(severity)
            ? severity
            : score === null
                ? 'unknown'
                : score >= 9
                    ? 'critical'
                    : score >= 7
                        ? 'high'
                        : score >= 4
                            ? 'medium'
                            : score > 0
                                ? 'low'
                                : 'info',
        cvssScore: score
    };
}

function normalizeCisaKev(payload) {
    if (!payload || !Array.isArray(payload.vulnerabilities)) {
        throw new Error('CISA response did not contain a vulnerabilities array.');
    }

    return payload.vulnerabilities.flatMap((item) => {
        if (!item || typeof item !== 'object') return [];
        const cveId = String(item.cveID || '').trim().toUpperCase();
        if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) return [];
        const name = String(item.vulnerabilityName || item.shortDescription || cveId).trim();
        const ransomware = String(item.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
        return [{
            source: 'CISA KEV',
            externalId: cveId,
            cveId,
            type: 'vulnerability',
            title: (name.includes(cveId) ? name : `${cveId}: ${name}`).slice(0, 500),
            description: String(item.shortDescription || '').slice(0, 5000),
            severity: 'critical',
            publishedAt: parseDate(item.dateAdded),
            url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
            tags: ransomware ? ['ransomware', 'kev'] : ['kev'],
            cvssScore: null,
            isKev: true
        }];
    });
}

function normalizeNvd(payload, kevRecords = []) {
    if (!payload || !Array.isArray(payload.vulnerabilities)) {
        throw new Error('NVD response did not contain a vulnerabilities array.');
    }

    const kevById = new Map(kevRecords.map((record) => [record.cveId, record]));
    return payload.vulnerabilities.flatMap((entry) => {
        const cve = entry && entry.cve;
        const cveId = String(cve && cve.id || '').trim().toUpperCase();
        if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) return [];
        const description = (cve.descriptions || []).find((item) => item.lang === 'en')?.value || '';
        const title = `${cveId}: ${description || 'Vulnerability record'}`.slice(0, 500);
        const { severity, cvssScore } = severityFromNvd(cve);
        const kev = kevById.get(cveId);
        const tags = kev ? ['kev', ...(kev.tags.includes('ransomware') ? ['ransomware'] : [])] : [];
        return [{
            source: 'NVD',
            externalId: cveId,
            cveId,
            type: 'vulnerability',
            title,
            description: String(description).slice(0, 5000),
            severity,
            publishedAt: parseDate(cve.published),
            url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
            tags,
            cvssScore,
            isKev: Boolean(kev)
        }];
    });
}

function normalizeRss(source, entries) {
    if (!SOURCES.includes(source) || source === 'CISA KEV' || source === 'NVD') {
        throw new Error('Unsupported RSS source.');
    }
    if (!Array.isArray(entries)) throw new Error('RSS response did not contain an entries list.');

    const recentEntries = [...entries].sort((left, right) => (
        (parseDate(right.isoDate || right.pubDate || right.published || right.updated)?.getTime() || 0) -
        (parseDate(left.isoDate || left.pubDate || left.published || left.updated)?.getTime() || 0)
    )).slice(0, 10);
    return recentEntries.flatMap((entry) => {
        const title = typeof entry?.title === 'string' ? entry.title.trim().slice(0, 500) : '';
        const url = safeHttpUrl(entry?.link || entry?.url);
        if (!title || !url) return [];
        const identity = String(entry.guid || entry.id || url).slice(0, 2048);
        const externalId = crypto.createHash('sha256').update(`${source}\n${identity}`).digest('hex');
        const content = entry.contentSnippet || entry.content || entry.summary || '';
        return [{
            source,
            externalId,
            type: 'news',
            title,
            description: String(content).replace(/<[^>]*>/g, '').slice(0, 5000),
            severity: 'info',
            publishedAt: parseDate(entry.isoDate || entry.pubDate || entry.published || entry.updated),
            url,
            tags: [],
            cveId: null,
            cvssScore: null,
            isKev: false
        }];
    });
}

function parseListFilters(query, forcedType) {
    const output = { filter: {}, page: 1, limit: 50 };
    const queryType = forcedType || query.type;
    if (queryType !== undefined) {
        if (typeof queryType !== 'string' || !['vulnerability', 'news'].includes(queryType)) {
            return { error: 'type must be vulnerability or news.' };
        }
        output.filter.type = queryType;
    }

    for (const [key, max, fallback] of [['page', 100_000, 1], ['limit', 100, 50]]) {
        const value = query[key];
        if (value === undefined) {
            output[key] = fallback;
            continue;
        }
        if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value) || Number(value) > max) {
            return { error: `${key} must be an integer between 1 and ${max}.` };
        }
        output[key] = Number(value);
    }

    if (query.severity !== undefined) {
        const severity = typeof query.severity === 'string' ? query.severity.toLowerCase() : '';
        if (!['critical', 'high', 'medium', 'low', 'info', 'unknown'].includes(severity)) {
            return { error: 'severity is not supported.' };
        }
        output.filter.severity = severity;
    }

    if (query.source !== undefined) {
        if (typeof query.source !== 'string' || !SOURCES.includes(query.source)) {
            return { error: 'source is not supported.' };
        }
        output.filter.source = query.source;
    }
    return output;
}

async function fetchText(url, accept, additionalHeaders = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
        const response = await fetch(url, {
            headers: {
                'User-Agent': USER_AGENT,
                Accept: accept,
                ...additionalHeaders
            },
            signal: controller.signal
        });
        if (!response.ok) {
            const error = new Error(`HTTP ${response.status}`);
            error.status = response.status;
            throw error;
        }
        return await response.text();
    } catch (error) {
        if (error.name === 'AbortError') throw new Error('Request timed out after 30 seconds.');
        throw error;
    } finally {
        clearTimeout(timeout);
    }
}

async function fetchCisaKev() {
    const body = await fetchText(SOURCE_URLS['CISA KEV'], 'application/json');
    let payload;
    try {
        payload = JSON.parse(body);
    } catch {
        throw new Error('CISA response was not valid JSON.');
    }
    return normalizeCisaKev(payload);
}

async function fetchNvd(kevRecords) {
    const now = new Date();
    const start = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
    const apiKey = process.env.NVD_API_KEY?.trim();
    const records = [];
    let totalResults = null;
    const pageCount = async (startIndex) => {
        const url = new URL(SOURCE_URLS.NVD);
        url.searchParams.set('pubStartDate', start.toISOString());
        url.searchParams.set('pubEndDate', now.toISOString());
        url.searchParams.set('startIndex', String(startIndex));
        url.searchParams.set('resultsPerPage', String(NVD_RESULTS_PER_PAGE));
        const body = await fetchText(url.toString(), 'application/json', apiKey ? { apiKey } : {});
        let payload;
        try {
            payload = JSON.parse(body);
        } catch {
            throw new Error('NVD response was not valid JSON.');
        }
        if (!Number.isInteger(payload.totalResults) || payload.totalResults < 0) {
            throw new Error('NVD response did not contain a valid totalResults value.');
        }
        if (totalResults === null) totalResults = payload.totalResults;
        records.push(...normalizeNvd(payload, kevRecords));
    };

    await pageCount(0);
    const pages = Math.min(Math.ceil(totalResults / NVD_RESULTS_PER_PAGE), NVD_MAX_PAGES);
    if (Math.ceil(totalResults / NVD_RESULTS_PER_PAGE) > NVD_MAX_PAGES) {
        console.warn(`[THREAT_INTEL] NVD result set exceeds the ${NVD_MAX_PAGES}-page collection limit.`);
    }
    const delayMs = apiKey ? 650 : 6100;
    for (let page = 1; page < pages; page += 1) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        await pageCount(page * NVD_RESULTS_PER_PAGE);
    }
    return records;
}

async function fetchRss(source) {
    const body = await fetchText(SOURCE_URLS[source], 'application/rss+xml, application/xml, text/xml');
    let feed;
    try {
        feed = await parser.parseString(body);
    } catch {
        throw new Error('RSS response could not be parsed.');
    }
    if (!Array.isArray(feed.items)) throw new Error('RSS response did not contain an items list.');
    return normalizeRss(source, feed.items);
}

function safeErrorMessage(error) {
    if (error.name === 'AbortError' || /timed out/i.test(error.message || '')) {
        return 'Request timed out after 30 seconds.';
    }
    const status = Number(error.status);
    if (Number.isInteger(status) && status >= 400 && status < 600) {
        return `Source returned HTTP ${status}.`;
    }
    return 'Source request or response validation failed.';
}

async function persistRecords(records) {
    if (!records.length) return;
    const now = new Date();
    await ThreatIntelRecord.bulkWrite(records.map((record) => ({
        updateOne: {
            filter: { source: record.source, externalId: record.externalId },
            update: {
                $set: { ...record, lastSeenAt: now, updatedAt: now },
                $setOnInsert: { createdAt: now }
            },
            upsert: true
        }
    })), { ordered: false });
}

async function collectSource(source, collector) {
    const now = new Date();
    await ThreatIntelSource.findOneAndUpdate(
        { source },
        { $set: { status: 'checking', lastAttemptAt: now, error: null }, $setOnInsert: { recordCount: 0 } },
        { upsert: true, setDefaultsOnInsert: true }
    );

    try {
        const records = await collector();
        await persistRecords(records);
        await ThreatIntelSource.findOneAndUpdate(
            { source },
            { $set: { status: 'available', lastAttemptAt: now, lastSuccessAt: new Date(), recordCount: records.length, error: null } },
            { upsert: true }
        );
        return { records, error: null };
    } catch (error) {
        const message = safeErrorMessage(error);
        console.error(`[THREAT_INTEL] ${source} refresh failed: ${message}`);
        await ThreatIntelSource.findOneAndUpdate(
            { source },
            { $set: { status: 'unavailable', lastAttemptAt: now, error: message }, $setOnInsert: { recordCount: 0 } },
            { upsert: true, setDefaultsOnInsert: true }
        );
        return { records: [], error: message };
    }
}

async function runCollectionCycle() {
    if (refreshInProgress) return refreshInProgress;
    if (mongoose.connection.readyState !== 1) {
        throw new Error('MongoDB is not connected.');
    }

    refreshInProgress = (async () => {
        const kevResult = await collectSource('CISA KEV', fetchCisaKev);
        let kevRecords = kevResult.records;
        if (!kevRecords.length && kevResult.error) {
            kevRecords = await ThreatIntelRecord.find({ source: 'CISA KEV' }).select('cveId tags').lean();
        }
        const [nvd, hackerNews, bleepingComputer] = await Promise.all([
            collectSource('NVD', () => fetchNvd(kevRecords)),
            collectSource('The Hacker News', () => fetchRss('The Hacker News')),
            collectSource('BleepingComputer', () => fetchRss('BleepingComputer'))
        ]);
        return {
            sources: {
                'CISA KEV': kevResult.error ? 'unavailable' : 'available',
                NVD: nvd.error ? 'unavailable' : 'available',
                'The Hacker News': hackerNews.error ? 'unavailable' : 'available',
                BleepingComputer: bleepingComputer.error ? 'unavailable' : 'available'
            },
            completedAt: new Date().toISOString()
        };
    })().finally(() => {
        refreshInProgress = null;
    });
    return refreshInProgress;
}

function startThreatIntelScheduler() {
    if (schedulerStarted) return false;
    schedulerStarted = true;
    runCollectionCycle().catch((error) => {
        console.error('[THREAT_INTEL] Initial collection cycle failed:', safeErrorMessage(error));
    });
    const timer = setInterval(() => {
        runCollectionCycle().catch((error) => {
            console.error('[THREAT_INTEL] Scheduled collection cycle failed:', safeErrorMessage(error));
        });
    }, REFRESH_INTERVAL_MS);
    timer.unref();
    return true;
}

module.exports = {
    SOURCES,
    SOURCE_URLS,
    normalizeCisaKev,
    normalizeNvd,
    normalizeRss,
    parseListFilters,
    fetchNvd,
    runCollectionCycle,
    startThreatIntelScheduler
};
