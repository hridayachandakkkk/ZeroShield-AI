const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '.env') });

const express = require('express');
const cors = require('cors');
const http = require('http');
const mongoose = require('mongoose');
const { Server } = require("socket.io");
const { analyzeLog } = require('./ai-engine');
const authRoutes = require('./routes/auth');
const deviceRoutes = require('./routes/devices');
const agentRoutes = require('./routes/agent');
const threatIntelligenceRoutes = require('./routes/threatIntelligence');
const threatRoutes = require('./routes/threats');
const analysisRoutes = require('./routes/analysis');
const notificationRoutes = require('./routes/notifications');
const securityLogRoutes = require('./routes/securityLogs');
const responseRoutes = require('./routes/responses');
const mitreRoutes = require('./routes/mitre');
const simulationRoutes = require('./routes/simulations');
const { markStaleDevicesOffline } = require('./routes/devicePresence');
const { configureOwnerSocketRooms } = require('./utils/ownerSocketRooms');
const { startThreatIntelScheduler } = require('./services/threatIntelligence');
const { recordSecurityLogSafely } = require('./services/securityLogs');
const { queuePendingEmails, queuePendingTelegram } = require('./services/notifications');
const Log = require('./models/Log');
const Device = require('./models/Device');
const Threat = require('./models/Threat');
const SecurityEvent = require('./models/SecurityEvent');

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const DEFAULT_CORS_ORIGINS = [
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:5175',
    'http://127.0.0.1:5175'
];
const allowedOrigins = (() => {
    const configured = process.env.CORS_ORIGINS;
    if (!configured) return DEFAULT_CORS_ORIGINS;
    const origins = configured.split(',').map((origin) => origin.trim()).filter(Boolean);
    if (origins.length === 0) throw new Error('CORS_ORIGINS must contain at least one browser origin.');
    return [...new Set(origins.map((origin) => {
        let parsed;
        try {
            parsed = new URL(origin);
        } catch {
            throw new Error('CORS_ORIGINS contains an invalid URL origin.');
        }
        if (
            !['http:', 'https:'].includes(parsed.protocol) ||
            parsed.pathname !== '/' ||
            parsed.search ||
            parsed.hash ||
            parsed.username ||
            parsed.password
        ) {
            throw new Error('CORS_ORIGINS values must be exact HTTP(S) origins without paths or credentials.');
        }
        return parsed.origin;
    }))];
})();

function allowConfiguredOrigin(origin, callback) {
    return callback(null, !origin || allowedOrigins.includes(origin));
}

// Set up server and generic WebSockets
const server = http.createServer(app);
const io = new Server(server, {
    cors: { origin: allowedOrigins, methods: ['GET', 'POST'], allowedHeaders: ['Content-Type', 'Authorization'] }
});
app.set('io', io);
configureOwnerSocketRooms(io, process.env.JWT_SECRET);

app.use(cors({
    origin: allowConfiguredOrigin,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '64kb' }));
app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Request body must be valid JSON.' });
    }
    if (err.type === 'entity.too.large') {
        return res.status(413).json({ error: 'Request body is too large.' });
    }
    return next(err);
});

app.use((req, res, next) => {
    const requestPath = req.originalUrl.split('?')[0];
    const startedAt = Date.now();
    res.once('finish', () => {
        if (
            !req.userId ||
            req.method === 'OPTIONS' ||
            requestPath === '/api/health' ||
            requestPath.startsWith('/api/logs')
        ) return;
        const statusCode = res.statusCode;
        recordSecurityLogSafely({
            owner: req.userId,
            sourceType: 'api_request',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'api',
            severity: statusCode >= 500 ? 'high' : statusCode >= 400 ? 'medium' : 'informational',
            eventType: 'api.request',
            source: 'API Gateway',
            description: `${req.method} ${requestPath} returned HTTP ${statusCode}.`,
            occurredAt: new Date(),
            sourceIP: req.ip,
            detectionMethod: 'Express API request audit',
            responseStatus: 'not_applicable',
            sourceKind: 'LIVE',
            details: { method: req.method, path: requestPath, statusCode, durationMs: Date.now() - startedAt }
        }, io, 'API request');
    });
    next();
});

// Boot MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/zeroshield')
  .then(() => {
      console.log('[DB] MongoDB elegantly connected for SaaS continuity.');
      startThreatIntelScheduler();
      queuePendingEmails().catch((error) => console.error('[NOTIFICATIONS] Pending email recovery failed:', error.name));
      queuePendingTelegram().catch((error) => console.error('[NOTIFICATIONS] Pending Telegram recovery failed:', error.name));
  })
  .catch(err => console.error('[DB] MongoDB connection failed. Authentication endpoints will return HTTP 503 until MongoDB is available.', err.message));

// Register User Authentication Routes
app.use('/api/auth', authRoutes);
app.use('/api/devices', deviceRoutes);
app.use('/api/agent', agentRoutes);
app.use('/api/threat-intelligence', threatIntelligenceRoutes);
app.use('/api/threats', threatRoutes);
app.use('/api/analysis', analysisRoutes);
app.use('/api/notifications', notificationRoutes);
app.use('/api/logs', securityLogRoutes);
app.use('/api/responses', responseRoutes);
app.use('/api/mitre', mitreRoutes);
app.use('/api/simulations', simulationRoutes);
app.use('/api/detections', (req, res, next) => {
    req.url = '/';
    threatRoutes(req, res, next);
});

setInterval(() => {
    if (mongoose.connection.readyState !== 1) return;
    markStaleDevicesOffline(io).catch((error) => {
        console.error('[DEVICES] Offline status check failed:', error.message);
    });
}, 30 * 1000).unref();

// Fallback arrays for prototype performance
const cloudLogs = [];
const denyList = [];
const isolationLogs = [];

const systemServices = [
  { name:'Auth Gateway', status:'active', icon: 'Lock' },
  { name:'API Proxy', status:'active', icon: 'ArrowRightLeft' },
  { name:'Data Pipeline', status:'active', icon: 'Database' },
  { name:'ML Engine', status:'active', icon: 'Brain' },
  { name:'Container Orch', status:'active', icon: 'Boxes' },
  { name:'Log Aggregator', status:'active', icon: 'FileText' }
];

let liveApiWindow = 0;
let liveTrafficWindow = 0;

setInterval(() => { liveApiWindow = 0; liveTrafficWindow = 0; }, 1000);

function emitDashboardStats() {
    const totalEvents = cloudLogs.length;
    const latestLog = totalEvents > 0 ? cloudLogs[totalEvents - 1] : null;
    const currentRiskScore = (latestLog && latestLog.riskScore) ? latestLog.riskScore : 0;
    const totalThreatsDetected = Math.floor(totalEvents * 0.625);
    const totalThreatsPrevented = Math.floor(totalEvents * 0.25);
    const recentAutomatedIsolations = [...isolationLogs].reverse().slice(0, 50);
    const apiCallsPerSec = liveApiWindow;
    const networkMb = liveTrafficWindow > 0 ? (liveTrafficWindow / 1024).toFixed(1) : 0;
    const activeUsers = 0;

    io.emit('stats_update', {
        currentRiskScore, totalEvents, totalThreatsDetected, totalThreatsPrevented,
        recentAutomatedIsolations, services: systemServices,
        liveMetrics: { apiCalls: apiCallsPerSec, networkTraffic: parseFloat(networkMb), activeUsers }
    });
}

io.on('connection', (socket) => {
    emitDashboardStats();

    socket.on('launch_sim_burst', () => {
        socket.emit('live_alert', {
            type: 'info',
            msg: 'Demo simulation is available only through the controlled simulation audit interface.',
            src: 'UI/Admin',
            time: new Date().toLocaleTimeString('en-US',{hour12:false})
        });
    });
});

// Centralized processing function so both external APIs or internal simulators can use it
async function processIngestion(data) {
    const { timestamp, sourceIP, apiCall, dataVolume } = data;

    if (denyList.includes(sourceIP)) return { status: 403, error: "Traffic blocked. IP is on the ZeroShield DenyList." };

    liveApiWindow += 1;
    liveTrafficWindow += dataVolume || 0;

    const newLog = { id: cloudLogs.length + 1, timestamp, sourceIP, apiCall, dataVolume, ingestedAt: new Date().toISOString() };
    const analysisResult = analyzeLog(newLog, cloudLogs);
    
    // Inject Risk Score
    const finalLog = { ...newLog, riskScore: analysisResult.riskScore, isAnomaly: analysisResult.isAnomaly, reasons: analysisResult.reasons };
    cloudLogs.push(finalLog);
    
    // Async save to mongo if connected
    try { const dbLog = new Log(finalLog); await dbLog.save(); } catch(e) {}

    io.emit('new_log', finalLog);
    emitDashboardStats();

    if (analysisResult.isAnomaly) {
        if (analysisResult.riskScore > 60) {
            io.emit('live_alert', {
                type: 'critical',
                msg: `Anomaly Detected: Volatile Access Pattern.`,
                src: sourceIP, time: new Date().toLocaleTimeString('en-US',{hour12:false})
            });
        }

        if (analysisResult.riskScore > 80) {
            if (!denyList.includes(sourceIP)) {
                denyList.push(sourceIP);
                isolationLogs.push({ ip: sourceIP, timestamp: new Date().toISOString(), reason: `Threshold Limit Reached (${analysisResult.riskScore}/100)` });
                
                const activeIdx = systemServices.findIndex(s => s.status === 'active');
                if (activeIdx > -1) systemServices[activeIdx].status = 'isolated';
                
                io.emit('live_alert', {
                    type: 'critical', msg: 'Service node automatically ISOLATED and IP blacklisted.',
                    src: sourceIP, time: new Date().toLocaleTimeString('en-US',{hour12:false})
                });
            }
        }
    }

    return { status: 201, message: "Log processed", analysis: analysisResult };
}

app.post('/api/ingest', async (req, res) => {
    return res.status(410).json({
        error: 'Unauthenticated prototype ingestion is disabled. Use /api/agent/telemetry or /api/agent/events with an enrolled device credential.'
    });
});

app.post('/api/analyze', (req, res, next) => {
    req.url = '/analyze';
    threatRoutes(req, res, next);
});

app.get('/api/health', (req, res) => res.status(200).json({ status: 'ok' }));

app.get('/api/stats', (req, res) => {
    if (mongoose.connection.readyState !== 1) {
        return res.status(503).json({ error: 'Statistics are unavailable because MongoDB is offline.' });
    }
    Promise.all([
        Device.countDocuments({ revokedAt: null }),
        Device.countDocuments({ revokedAt: null, status: 'online' }),
        Threat.countDocuments({ status: { $nin: ['Resolved', 'False Positive'] } }),
        Threat.countDocuments({ severity: 'Critical', status: { $nin: ['Resolved', 'False Positive'] } }),
        SecurityEvent.countDocuments({}),
        Threat.find({}).sort({ detectedAt: -1 }).limit(30).select('detectedAt riskScore').lean()
    ]).then(([monitored, online, activeAlerts, criticalThreats, totalEvents, recentThreats]) => res.json({
        risk_score: recentThreats.length ? recentThreats.reduce((highest, threat) => Math.max(highest, threat.riskScore || 0), 0) : 0,
        active_alerts: activeAlerts,
        critical_threats: criticalThreats,
        monitored_endpoints: monitored,
        online_endpoints: online,
        offline_endpoints: monitored - online,
        total_events: totalEvents,
        system_status: 'Connected',
        traffic_data: [],
        api_activity: [],
        risk_trend: recentThreats.reverse().map((threat) => ({
            day: threat.detectedAt ? new Date(threat.detectedAt).toISOString() : null,
            score: threat.riskScore || 0
        }))
    })).catch((error) => {
        console.error('[STATS] Dashboard statistics failed:', error.message);
        return res.status(500).json({ error: 'Dashboard statistics could not be loaded.' });
    });
});


app.get('/api/simulation-results', (req, res) => {
    res.json({
        api: {
            title: "API Injection Attack",
            subtitle: "Simulated 500 malicious API requests with various injection payloads",
            score: 82,
            findings: [
                { title: "SQL Injection on /api/users", severity: "critical", mitigation: "Implement parameterized queries and input validation" },
                { title: "NoSQL Injection on /api/search", severity: "high", mitigation: "Sanitize query operators and enforce schema validation" },
                { title: "Missing rate limiting on /api/auth", severity: "medium", mitigation: "Add rate limiting middleware (100 req/min per IP)" }
            ]
        },
        ddos: {
            title: "DDoS Traffic Spike",
            subtitle: "Simulated volumetric DDoS attack on load balancer",
            score: 75,
            findings: [
                { title: "Load Balancer Saturation", severity: "critical", mitigation: "Enable automatic scaling and WAF rate limits" },
                { title: "High memory usage on API servers", severity: "high", mitigation: "Optimize endpoint response caching" }
            ]
        },
        lateral: {
            title: "Lateral Movement",
            subtitle: "Simulated internal network traversal after initial breach",
            score: 90,
            findings: [
                { title: "Unrestricted VPC Peering", severity: "critical", mitigation: "Implement strict micro-segmentation policies" },
                { title: "Plaintext credentials in memory", severity: "critical", mitigation: "Cycle all service accounts and utilize secrets manager" }
            ]
        }
    });
});

app.post('/api/simulate', async (req, res) => {
    return res.status(410).json({
        error: 'Unauthenticated attack simulation is disabled. Use /api/logs/simulation-events to record explicitly labeled demo events.'
    });
});

server.listen(PORT, HOST, () => {
    console.log(`[SYS] ZeroShield Full-Stack Mode Running on ${HOST}:${PORT}`);
});
