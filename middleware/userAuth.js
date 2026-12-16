const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET;

function requireUser(req, res, next) {
    if (!JWT_SECRET) {
        return res.status(503).json({ error: 'Authentication is not configured on this server.' });
    }
    const authorization = req.get('authorization') || '';
    const match = authorization.match(/^Bearer\s+(.+)$/i);
    if (!match) {
        return res.status(401).json({ error: 'Authentication is required.' });
    }

    try {
        const payload = jwt.verify(match[1], JWT_SECRET);
        if (!payload.id) {
            return res.status(401).json({ error: 'The authentication token is invalid.' });
        }
        req.userId = String(payload.id);
        req.user = payload;
        return next();
    } catch (error) {
        return res.status(401).json({ error: 'The authentication token is invalid or expired.' });
    }
}

function createRateLimiter({ windowMs, max, message }) {
    const requests = new Map();
    let cleanupAt = Date.now() + windowMs;

    return (req, res, next) => {
        const now = Date.now();
        if (now >= cleanupAt) {
            for (const [key, entry] of requests) {
                if (entry.resetAt <= now) requests.delete(key);
            }
            cleanupAt = now + windowMs;
        }

        const key = `${req.ip}:${req.userId || 'anonymous'}`;
        let entry = requests.get(key);
        if (!entry || entry.resetAt <= now) {
            entry = { count: 0, resetAt: now + windowMs };
            requests.set(key, entry);
        }
        entry.count += 1;
        if (entry.count > max) {
            res.set('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
            return res.status(429).json({ error: message });
        }
        return next();
    };
}

module.exports = { JWT_SECRET, requireUser, createRateLimiter };
