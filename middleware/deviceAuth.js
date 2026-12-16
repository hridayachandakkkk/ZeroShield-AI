const crypto = require('crypto');
const Device = require('../models/Device');

async function requireDevice(req, res, next) {
    const authorization = req.get('authorization') || '';
    const match = authorization.match(/^Bearer\s+([A-Za-z0-9_-]{32,})$/);
    if (!match) {
        return res.status(401).json({ error: 'Device authentication is required.' });
    }

    try {
        const credentialHash = crypto.createHash('sha256').update(match[1]).digest('hex');
        const device = await Device.findOne({ credentialHash }).select('+credentialHash');
        if (!device) {
            return res.status(401).json({ error: 'The device credential is invalid.' });
        }
        if (device.revokedAt) {
            return res.status(401).json({ error: 'The device credential has been revoked.' });
        }
        req.device = device;
        return next();
    } catch (error) {
        console.error('[DEVICE AUTH] Device credential lookup failed:', error.message);
        return res.status(503).json({ error: 'Device authentication is temporarily unavailable.' });
    }
}

module.exports = requireDevice;
