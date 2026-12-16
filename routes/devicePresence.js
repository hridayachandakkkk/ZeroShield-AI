const Device = require('../models/Device');
const { recordSecurityLogSafely } = require('../services/securityLogs');
const { notifyEndpointPresence } = require('../services/notifications');

const DEFAULT_HEARTBEAT_TIMEOUT_MS = 90 * 1000;
const configuredTimeout = process.env.DEVICE_HEARTBEAT_TIMEOUT_MS === undefined
    ? DEFAULT_HEARTBEAT_TIMEOUT_MS
    : Number(process.env.DEVICE_HEARTBEAT_TIMEOUT_MS);
if (!Number.isSafeInteger(configuredTimeout) || configuredTimeout < 5000 || configuredTimeout > 24 * 60 * 60 * 1000) {
    throw new Error('DEVICE_HEARTBEAT_TIMEOUT_MS must be an integer between 5000 and 86400000.');
}
const HEARTBEAT_TIMEOUT_MS = configuredTimeout;

async function markStaleDevicesOffline(io) {
    const cutoff = new Date(Date.now() - HEARTBEAT_TIMEOUT_MS);
    const staleDevices = await Device.find({
        status: 'online',
        lastHeartbeat: { $lt: cutoff }
    }).select('_id owner hostName lastHeartbeat');

    for (const device of staleDevices) {
        const updated = await Device.findOneAndUpdate(
            { _id: device._id, status: 'online', lastHeartbeat: { $lt: cutoff } },
            { $set: { status: 'offline' } },
            { returnDocument: 'after' }
        ).select('_id owner hostName lastHeartbeat');
        if (updated) {
            await notifyEndpointPresence({
                device: updated,
                online: false,
                occurredAt: new Date(),
                io
            }).catch((error) => console.error('[NOTIFICATIONS] Endpoint-offline notification failed:', error.name));
            await recordSecurityLogSafely({
                owner: updated.owner,
                sourceType: 'system',
                sourceId: `${updated._id}:offline:${updated.lastHeartbeat.getTime()}`,
                category: 'system',
                severity: 'medium',
                eventType: 'device.monitoring.offline',
                source: 'System Monitoring',
                description: `Device ${updated.hostName || updated._id} stopped sending heartbeats and was marked offline.`,
                occurredAt: new Date(),
                device: updated._id,
                detectionMethod: `Heartbeat timeout (${HEARTBEAT_TIMEOUT_MS / 1000} seconds)`,
                responseStatus: 'not_applicable',
                sourceKind: 'LIVE',
                details: { lastHeartbeat: updated.lastHeartbeat }
            }, io, 'Device status update');
            io.to(`user:${updated.owner}`).emit('device:offline', {
                deviceId: String(updated._id),
                status: 'offline',
                lastHeartbeat: updated.lastHeartbeat
            });
        }
    }
}

module.exports = { HEARTBEAT_TIMEOUT_MS, markStaleDevicesOffline };
