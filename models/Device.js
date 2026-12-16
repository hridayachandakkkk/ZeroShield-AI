const mongoose = require('mongoose');
const TelemetrySnapshotSchema = require('./TelemetrySnapshotSchema');

const DeviceSchema = new mongoose.Schema({
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    hostName: { type: String, required: true, maxlength: 255 },
    osName: { type: String, required: true, maxlength: 100 },
    osVersion: { type: String, required: true, maxlength: 100 },
    windowsEdition: { type: String, maxlength: 100, default: null },
    osBuild: { type: String, maxlength: 32, default: null },
    architecture: { type: String, required: true, maxlength: 32 },
    agentVersion: { type: String, required: true, maxlength: 32 },
    status: { type: String, enum: ['online', 'offline'], default: 'offline', index: true },
    networkStatus: { type: String, enum: ['connected', 'disconnected', 'unknown'], default: 'unknown' },
    latestTelemetry: { type: TelemetrySnapshotSchema, default: null },
    lastTelemetrySampleAt: { type: Date, default: null },
    lastHeartbeat: { type: Date, default: null, index: true },
    revokedAt: { type: Date, default: null, index: true },
    registeredAt: { type: Date, default: Date.now },
    credentialHash: { type: String, required: true, select: false, unique: true }
}, { timestamps: true });

DeviceSchema.index({ owner: 1, registeredAt: -1 });

module.exports = mongoose.model('Device', DeviceSchema);
