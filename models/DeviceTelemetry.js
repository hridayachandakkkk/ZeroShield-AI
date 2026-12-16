const mongoose = require('mongoose');
const { Schema } = mongoose;
const TelemetrySnapshotSchema = require('./TelemetrySnapshotSchema');

const telemetryFields = { ...TelemetrySnapshotSchema.obj };
telemetryFields.recordedAt = { type: Date, required: true, default: Date.now };

const DeviceTelemetrySchema = new Schema({
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    ...telemetryFields
}, { timestamps: true });

DeviceTelemetrySchema.index({ device: 1, recordedAt: -1 });
DeviceTelemetrySchema.index({ recordedAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 30 });

module.exports = mongoose.model('DeviceTelemetry', DeviceTelemetrySchema);
