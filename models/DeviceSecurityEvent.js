const mongoose = require('mongoose');
const { Schema } = mongoose;

const DeviceSecurityEventSchema = new Schema({
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    eventId: { type: String, maxlength: 128, default: null },
    category: { type: String, enum: ['defender', 'firewall', 'system-security', 'agent'], required: true },
    eventType: { type: String, required: true, maxlength: 80 },
    status: { type: String, enum: ['changed', 'unavailable', 'unsupported', 'warning', 'info'], required: true },
    severity: { type: String, enum: ['info', 'warning', 'critical'], default: 'info' },
    source: { type: String, required: true, maxlength: 100 },
    message: { type: String, required: true, maxlength: 1000 },
    occurredAt: { type: Date, required: true, default: Date.now },
    sourceKind: { type: String, enum: ['LIVE', 'DEMO'], default: 'LIVE', index: true },
    details: { type: Schema.Types.Mixed, default: {} }
}, { timestamps: true });

DeviceSecurityEventSchema.index({ device: 1, occurredAt: -1 });
DeviceSecurityEventSchema.index({ owner: 1, occurredAt: -1 });
DeviceSecurityEventSchema.index(
    { device: 1, eventId: 1 },
    { unique: true, partialFilterExpression: { eventId: { $type: 'string' } } }
);

module.exports = mongoose.model('DeviceSecurityEvent', DeviceSecurityEventSchema);
