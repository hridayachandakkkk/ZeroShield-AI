const mongoose = require('mongoose');
const { Schema } = mongoose;

const SecurityEventSchema = new Schema({
    eventId: { type: String, required: true, maxlength: 128, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    deviceId: { type: String, maxlength: 128, index: true },
    hostName: { type: String, maxlength: 255 },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    category: {
        type: String,
        enum: ['process', 'network', 'login', 'file', 'malware', 'behaviour', 'agent'],
        required: true,
        index: true
    },
    eventType: { type: String, required: true, maxlength: 120 },
    severity: { type: String, enum: ['info', 'low', 'medium', 'high', 'critical'], default: 'info', index: true },
    occurredAt: { type: Date, required: true, index: true },
    source: { type: String, required: true, maxlength: 160 },
    payload: { type: Schema.Types.Mixed, default: {} },
    sourceKind: { type: String, enum: ['LIVE', 'DEMO'], default: 'LIVE', index: true },
    ingestedAt: { type: Date, default: Date.now }
}, { timestamps: true });

SecurityEventSchema.index({ owner: 1, occurredAt: -1 });
SecurityEventSchema.index({ device: 1, eventId: 1 }, { unique: true });

module.exports = mongoose.model('SecurityEvent', SecurityEventSchema);
