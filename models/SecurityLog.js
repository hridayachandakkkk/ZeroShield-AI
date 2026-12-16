const mongoose = require('mongoose');
const { Schema } = mongoose;

const SecurityLogSchema = new Schema({
    eventId: { type: String, required: true, unique: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    sourceType: {
        type: String,
        enum: ['api_request', 'auth', 'endpoint_event', 'device_event', 'threat', 'analysis', 'response_demo', 'simulation', 'system'],
        required: true
    },
    sourceId: { type: String, required: true, maxlength: 128 },
    category: {
        type: String,
        enum: ['api', 'auth', 'system', 'threat', 'endpoint', 'ai_analysis', 'response'],
        required: true,
        index: true
    },
    severity: {
        type: String,
        enum: ['critical', 'high', 'medium', 'low', 'informational'],
        default: 'informational',
        index: true
    },
    eventType: { type: String, required: true, maxlength: 120 },
    source: { type: String, required: true, maxlength: 160 },
    description: { type: String, required: true, maxlength: 4000 },
    occurredAt: { type: Date, required: true, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', default: null, index: true },
    sourceIP: { type: String, maxlength: 64, default: null },
    detectionMethod: { type: String, maxlength: 500, default: null },
    confidenceScore: { type: Number, min: 0, max: 100, default: null },
    riskScore: { type: Number, min: 0, max: 100, default: null },
    responseStatus: {
        type: String,
        enum: ['not_applicable', 'not_executed', 'requested', 'confirmed', 'failed'],
        default: 'not_applicable'
    },
    relatedIncidentId: { type: String, maxlength: 128, default: null },
    sourceKind: { type: String, enum: ['LIVE', 'DEMO'], default: 'LIVE', index: true },
    details: { type: Schema.Types.Mixed, default: {} }
}, { timestamps: true });

SecurityLogSchema.index({ owner: 1, sourceType: 1, sourceId: 1 }, { unique: true });
SecurityLogSchema.index({ owner: 1, occurredAt: -1 });
SecurityLogSchema.index({ owner: 1, category: 1, severity: 1, occurredAt: -1 });

module.exports = mongoose.model('SecurityLog', SecurityLogSchema);
