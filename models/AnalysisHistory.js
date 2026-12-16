const mongoose = require('mongoose');
const { Schema } = mongoose;

const AnalysisHistorySchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', default: null, index: true },
    devices: [{ type: Schema.Types.ObjectId, ref: 'Device' }],
    threat: { type: Schema.Types.ObjectId, ref: 'Threat', default: null, index: true },
    analysisType: {
        type: String,
        enum: ['detection-run', 'threat-investigation', 'correlation', 'behavioral-analysis', 'assistant-query', 'security-report'],
        default: 'detection-run',
        index: true
    },
    category: { type: String, maxlength: 32, default: null, index: true },
    riskScore: { type: Number, min: 0, max: 100, default: null, index: true },
    riskLevel: { type: String, enum: ['Unavailable', 'Low', 'Medium', 'High', 'Critical'], default: null, index: true },
    status: { type: String, enum: ['investigating', 'completed', 'failed', 'not_ready'], required: true },
    eventsEligible: { type: Number, min: 0, default: 0 },
    threatsCreated: { type: Number, min: 0, default: 0 },
    duplicateThreatsPrevented: { type: Number, min: 0, default: 0 },
    mlStatus: { type: String, enum: ['not_ready', 'ready', 'failed', 'not_requested'], default: 'not_ready' },
    provider: { type: String, maxlength: 160, default: null },
    model: { type: String, maxlength: 160, default: null },
    providerStatus: { type: String, enum: ['completed', 'fallback', 'unavailable', 'timeout', 'rate_limited', 'invalid_response', 'not_configured'], default: null },
    summary: { type: String, required: true, maxlength: 2000 },
    question: { type: String, maxlength: 2000, default: null },
    answer: { type: String, maxlength: 8000, default: null },
    sourceEventIds: { type: [String], default: [] },
    report: { type: Schema.Types.Mixed, default: null },
    startedAt: { type: Date, required: true, default: Date.now },
    completedAt: Date
}, { timestamps: true });

AnalysisHistorySchema.index({ owner: 1, startedAt: -1 });
AnalysisHistorySchema.index({ owner: 1, analysisType: 1, startedAt: -1 });
AnalysisHistorySchema.index(
    { owner: 1, threat: 1, analysisType: 1 },
    { unique: true, partialFilterExpression: { status: 'investigating' } }
);

module.exports = mongoose.model('AnalysisHistory', AnalysisHistorySchema);
