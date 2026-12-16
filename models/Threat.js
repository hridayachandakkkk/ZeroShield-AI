const mongoose = require('mongoose');
const { Schema } = mongoose;

const ThreatSchema = new Schema({
    title: { type: String, required: true, maxlength: 240 },
    category: {
        type: String,
        enum: ['PROCESS', 'NETWORK', 'LOGIN', 'FILE', 'MALWARE', 'BEHAVIOR'],
        required: true,
        index: true
    },
    severity: { type: String, enum: ['Low', 'Medium', 'High', 'Critical'], required: true, index: true },
    riskScore: { type: Number, min: 0, max: 100, required: true },
    evidenceQuality: { type: String, enum: ['low', 'medium', 'high'], required: true },
    threatClass: { type: String, enum: ['Suspicious activity', 'Potential threat', 'Confirmed threat'], required: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    status: { type: String, enum: ['New', 'Open', 'Investigating', 'Contained', 'Resolved', 'False Positive', 'Under Investigation'], default: 'New', index: true },
    explanation: { type: String, required: true, maxlength: 4000 },
    evidence: { type: Schema.Types.Mixed, default: [] },
    matchedRules: { type: [String], default: [] },
    relatedEventIds: { type: [String], default: [] },
    recommendations: { type: [String], default: [] },
    sourceKind: { type: String, enum: ['LIVE', 'DEMO'], default: 'LIVE', index: true },
    detectedAt: { type: Date, required: true, default: Date.now, index: true },
    investigation: {
        analystNotes: { type: String, maxlength: 5000, default: '' },
        updatedAt: Date,
        updatedBy: { type: Schema.Types.ObjectId, ref: 'User' },
        resolvedAt: Date
    }
}, { timestamps: true });

ThreatSchema.index({ owner: 1, detectedAt: -1 });
ThreatSchema.index({ owner: 1, severity: 1, category: 1 });

module.exports = mongoose.model('Threat', ThreatSchema);
