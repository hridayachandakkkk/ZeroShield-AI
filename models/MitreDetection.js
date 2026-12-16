const mongoose = require('mongoose');
const { Schema } = mongoose;

const MitreDetectionSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    techniqueId: { type: String, required: true, maxlength: 16, index: true },
    techniqueName: { type: String, required: true, maxlength: 180 },
    tactic: { type: String, enum: ['Discovery', 'Persistence'], required: true, index: true },
    eventCategory: { type: String, enum: ['system', 'identity', 'network', 'persistence', 'process'], required: true },
    detectionMethod: { type: String, required: true, maxlength: 180 },
    occurredAt: { type: Date, required: true, index: true },
    eventId: { type: String, required: true, maxlength: 180 },
    eventOrigin: { type: String, enum: ['REAL_EVENT', 'SIMULATED_EVENT'], required: true, index: true },
    isSimulated: { type: Boolean, required: true, index: true },
    detectionStatus: { type: String, enum: ['Detected', 'Simulated'], required: true, index: true },
    investigationStatus: { type: String, enum: ['New', 'Investigating', 'Resolved', 'Not applicable'], default: 'New', index: true },
    severity: { type: String, enum: ['Informational', 'Low', 'Medium', 'High', 'Critical'], required: true, index: true },
    riskScore: { type: Number, min: 0, max: 100, required: true },
    confidenceScore: { type: Number, min: 0, max: 100, required: true },
    evidence: { type: [Schema.Types.Mixed], default: [] },
    explanation: { type: String, required: true, maxlength: 2000 },
    recommendedAction: { type: String, required: true, maxlength: 1000 },
    dedupeKey: { type: String, required: true, unique: true, maxlength: 300 }
}, { timestamps: true });

MitreDetectionSchema.index({ owner:  1, occurredAt: -1 });
MitreDetectionSchema.index({ owner: 1, device: 1, occurredAt: -1 });
MitreDetectionSchema.index({ owner: 1, techniqueId: 1, occurredAt: -1 });
MitreDetectionSchema.index({ owner: 1, eventOrigin: 1, occurredAt: -1 });

module.exports = mongoose.model('MitreDetection', MitreDetectionSchema);
