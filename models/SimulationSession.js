const mongoose = require('mongoose');
const { Schema } = mongoose;

const SimulationSessionSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    simulationId: { type: String, required: true, unique: true, maxlength: 128, index: true },
    name: { type: String, required: true, maxlength: 240 },
    scenarioId: { type: String, maxlength: 64, default: null },
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    selectedTechniques: [{
        techniqueId: { type: String, required: true, maxlength: 16 },
        techniqueName: { type: String, required: true, maxlength: 180 },
        tactic: { type: String, enum: ['Discovery', 'Persistence'], required: true },
        description: { type: String, maxlength: 1000, required: true },
        simulatedActivity: { type: String, maxlength: 1000, required: true },
        detected: { type: Boolean, default: false },
        detectionId: { type: Schema.Types.ObjectId, ref: 'MitreDetection', default: null },
        eventId: { type: String, maxlength: 128, default: null },
        detectedAt: { type: Date, default: null }
    }],
    status: { type: String, enum: ['running', 'completed', 'stopped', 'failed'], default: 'running', index: true },
    startedAt: { type: Date, required: true, default: Date.now },
    endedAt: { type: Date, default: null },
    durationMs: { type: Number, min: 0, default: 0 },
    progress: { type: Number, min: 0, max: 100, default: 0 },
    eventsGenerated: { type: Number, min: 0, default: 0 },
    detectionsGenerated: { type: Number, min: 0, default: 0 },
    syntheticEventIds: { type: [String], default: [] },
    detectionIds: [{ type: Schema.Types.ObjectId, ref: 'MitreDetection' }],
    threatIds: [{ type: Schema.Types.ObjectId, ref: 'Threat' }],
    severityDistribution: {
        Informational: { type: Number, min: 0, default: 0 },
        Low: { type: Number, min: 0, default: 0 },
        Medium: { type: Number, min: 0, default: 0 },
        High: { type: Number, min: 0, default: 0 },
        Critical: { type: Number, min: 0, default: 0 }
    },
    report: { type: Schema.Types.Mixed, default: null },
    isSimulation: { type: Boolean, required: true, default: true }
}, { timestamps: true });

SimulationSessionSchema.index({ owner: 1, startedAt: -1 });
SimulationSessionSchema.index({ owner: 1, status: 1, startedAt: -1 });

module.exports = mongoose.model('SimulationSession', SimulationSessionSchema);
