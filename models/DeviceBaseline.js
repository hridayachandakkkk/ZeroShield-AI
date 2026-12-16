const mongoose = require('mongoose');
const { Schema } = mongoose;

const DeviceBaselineSchema = new Schema({
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, unique: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    status: { type: String, enum: ['learning', 'ready', 'insufficient_data'], default: 'insufficient_data' },
    learningPeriodDays: { type: Number, min: 1, max: 365, default: 7 },
    sampleCount: { type: Number, min: 0, default: 0 },
    featureNames: { type: [String], default: [] },
    featureMeans: { type: [Number], default: [] },
    featureStd: { type: [Number], default: [] },
    modelVersion: { type: String, maxlength: 64, default: null },
    modelPath: { type: String, maxlength: 512, default: null },
    trainingStartedAt: Date,
    trainedAt: Date,
    contamination: { type: Number, min: 0, max: 0.5, default: 0.05 },
    lastError: { type: String, maxlength: 1000, default: '' }
}, { timestamps: true });

module.exports = mongoose.model('DeviceBaseline', DeviceBaselineSchema);
