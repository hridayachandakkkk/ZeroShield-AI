const mongoose = require('mongoose');

const SOURCES = ['CISA KEV', 'NVD', 'The Hacker News', 'BleepingComputer'];

const ThreatIntelSourceSchema = new mongoose.Schema({
    source: { type: String, enum: SOURCES, required: true, unique: true },
    status: {
        type: String,
        enum: ['pending', 'checking', 'available', 'unavailable'],
        default: 'pending'
    },
    lastAttemptAt: { type: Date, default: null },
    lastSuccessAt: { type: Date, default: null },
    recordCount: { type: Number, min: 0, default: 0 },
    error: { type: String, default: null, maxlength: 250 }
}, { timestamps: true, versionKey: false });

module.exports = mongoose.model('ThreatIntelSource', ThreatIntelSourceSchema);
