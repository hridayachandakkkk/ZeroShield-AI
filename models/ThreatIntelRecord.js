const mongoose = require('mongoose');

const SOURCES = ['CISA KEV', 'NVD', 'The Hacker News', 'BleepingComputer'];

const ThreatIntelRecordSchema = new mongoose.Schema({
    source: { type: String, enum: SOURCES, required: true },
    externalId: { type: String, required: true, maxlength: 300 },
    type: { type: String, enum: ['vulnerability', 'news'], required: true },
    title: { type: String, required: true, maxlength: 500 },
    description: { type: String, default: '', maxlength: 5000 },
    severity: {
        type: String,
        enum: ['critical', 'high', 'medium', 'low', 'info', 'unknown'],
        default: 'unknown'
    },
    publishedAt: { type: Date, default: null },
    url: { type: String, required: true, maxlength: 2048 },
    tags: { type: [String], default: [] },
    cveId: { type: String, default: null, maxlength: 32 },
    cvssScore: { type: Number, min: 0, max: 10, default: null },
    isKev: { type: Boolean, default: false },
    lastSeenAt: { type: Date, required: true }
}, { timestamps: true, versionKey: false });

ThreatIntelRecordSchema.index({ source: 1, externalId: 1 }, { unique: true });
ThreatIntelRecordSchema.index({ type: 1, publishedAt: -1 });
ThreatIntelRecordSchema.index({ isKev: 1, publishedAt: -1 });
ThreatIntelRecordSchema.index({ source: 1, severity: 1, publishedAt: -1 });

module.exports = mongoose.model('ThreatIntelRecord', ThreatIntelRecordSchema);
