const mongoose = require('mongoose');

const DeviceEnrollmentCodeSchema = new mongoose.Schema({
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    codeHash: { type: String, required: true, unique: true },
    expiresAt: { type: Date, required: true },
    consumedAt: { type: Date, default: null }
}, { timestamps: true });

DeviceEnrollmentCodeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('DeviceEnrollmentCode', DeviceEnrollmentCodeSchema);
