const mongoose = require('mongoose');
const { Schema } = mongoose;

const IncidentAuditSchema = new Schema({
    incident: { type: Schema.Types.ObjectId, ref: 'Threat', required: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    actor: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    previousStatus: { type: String, maxlength: 40, default: null },
    newStatus: { type: String, maxlength: 40, default: null },
    action: { type: String, enum: ['status_changed', 'note_added'], required: true },
    note: { type: String, maxlength: 5000, default: null },
    occurredAt: { type: Date, required: true, default: Date.now }
}, { timestamps: true });

IncidentAuditSchema.index({ owner: 1, incident: 1, occurredAt: -1 });

module.exports = mongoose.model('IncidentAudit', IncidentAuditSchema);
