const mongoose = require('mongoose');
const { Schema } = mongoose;

const NotificationSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    dedupeKey: { type: String, required: true, maxlength: 300 },
    type: {
        type: String,
        enum: ['incident_created', 'investigation_completed', 'endpoint_offline', 'endpoint_reconnected', 'incident_resolved', 'incident_false_positive'],
        required: true,
        index: true
    },
    title: { type: String, required: true, maxlength: 200 },
    message: { type: String, required: true, maxlength: 1000 },
    severity: { type: String, enum: ['info', 'low', 'medium', 'high', 'critical'], default: 'info', index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', default: null, index: true },
    deviceName: { type: String, maxlength: 255, default: 'Unknown device' },
    incident: { type: Schema.Types.ObjectId, ref: 'Threat', default: null, index: true },
    endpointId: { type: String, maxlength: 128, default: null },
    link: { type: String, required: true, maxlength: 500 },
    readAt: { type: Date, default: null, index: true },
    emailStatus: { type: String, enum: ['not_requested', 'pending', 'sending', 'sent', 'failed'], default: 'not_requested' },
    emailClaimedAt: { type: Date, default: null },
    emailSentAt: { type: Date, default: null }
    ,
    telegramStatus: { type: String, enum: ['not_requested', 'pending', 'sending', 'sent', 'failed'], default: 'not_requested' },
    telegramClaimedAt: { type: Date, default: null },
    telegramSentAt: { type: Date, default: null }
}, { timestamps: true });

NotificationSchema.index({ owner: 1, dedupeKey: 1 }, { unique: true });
NotificationSchema.index({ owner: 1, createdAt: -1 });
NotificationSchema.index({ owner: 1, readAt: 1, createdAt: -1 });

module.exports = mongoose.model('Notification', NotificationSchema);
