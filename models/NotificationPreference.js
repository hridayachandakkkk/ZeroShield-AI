const mongoose = require('mongoose');
const { Schema } = mongoose;

const NotificationPreferenceSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, unique: true, index: true },
    inAppEnabled: { type: Boolean, default: true },
    emailEnabled: { type: Boolean, default: false },
    minimumSeverity: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'high' },
    endpointOfflineEnabled: { type: Boolean, default: true },
    investigationCompletedEnabled: { type: Boolean, default: true },
    telegramEnabled: { type: Boolean, default: false },
    telegramChatId: { type: String, maxlength: 128, default: '' }
}, { timestamps: true });

module.exports = mongoose.model('NotificationPreference', NotificationPreferenceSchema);
