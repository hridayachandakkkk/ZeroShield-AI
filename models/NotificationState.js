const mongoose = require('mongoose');
const { Schema } = mongoose;

const NotificationStateSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    sourceType: { type: String, enum: ['threat', 'analysis'], required: true },
    sourceId: { type: Schema.Types.ObjectId, required: true },
    readAt: { type: Date, required: true, default: Date.now }
}, { timestamps: true });

NotificationStateSchema.index({ owner: 1, sourceType: 1, sourceId: 1 }, { unique: true });

module.exports = mongoose.model('NotificationState', NotificationStateSchema);
