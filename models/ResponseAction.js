const mongoose = require('mongoose');
const { Schema } = mongoose;

const ResponseActionSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    incident: { type: Schema.Types.ObjectId, ref: 'Threat', default: null, index: true },
    action: {
        type: String,
        enum: ['notify_owner', 'run_security_check', 'approved_defender_scan', 'approved_security_config_change', 'recommend_isolation'],
        required: true,
        index: true
    },
    status: {
        type: String,
        enum: ['Recommended', 'Pending approval', 'Approved', 'Executing', 'Completed', 'Failed', 'Cancelled'],
        default: 'Recommended',
        index: true
    },
    target: { type: String, maxlength: 240, default: null },
    rationale: { type: String, maxlength: 4000, required: true },
    rollbackInstructions: { type: String, maxlength: 4000, default: '' },
    approvalRequired: { type: Boolean, default: true },
    approvedAt: { type: Date, default: null },
    approvedBy: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    executionStartedAt: { type: Date, default: null },
    executionCompletedAt: { type: Date, default: null },
    executionResult: { type: String, maxlength: 4000, default: null },
    timeoutAt: { type: Date, default: null },
    auditKey: { type: String, maxlength: 300, required: true, unique: true }
}, { timestamps: true });

ResponseActionSchema.index({ owner: 1, createdAt: -1 });
ResponseActionSchema.index({ owner: 1, device: 1, status: 1 });

module.exports = mongoose.model('ResponseAction', ResponseActionSchema);
