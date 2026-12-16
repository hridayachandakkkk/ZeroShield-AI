const mongoose = require('mongoose');
const { Schema } = mongoose;

const DetectionRuleSchema = new Schema({
    ruleId: { type: String, required: true, unique: true, maxlength: 64 },
    name: { type: String, required: true, maxlength: 160 },
    category: { type: String, required: true, maxlength: 32 },
    conditions: { type: Schema.Types.Mixed, required: true },
    severity: { type: String, enum: ['Low', 'Medium', 'High', 'Critical'], required: true },
    description: { type: String, required: true, maxlength: 2000 },
    enabled: { type: Boolean, default: true }
}, { timestamps: true });

module.exports = mongoose.model('DetectionRule', DetectionRuleSchema);
