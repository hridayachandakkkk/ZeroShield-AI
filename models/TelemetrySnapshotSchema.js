const mongoose = require('mongoose');
const { Schema } = mongoose;

const NetworkAddressSchema = new Schema({
    address: { type: String, required: true, maxlength: 64 },
    family: { type: String, enum: ['IPv4', 'IPv6'], required: true },
    internal: { type: Boolean, required: true }
}, { _id: false });

const NetworkInterfaceSchema = new Schema({
    name: { type: String, required: true, maxlength: 128 },
    status: { type: String, enum: ['up', 'down', 'unknown'], default: 'unknown' },
    addresses: { type: [NetworkAddressSchema], default: [] }
}, { _id: false });

const ProcessSchema = new Schema({
    name: { type: String, required: true, maxlength: 255 },
    processId: { type: Number, required: true, min: 0 },
    cpuPercent: { type: Number, min: 0, max: 100, default: null },
    memoryBytes: { type: Number, min: 0, default: null },
    startedAt: { type: Date, default: null }
}, { _id: false });

const FirewallProfileSchema = new Schema({
    name: { type: String, required: true, maxlength: 32 },
    enabled: { type: Boolean, required: true }
}, { _id: false });

module.exports = new Schema({
    cpuPercent: { type: Number, min: 0, max: 100, default: null },
    logicalCpuCount: { type: Number, min: 1, default: null },
    memoryTotalBytes: { type: Number, min: 0, default: null },
    memoryUsedBytes: { type: Number, min: 0, default: null },
    memoryAvailableBytes: { type: Number, min: 0, default: null },
    memoryUsagePercent: { type: Number, min: 0, max: 100, default: null },
    diskTotalBytes: { type: Number, min: 0, default: null },
    diskUsedBytes: { type: Number, min: 0, default: null },
    diskAvailableBytes: { type: Number, min: 0, default: null },
    diskUsagePercent: { type: Number, min: 0, max: 100, default: null },
    uptimeSeconds: { type: Number, min: 0, default: null },
    lastBootTime: { type: Date, default: null },
    networkStatus: { type: String, enum: ['connected', 'disconnected', 'unknown'], default: 'unknown' },
    networkInterfaces: { type: [NetworkInterfaceSchema], default: [] },
    defenderAvailable: { type: Boolean, default: null },
    defenderRealTimeProtection: { type: String, enum: ['enabled', 'disabled', 'unavailable'], default: 'unavailable' },
    securityEventLogAvailable: { type: Boolean, default: null },
    failedLogonCount10m: { type: Number, min: 0, default: null },
    firewallStatus: { type: String, enum: ['enabled', 'disabled', 'unavailable'], default: 'unavailable' },
    firewallProfiles: { type: [FirewallProfileSchema], default: undefined },
    processes: { type: [ProcessSchema], default: undefined },
    recordedAt: { type: Date }
}, { _id: false });
