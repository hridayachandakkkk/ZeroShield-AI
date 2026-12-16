const Notification = require('../models/Notification');
const NotificationPreference = require('../models/NotificationPreference');
const User = require('../models/User');
const emailNotifications = require('./emailNotifications');

const SEVERITY_WEIGHT = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function meetsMinimumSeverity(severity, minimum) {
    return (SEVERITY_WEIGHT[severity] ?? 0) >= (SEVERITY_WEIGHT[minimum] ?? 3);
}

async function getPreferences(owner) {
    try {
        return await NotificationPreference.findOneAndUpdate(
            { owner },
            { $setOnInsert: { owner } },
            { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
        ).lean();
    } catch (error) {
        if (error.code !== 11000) throw error;
        return NotificationPreference.findOne({ owner }).lean();
    }
}

async function deliverNotificationEmail(notificationId) {
    const notification = await Notification.findOneAndUpdate(
        { _id: notificationId, emailStatus: 'pending' },
        { $set: { emailStatus: 'sending', emailClaimedAt: new Date() } },
        { returnDocument: 'after' }
    );
    if (!notification) return { sent: false, reason: 'already_claimed_or_not_pending' };
    try {
        const [owner, preferences] = await Promise.all([
            User.findById(notification.owner).select('email').lean(),
            NotificationPreference.findOne({ owner: notification.owner }).lean()
        ]);
        if (!preferences?.emailEnabled ||
            !meetsMinimumSeverity(notification.severity, preferences.minimumSeverity) ||
            !emailNotifications.isEmailConfigured() ||
            !owner?.email) {
            await Notification.updateOne({ _id: notification._id, emailStatus: 'sending' }, { $set: { emailStatus: 'not_requested' } });
            return { sent: false, reason: 'not_configured_or_opted_out' };
        }
        await emailNotifications.sendNotificationEmail({ recipient: owner.email, notification: notification.toObject() });
        await Notification.updateOne(
            { _id: notification._id, emailStatus: 'sending' },
            { $set: { emailStatus: 'sent', emailSentAt: new Date() } }
        );
        return { sent: true };
    } catch (error) {
        await Notification.updateOne(
            { _id: notification._id, emailStatus: 'sending' },
            { $set: { emailStatus: 'failed' } }
        );
        console.error('[NOTIFICATIONS] Email delivery failed:', error.name);
        return { sent: false, reason: 'provider_error' };
    }
}

function scheduleEmail(notificationId) {
    setImmediate(() => {
        deliverNotificationEmail(notificationId).catch((error) => {
            console.error('[NOTIFICATIONS] Email dispatch failed:', error.name);
        });
    });
}

async function deliverNotificationTelegram(notificationId) {
    const notification = await Notification.findOneAndUpdate(
        { _id: notificationId, telegramStatus: 'pending' },
        { $set: { telegramStatus: 'sending', telegramClaimedAt: new Date() } },
        { returnDocument: 'after' }
    );
    if (!notification) return { sent: false, reason: 'already_claimed_or_not_pending' };
    try {
        const preferences = await NotificationPreference.findOne({ owner: notification.owner }).lean();
        const chatId = preferences?.telegramChatId || process.env.TELEGRAM_CHAT_ID;
        const botToken = process.env.TELEGRAM_BOT_TOKEN;
        if (!preferences?.telegramEnabled || !chatId || !botToken) {
            await Notification.updateOne({ _id: notification._id, telegramStatus: 'sending' }, { $set: { telegramStatus: 'not_requested' } });
            return { sent: false, reason: 'not_configured_or_opted_out' };
        }
        const response = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                chat_id: chatId,
                text: `${notification.title}\n${notification.message}`,
                disable_web_page_preview: true
            })
        });
        if (!response.ok) throw new Error(`Telegram delivery returned HTTP ${response.status}`);
        await Notification.updateOne(
            { _id: notification._id, telegramStatus: 'sending' },
            { $set: { telegramStatus: 'sent', telegramSentAt: new Date() } }
        );
        return { sent: true };
    } catch (error) {
        await Notification.updateOne(
            { _id: notification._id, telegramStatus: 'sending' },
            { $set: { telegramStatus: 'failed' } }
        );
        console.error('[NOTIFICATIONS] Telegram delivery failed:', error.name);
        return { sent: false, reason: 'provider_error' };
    }
}

function scheduleTelegram(notificationId) {
    setImmediate(() => {
        deliverNotificationTelegram(notificationId).catch((error) => {
            console.error('[NOTIFICATIONS] Telegram dispatch failed:', error.name);
        });
    });
}

async function createOwnerNotification({
    owner,
    type,
    dedupeKey,
    title,
    message,
    severity = 'info',
    device = null,
    deviceName = 'Unknown device',
    incident = null,
    endpointId = null,
    link,
    io
}) {
    const preferences = await getPreferences(owner);
    if (type === 'endpoint_offline' || type === 'endpoint_reconnected') {
        if (!preferences.endpointOfflineEnabled) return null;
    } else if (type === 'investigation_completed') {
        if (!preferences.investigationCompletedEnabled) return null;
    } else if (!meetsMinimumSeverity(severity, preferences.minimumSeverity)) {
        return null;
    }
    const shouldInApp = preferences.inAppEnabled;
    const shouldEmail = preferences.emailEnabled &&
        meetsMinimumSeverity(severity, preferences.minimumSeverity) &&
        emailNotifications.isEmailConfigured();
    const shouldTelegram = preferences.telegramEnabled &&
        Boolean(process.env.TELEGRAM_BOT_TOKEN) &&
        Boolean(preferences.telegramChatId || process.env.TELEGRAM_CHAT_ID) &&
        meetsMinimumSeverity(severity, preferences.minimumSeverity);
    if (!shouldInApp && !shouldEmail && !shouldTelegram) return null;

    try {
        const notification = await Notification.create({
            owner,
            dedupeKey,
            type,
            title,
            message,
            severity,
            device,
            deviceName,
            incident,
            endpointId,
            link,
            emailStatus: shouldEmail ? 'pending' : 'not_requested'
            ,
            telegramStatus: shouldTelegram ? 'pending' : 'not_requested'
        });
        if (shouldInApp) {
            io?.to(`user:${owner}`).emit('notification:new', notification.toObject());
        }
        if (shouldEmail) scheduleEmail(notification._id);
        if (shouldTelegram) scheduleTelegram(notification._id);
        return notification;
    } catch (error) {
        if (error.code === 11000) return null;
        throw error;
    }
}

async function notifyIncidentCreated({ threat, device, io }) {
    return createOwnerNotification({
        owner: threat.owner,
        type: 'incident_created',
        dedupeKey: `incident-created:${threat._id}`,
        title: `${threat.severity} incident detected`,
        message: `${threat.title} requires owner review.`,
        severity: String(threat.severity).toLowerCase(),
        device: device?._id || threat.device,
        deviceName: device?.hostName || 'Unknown device',
        incident: threat._id,
        link: `/app/threats?incident=${threat._id}`,
        io
    });
}

async function notifyInvestigationCompleted({ analysis, deviceName, io }) {
    if (!analysis.threat) return null;
    return createOwnerNotification({
        owner: analysis.owner,
        type: 'investigation_completed',
        dedupeKey: `investigation-completed:${analysis._id}`,
        title: 'AI incident investigation completed',
        message: analysis.summary,
        severity: String(analysis.riskLevel || 'info').toLowerCase(),
        device: analysis.device,
        deviceName: deviceName || 'Unknown device',
        incident: analysis.threat,
        link: `/app/threats?incident=${analysis.threat}`,
        io
    });
}

async function notifyEndpointPresence({ device, online, occurredAt, io }) {
    return createOwnerNotification({
        owner: device.owner,
        type: online ? 'endpoint_reconnected' : 'endpoint_offline',
        dedupeKey: `endpoint-${online ? 'online' : 'offline'}:${device._id}:${new Date(occurredAt).getTime()}`,
        title: online ? 'Endpoint reconnected' : 'Endpoint went offline',
        message: `${device.hostName || device._id} ${online ? 'reconnected' : 'stopped sending heartbeats'}.`,
        severity: 'medium',
        device: device._id,
        deviceName: device.hostName || 'Unknown device',
        endpointId: String(device._id),
        link: `/app/endpoints?device=${device._id}`,
        io
    });
}

async function notifyIncidentStatus({ threat, previousStatus, newStatus, io }) {
    if (!['Resolved', 'False Positive'].includes(newStatus)) return null;
    const type = newStatus === 'Resolved' ? 'incident_resolved' : 'incident_false_positive';
    return createOwnerNotification({
        owner: threat.owner,
        type,
        dedupeKey: `incident-status:${threat._id}:${newStatus}:${threat.updatedAt?.getTime() || Date.now()}`,
        title: newStatus === 'Resolved' ? 'Incident resolved' : 'Incident marked false positive',
        message: `${threat.title} changed from ${previousStatus} to ${newStatus}.`,
        severity: String(threat.severity).toLowerCase(),
        device: threat.device,
        deviceName: threat.device?.hostName || 'Unknown device',
        incident: threat._id,
        link: `/app/threats?incident=${threat._id}`,
        io
    });
}

async function queuePendingEmails(limit = 50) {
    const pending = await Notification.find({ emailStatus: 'pending' }).sort({ createdAt: 1 }).limit(limit).select('_id').lean();
    for (const item of pending) scheduleEmail(item._id);
    return pending.length;
}

async function queuePendingTelegram(limit = 50) {
    const pending = await Notification.find({ telegramStatus: 'pending' }).sort({ createdAt: 1 }).limit(limit).select('_id').lean();
    for (const item of pending) scheduleTelegram(item._id);
    return pending.length;
}

module.exports = {
    createOwnerNotification,
    deliverNotificationEmail,
    deliverNotificationTelegram,
    getPreferences,
    meetsMinimumSeverity,
    notifyEndpointPresence,
    notifyIncidentCreated,
    notifyIncidentStatus,
    notifyInvestigationCompleted,
    queuePendingEmails,
    queuePendingTelegram
};
