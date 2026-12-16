const express = require('express');
const mongoose = require('mongoose');
const Notification = require('../models/Notification');
const NotificationPreference = require('../models/NotificationPreference');
const { requireUser } = require('../middleware/userAuth');
const { getPreferences } = require('../services/notifications');

const router = express.Router();
router.use(requireUser);

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Notification storage is temporarily unavailable.' });
    return false;
}

function parseBoundedInteger(value, fallback, maximum) {
    if (value === undefined) return fallback;
    if (!/^[1-9]\d*$/.test(String(value))) return null;
    const parsed = Number(value);
    return parsed <= maximum ? parsed : null;
}

router.get('/', async (req, res) => {
    if (!databaseReady(res)) return;
    const page = parseBoundedInteger(req.query.page, 1, 100000);
    const limit = parseBoundedInteger(req.query.limit, 50, 100);
    if (page === null || limit === null) return res.status(400).json({ error: 'Invalid pagination values.' });
    try {
        const preferences = await getPreferences(req.userId);
        if (!preferences.inAppEnabled) {
            return res.json({ items: [], page, limit, total: 0, unreadCount: 0 });
        }
        const filter = { owner: req.userId };
        const [items, total, unreadCount] = await Promise.all([
            Notification.find(filter).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit)
                .populate('device', 'hostName')
                .lean(),
            Notification.countDocuments(filter),
            Notification.countDocuments({ ...filter, readAt: null })
        ]);
        return res.json({
            items: items.map((item) => ({
                ...item,
                id: String(item._id),
                timestamp: item.createdAt,
                read: Boolean(item.readAt)
            })),
            page,
            limit,
            total,
            unreadCount
        });
    } catch (error) {
        console.error('[NOTIFICATIONS] Retrieval failed:', error.message);
        return res.status(500).json({ error: 'Notifications could not be loaded.' });
    }
});

router.get('/preferences', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        return res.json(await getPreferences(req.userId));
    } catch (error) {
        console.error('[NOTIFICATIONS] Preference retrieval failed:', error.message);
        return res.status(500).json({ error: 'Notification preferences could not be loaded.' });
    }
});

router.put('/preferences', async (req, res) => {
    if (!databaseReady(res)) return;
    const body = req.body || {};
    const booleanFields = [
        'inAppEnabled',
        'emailEnabled',
        'endpointOfflineEnabled',
        'investigationCompletedEnabled',
        'telegramEnabled'
    ];
    for (const field of booleanFields) {
        if (body[field] !== undefined && typeof body[field] !== 'boolean') {
            return res.status(400).json({ error: `${field} must be a boolean.` });
        }
    }
    if (body.minimumSeverity !== undefined &&
        !['low', 'medium', 'high', 'critical'].includes(body.minimumSeverity)) {
        return res.status(400).json({ error: 'minimumSeverity is invalid.' });
    }
    if (body.telegramChatId !== undefined &&
        (typeof body.telegramChatId !== 'string' || body.telegramChatId.length > 128)) {
        return res.status(400).json({ error: 'telegramChatId is invalid.' });
    }
    const updates = Object.fromEntries(
        [...booleanFields, 'minimumSeverity', 'telegramChatId']
            .filter((field) => body[field] !== undefined)
            .map((field) => [field, body[field]])
    );
    if (!Object.keys(updates).length) return res.status(400).json({ error: 'Provide at least one preference to update.' });
    try {
        const preferences = await NotificationPreference.findOneAndUpdate(
            { owner: req.userId },
            { $set: updates, $setOnInsert: { owner: req.userId } },
            { upsert: true, returnDocument: 'after', runValidators: true, setDefaultsOnInsert: true }
        ).lean();
        return res.json(preferences);
    } catch (error) {
        console.error('[NOTIFICATIONS] Preference update failed:', error.message);
        return res.status(500).json({ error: 'Notification preferences could not be updated.' });
    }
});

router.post('/read-all', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const result = await Notification.updateMany(
            { owner: req.userId, readAt: null },
            { $set: { readAt: new Date() } }
        );
        return res.json({ read: true, updated: result.modifiedCount || 0 });
    } catch (error) {
        console.error('[NOTIFICATIONS] Mark-all-read failed:', error.message);
        return res.status(500).json({ error: 'Notifications could not be marked as read.' });
    }
});

router.post('/read', async (req, res) => {
    const id = req.body && req.body.id;
    if (typeof id !== 'string' || !mongoose.isValidObjectId(id)) {
        return res.status(400).json({ error: 'Notification id is invalid.' });
    }
    if (!databaseReady(res)) return;
    try {
        const notification = await Notification.findOneAndUpdate(
            { _id: id, owner: req.userId },
            { $set: { readAt: new Date() } },
            { returnDocument: 'after' }
        ).select('_id readAt');
        if (!notification) return res.status(404).json({ error: 'Notification not found.' });
        return res.json({ id: String(notification._id), read: true, readAt: notification.readAt });
    } catch (error) {
        console.error('[NOTIFICATIONS] Read-state update failed:', error.message);
        return res.status(500).json({ error: 'Notification state could not be updated.' });
    }
});

module.exports = router;
