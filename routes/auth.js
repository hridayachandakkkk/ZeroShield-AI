const express = require('express');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');
const User = require('../models/User');
const { JWT_SECRET } = require('../middleware/userAuth');
const { recordSecurityLogSafely } = require('../services/securityLogs');

const router = express.Router();
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeEmail(email) {
    return email.trim().toLowerCase();
}

function emailLookup(email) {
    const escapedEmail = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return { email: new RegExp(`^${escapedEmail}$`, 'i') };
}

function validateCredentials(body, includeName = false) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return { error: 'Request body must be a JSON object.' };
    }

    const { name, email, password } = body;
    if (includeName && (typeof name !== 'string' || !name.trim())) {
        return { error: 'Name is required.' };
    }
    if (typeof email !== 'string' || !EMAIL_PATTERN.test(email.trim())) {
        return { error: 'A valid email address is required.' };
    }
    if (typeof password !== 'string' || password.length === 0) {
        return { error: 'Password is required.' };
    }

    return {
        name: typeof name === 'string' ? name.trim() : undefined,
        email: normalizeEmail(email),
        password
    };
}

function databaseUnavailable(res, error) {
    console.error('[AUTH] MongoDB operation failed:', error.message);
    return res.status(503).json({
        error: 'Authentication service is temporarily unavailable. Please try again later.'
    });
}

function handleDatabaseError(err, res) {
    if (err.code === 11000) {
        return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    if (err.name === 'ValidationError') {
        return res.status(400).json({ error: err.message });
    }
    if (
        mongoose.connection.readyState !== 1 ||
        err.name === 'MongooseServerSelectionError' ||
        err.name === 'MongoNetworkError' ||
        err.name === 'MongooseError'
    ) {
        return databaseUnavailable(res, err);
    }

    console.error('[AUTH] Unexpected authentication error:', err.message);
    return res.status(500).json({ error: 'Authentication request failed.' });
}

function isDatabaseReady(res) {
    if (!JWT_SECRET) {
        res.status(503).json({ error: 'Authentication is not configured on this server.' });
        return false;
    }
    if (mongoose.connection.readyState === 1) return true;

    res.status(503).json({
        error: 'Authentication service is temporarily unavailable. Please try again later.'
    });
    return false;
}

router.post('/signup', async (req, res) => {
    const credentials = validateCredentials(req.body, true);
    if (credentials.error) {
        return res.status(400).json({ error: credentials.error });
    }
    if (!isDatabaseReady(res)) return;

    try {
        const existingUser = await User.findOne(emailLookup(credentials.email));
        if (existingUser) {
            return res.status(409).json({ error: 'An account with this email already exists.' });
        }

        const user = new User({
            name: credentials.name,
            email: credentials.email,
            password: credentials.password,
            role: 'admin'
        });
        await user.save();

        await recordSecurityLogSafely({
            owner: user._id,
            sourceType: 'auth',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'auth',
            severity: 'informational',
            eventType: 'auth.account.created',
            source: 'Authentication',
            description: 'An administrator account was created.',
            occurredAt: new Date(),
            sourceIP: req.ip,
            detectionMethod: 'Account registration',
            responseStatus: 'not_applicable',
            sourceKind: 'LIVE'
        }, req.app.get('io'), 'Account registration');

        const token = jwt.sign({ id: user._id, role: user.role }, JWT_SECRET, { expiresIn: '1d' });
        return res.status(201).json({
            token,
            user: { name: user.name, email: user.email, role: user.role }
        });
    } catch (err) {
        return handleDatabaseError(err, res);
    }
});

router.post('/login', async (req, res) => {
    const credentials = validateCredentials(req.body);
    if (credentials.error) {
        return res.status(400).json({ error: credentials.error });
    }
    if (!isDatabaseReady(res)) return;

    try {
        const user = await User.findOne(emailLookup(credentials.email));
        if (!user || !(await user.comparePassword(credentials.password))) {
            if (user) {
                await recordSecurityLogSafely({
                    owner: user._id,
                    sourceType: 'auth',
                    sourceId: new mongoose.Types.ObjectId().toString(),
                    category: 'auth',
                    severity: 'medium',
                    eventType: 'auth.login.failed',
                    source: 'Authentication',
                    description: 'A sign-in attempt for this account failed password verification.',
                    occurredAt: new Date(),
                    sourceIP: req.ip,
                    detectionMethod: 'Password authentication',
                    responseStatus: 'not_applicable',
                    sourceKind: 'LIVE'
                }, req.app.get('io'), 'Failed sign-in');
            }
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        await recordSecurityLogSafely({
            owner: user._id,
            sourceType: 'auth',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'auth',
            severity: 'informational',
            eventType: 'auth.login.succeeded',
            source: 'Authentication',
            description: 'An administrator signed in successfully.',
            occurredAt: new Date(),
            sourceIP: req.ip,
            detectionMethod: 'Password authentication',
            responseStatus: 'not_applicable',
            sourceKind: 'LIVE'
        }, req.app.get('io'), 'Successful sign-in');

        const token = jwt.sign({ id: user._id, role: user.role }, JWT_SECRET, { expiresIn: '1d' });
        return res.status(200).json({
            token,
            user: { name: user.name, email: user.email, role: user.role }
        });
    } catch (err) {
        return handleDatabaseError(err, res);
    }
});

module.exports = router;
