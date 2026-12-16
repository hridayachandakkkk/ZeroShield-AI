const nodemailer = require('nodemailer');

function getApplicationBaseUrl() {
    try {
        const parsed = new URL(process.env.APP_BASE_URL || '');
        const loopback = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
        if (
            !['http:', 'https:'].includes(parsed.protocol) ||
            (parsed.protocol !== 'https:' && !loopback) ||
            parsed.username ||
            parsed.password ||
            parsed.search ||
            parsed.hash
        ) return null;
        return parsed.toString().replace(/\/+$/, '');
    } catch {
        return null;
    }
}

function isEmailConfigured() {
    const port = Number(process.env.SMTP_PORT);
    return Boolean(
        getApplicationBaseUrl() &&
        process.env.SMTP_HOST &&
        Number.isInteger(port) &&
        port > 0 &&
        port <= 65535 &&
        process.env.SMTP_FROM &&
        process.env.SMTP_USER &&
        process.env.SMTP_PASSWORD
    );
}

function createTransport() {
    if (!isEmailConfigured()) return null;
    return nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT),
        secure: process.env.SMTP_SECURE === 'true',
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASSWORD
        },
        connectionTimeout: 10000,
        greetingTimeout: 10000,
        socketTimeout: 15000
    });
}

async function sendNotificationEmail({ recipient, notification, transport = createTransport() }) {
    const appUrl = getApplicationBaseUrl();
    if (!transport || !appUrl) return { sent: false, reason: 'not_configured' };
    const appOrigin = new URL(appUrl).origin;
    const target = new URL(notification.link, `${appUrl}/`);
    if (target.origin !== appOrigin) return { sent: false, reason: 'invalid_link' };
    await transport.sendMail({
        from: process.env.SMTP_FROM,
        to: recipient,
        subject: `[ZeroShield] ${notification.title}`,
        text: [
            notification.title,
            notification.message,
            `Severity: ${notification.severity}`,
            `Device: ${notification.deviceName}`,
            `Detected: ${new Date(notification.createdAt).toISOString()}`,
            `Open CyberShield: ${target.toString()}`,
            '',
            'This email contains a concise incident notification only. Review details in the authenticated CyberShield workspace.'
        ].join('\n')
    });
    return { sent: true };
}

module.exports = { createTransport, getApplicationBaseUrl, isEmailConfigured, sendNotificationEmail };
