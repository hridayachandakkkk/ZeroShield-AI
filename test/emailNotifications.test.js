const test = require('node:test');
const assert = require('node:assert/strict');
const { getApplicationBaseUrl, isEmailConfigured, sendNotificationEmail } = require('../services/emailNotifications');

const emailEnvironment = [
    'APP_BASE_URL',
    'SMTP_HOST',
    'SMTP_PORT',
    'SMTP_FROM',
    'SMTP_USER',
    'SMTP_PASSWORD',
    'SMTP_SECURE'
];

function withEnvironment(values, callback) {
    const previous = Object.fromEntries(emailEnvironment.map((key) => [key, process.env[key]]));
    for (const key of emailEnvironment) delete process.env[key];
    Object.assign(process.env, values);
    try {
        callback();
    } finally {
        for (const key of emailEnvironment) {
            if (previous[key] === undefined) delete process.env[key];
            else process.env[key] = previous[key];
        }
    }
}

test('email requires explicit SMTP configuration and a secure application URL', () => {
    withEnvironment({}, () => {
        assert.equal(isEmailConfigured(), false);
        assert.equal(getApplicationBaseUrl(), null);
    });
    withEnvironment({
        APP_BASE_URL: 'http://public.example.com',
        SMTP_HOST: 'mail.example.com',
        SMTP_PORT: '587',
        SMTP_FROM: 'alerts@example.com',
        SMTP_USER: 'configured-user',
        SMTP_PASSWORD: 'configured-password'
    }, () => {
        assert.equal(isEmailConfigured(), false);
        assert.equal(getApplicationBaseUrl(), null);
    });
    withEnvironment({
        APP_BASE_URL: 'https://app.example.com/',
        SMTP_HOST: 'mail.example.com',
        SMTP_PORT: '587',
        SMTP_FROM: 'alerts@example.com',
        SMTP_USER: 'configured-user',
        SMTP_PASSWORD: 'configured-password'
    }, () => {
        assert.equal(isEmailConfigured(), true);
        assert.equal(getApplicationBaseUrl(), 'https://app.example.com');
    });
});

test('email delivery uses an absolute app link and excludes raw telemetry', async () => {
    await new Promise((resolve, reject) => {
        withEnvironment({ APP_BASE_URL: 'https://app.example.com' }, () => {
            const notification = {
                link: '/app/threats?incident=incident-id',
                title: 'High incident detected',
                message: 'A suspicious process requires review.',
                severity: 'high',
                deviceName: 'workstation-01',
                createdAt: new Date('2025-01-01T00:00:00Z'),
                evidence: { commandLine: 'sensitive raw data' }
            };
            const transport = {
                sendMail: async (message) => {
                    try {
                        assert.equal(message.to, 'owner@example.com');
                        assert.match(message.text, /https:\/\/app\.example\.com\/app\/threats\?incident=incident-id/);
                        assert.doesNotMatch(message.text, /sensitive raw data/);
                        resolve();
                    } catch (error) {
                        reject(error);
                    }
                }
            };
            sendNotificationEmail({ recipient: 'owner@example.com', notification, transport }).catch(reject);
        });
    });

    test('email delivery rejects links that leave the CyberShield origin', async () => {
        await new Promise((resolve, reject) => {
            withEnvironment({ APP_BASE_URL: 'https://app.example.com' }, () => {
                const transport = {
                    sendMail: async () => reject(new Error('External link was sent'))
                };
                sendNotificationEmail({
                    recipient: 'owner@example.com',
                    notification: { link: 'https://untrusted.example/path' },
                    transport
                }).then((result) => {
                    try {
                        assert.deepEqual(result, { sent: false, reason: 'invalid_link' });
                        resolve();
                    } catch (error) {
                        reject(error);
                    }
                }, reject);
            });
        });
    });
});
