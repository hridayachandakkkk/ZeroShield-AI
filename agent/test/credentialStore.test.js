const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const childProcess = require('node:child_process');

test('credential storage uses current-user PowerShell DPAPI and preserves existing credentials', (t) => {
    const originalPlatform = process.platform;
    const originalAppData = process.env.APPDATA;
    const originalSpawnSync = childProcess.spawnSync;
    const appData = fs.mkdtempSync(path.join(os.tmpdir(), 'zeroshield-agent-'));
    const credential = 'device-credential-value-1234567890';
    const calls = [];
    let spawnResult = { status: 0, stdout: '', stderr: '' };

    Object.defineProperty(process, 'platform', { configurable: true, value: 'win32' });
    process.env.APPDATA = appData;
    childProcess.spawnSync = (command, args, options) => {
        calls.push({ command, args, options });
        return spawnResult;
    };

    const modulePath = require.resolve('../lib/credentialStore');
    delete require.cache[modulePath];
    const store = require('../lib/credentialStore');

    t.after(() => {
        childProcess.spawnSync = originalSpawnSync;
        delete require.cache[modulePath];
        Object.defineProperty(process, 'platform', { configurable: true, value: originalPlatform });
        if (originalAppData === undefined) delete process.env.APPDATA;
        else process.env.APPDATA = originalAppData;
        fs.rmSync(appData, { recursive: true, force: true });
    });

    assert.equal(store.STATE_DIRECTORY, path.join(appData, 'ZeroShield'));
    store.saveCredential(credential);
    assert.equal(calls[0].options.input, credential);
    assert.match(calls[0].args.join(' '), /ConvertFrom-SecureString/);
    assert.match(calls[0].args.join(' '), /ConvertTo-SecureString/);
    assert.match(calls[0].args.join(' '), /Move-Item/);

    fs.mkdirSync(store.STATE_DIRECTORY, { recursive: true });
    fs.writeFileSync(store.CREDENTIAL_FILE, 'existing-encrypted-credential');
    assert.throws(() => store.saveCredential(credential), /already exists/);
    assert.equal(fs.readFileSync(store.CREDENTIAL_FILE, 'utf8'), 'existing-encrypted-credential');

    spawnResult = { status: 0, stdout: `${credential}\r\n`, stderr: '' };
    assert.equal(store.loadCredential(), credential);
});

test('credential storage reports safe PowerShell diagnostics without exposing credentials', (t) => {
    const originalPlatform = process.platform;
    const originalAppData = process.env.APPDATA;
    const originalSpawnSync = childProcess.spawnSync;
    const appData = fs.mkdtempSync(path.join(os.tmpdir(), 'zeroshield-agent-'));
    const secret = 'device-secret-abcdefghijklmnopqrstuvwxyz012345';

    Object.defineProperty(process, 'platform', { configurable: true, value: 'win32' });
    process.env.APPDATA = appData;
    childProcess.spawnSync = () => ({
        status: 1,
        stdout: '',
        stderr: `DPAPI failure for ${secret}: profile unavailable`
    });

    const modulePath = require.resolve('../lib/credentialStore');
    delete require.cache[modulePath];
    const store = require('../lib/credentialStore');
    t.after(() => {
        childProcess.spawnSync = originalSpawnSync;
        delete require.cache[modulePath];
        Object.defineProperty(process, 'platform', { configurable: true, value: originalPlatform });
        if (originalAppData === undefined) delete process.env.APPDATA;
        else process.env.APPDATA = originalAppData;
        fs.rmSync(appData, { recursive: true, force: true });
    });

    assert.throws(() => store.saveCredential(secret), (error) => {
        assert.match(error.message, /profile unavailable/);
        assert.doesNotMatch(error.message, new RegExp(secret));
        return true;
    });
});
