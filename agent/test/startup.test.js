const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('agent startup fails safely when local enrollment configuration is missing', (t) => {
    const appData = fs.mkdtempSync(path.join(os.tmpdir(), 'zeroshield-startup-'));
    t.after(() => fs.rmSync(appData, { recursive: true, force: true }));

    const result = spawnSync(process.execPath, [
        path.resolve(__dirname, '..', 'index.js'),
        'run'
    ], {
        encoding: 'utf8',
        windowsHide: true,
        env: { ...process.env, APPDATA: appData }
    });

    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}${result.stderr}`, /configuration is missing|supported on Windows/i);
    assert.doesNotMatch(`${result.stdout}${result.stderr}`, /Bearer\s+[A-Za-z0-9_-]{32,}/);
});
