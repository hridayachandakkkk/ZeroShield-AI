const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

function appDataDirectory() {
    if (process.platform === 'win32') {
        if (!process.env.APPDATA || !path.isAbsolute(process.env.APPDATA)) {
            throw new Error('The current Windows user APPDATA directory is unavailable.');
        }
        return process.env.APPDATA;
    }
    return process.env.APPDATA || os.homedir();
}

const STATE_DIRECTORY = path.join(appDataDirectory(), 'ZeroShield');
const CREDENTIAL_FILE = path.join(STATE_DIRECTORY, 'device-credential.dpapi');
const CONFIG_FILE = path.join(STATE_DIRECTORY, 'agent-config.json');

function assertWindows() {
    if (process.platform !== 'win32') {
        throw new Error('The ZeroShield endpoint agent is supported on Windows 10 and Windows 11 only.');
    }
}

function powershell(script, input) {
    const result = spawnSync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'RemoteSigned',
        '-Command',
        script
    ], {
        input,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 10000,
        maxBuffer: 1024 * 1024
    });
    if (result.error) {
        throw new Error(`PowerShell could not access the current-user credential store: ${safeDiagnostic(result.error.message, input)}`);
    }
    if (result.status !== 0) {
        const detail = safeDiagnostic(result.stderr || result.error && result.error.message, input);
        throw new Error(`Windows could not protect or read the agent credential with DPAPI.${detail ? ` ${detail}` : ''}`);
    }
    return result.stdout.trim();
}

function safeDiagnostic(value, secret) {
    if (!value) return '';
    let diagnostic = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
    if (secret) diagnostic = diagnostic.split(String(secret)).join('[redacted]');
    diagnostic = diagnostic.replace(/\b[A-Za-z0-9_-]{32,}\b/g, '[redacted]');
    return diagnostic.slice(0, 400);
}

function quotePowerShellPath(filePath) {
    return filePath.replace(/'/g, "''");
}

function userProfileCheck() {
    const appData = quotePowerShellPath(appDataDirectory());
    return [
        `$expectedAppData = [IO.Path]::GetFullPath('${appData}')`,
        '$currentAppData = [IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData))',
        'if (-not [StringComparer]::OrdinalIgnoreCase.Equals($expectedAppData, $currentAppData)) { throw "APPDATA does not match the current Windows user profile." }'
    ].join('; ');
}

function saveCredential(credential) {
    assertWindows();
    if (typeof credential !== 'string' || !credential.trim()) {
        throw new Error('The device credential returned by enrollment is invalid.');
    }
    fs.mkdirSync(STATE_DIRECTORY, { recursive: true });
    if (fs.existsSync(CREDENTIAL_FILE)) {
        throw new Error('A device credential already exists for this Windows user. It was preserved; do not enroll this installation again.');
    }
    const temporaryFile = `${CREDENTIAL_FILE}.${process.pid}.tmp`;
    const file = quotePowerShellPath(temporaryFile);
    const target = quotePowerShellPath(CREDENTIAL_FILE);
    const script = [
        userProfileCheck(),
        '$secret = [Console]::In.ReadToEnd()',
        '$secure = ConvertTo-SecureString $secret -AsPlainText -Force',
        `$secure | ConvertFrom-SecureString | Set-Content -Encoding Ascii -NoNewline -LiteralPath '${file}'`,
        `Move-Item -LiteralPath '${file}' -Destination '${target}'`
    ].join('; ');
    powershell(script, credential);
}

function loadCredential() {
    assertWindows();
    if (!fs.existsSync(CREDENTIAL_FILE)) {
        throw new Error('No enrolled ZeroShield device credential was found. Enroll this device first.');
    }
    const file = quotePowerShellPath(CREDENTIAL_FILE);
    const script = [
        userProfileCheck(),
        `$secure = Get-Content -Raw -LiteralPath '${file}' | ConvertTo-SecureString`,
        '$pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)',
        'try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }'
    ].join('; ');
    return powershell(script).trim();
}

function saveConfig(config) {
    assertWindows();
    fs.mkdirSync(STATE_DIRECTORY, { recursive: true });
    const temporaryFile = `${CONFIG_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(temporaryFile, `${JSON.stringify(config, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
    fs.renameSync(temporaryFile, CONFIG_FILE);
}

function loadConfig() {
    assertWindows();
    if (!fs.existsSync(CONFIG_FILE)) {
        throw new Error('Agent configuration is missing. Enroll this device first.');
    }
    return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
}

function hasCredentialState() {
    return fs.existsSync(CREDENTIAL_FILE) || fs.existsSync(CONFIG_FILE);
}

module.exports = {
    STATE_DIRECTORY,
    CONFIG_FILE,
    CREDENTIAL_FILE,
    saveCredential,
    loadCredential,
    saveConfig,
    loadConfig,
    hasCredentialState
};
