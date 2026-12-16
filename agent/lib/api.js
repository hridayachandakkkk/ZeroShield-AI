function normalizeApiUrl(value) {
    let url;
    try {
        url = new URL(value);
    } catch (error) {
        throw new Error('Provide a valid ZeroShield API URL.');
    }

    const isLoopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
        throw new Error('The ZeroShield agent requires HTTPS except when connecting to a local development server.');
    }
    if (url.username || url.password) {
        throw new Error('Credentials must not be embedded in the API URL.');
    }
    return url.toString().replace(/\/+$/, '');
}

async function requestJson(apiUrl, endpoint, { method = 'GET', body, credential, timeoutMs = 10000 } = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const headers = { Accept: 'application/json' };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (credential) headers.Authorization = `Bearer ${credential}`;

        const response = await fetch(new URL(endpoint.replace(/^\/+/, ''), `${apiUrl}/`), {
            method,
            headers,
            body: body === undefined ? undefined : JSON.stringify(body),
            signal: controller.signal,
            redirect: 'error'
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(payload.error || `ZeroShield API returned HTTP ${response.status}.`);
        }
        return payload;
    } finally {
        clearTimeout(timeout);
    }
}

module.exports = { normalizeApiUrl, requestJson };
