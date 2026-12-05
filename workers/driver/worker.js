/**
 * CSM DRIVE | ULTRA PRO — Cloudflare Worker
 * No npm / no bundler — paste directly into Cloudflare Dashboard
 *
 * REQUIRED ENVIRONMENT VARIABLES:
 *   FIREBASE_PROJECT_ID         — e.g. "csm-drive"
 *   FIREBASE_DB_URL             — e.g. "https://csm-drive-default-rtdb.firebaseio.com"
 *   ALLOWED_UID                 — Firebase Auth user UID
 *   ALLOWED_ORIGIN              — e.g. "https://drive.mohasin.bro.bd"
 *   CLOUDINARY_ACCOUNTS (Secret)— JSON array of Cloudinary accounts
 *
 * OPTIONAL (for Google Drive feature):
 *   GOOGLE_SERVICE_ACCOUNT_EMAIL
 *   GOOGLE_PRIVATE_KEY
 */

const GOOGLE_CERTS_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
const USAGE_THRESHOLD  = 0.70;

/* ══════════════════════════════════════════════════════════════
   STARTUP — validate all required env vars immediately
   ══════════════════════════════════════════════════════════════ */
function checkEnv(env) {
    const required = ['FIREBASE_PROJECT_ID', 'FIREBASE_DB_URL', 'ALLOWED_UID', 'ALLOWED_ORIGIN', 'CLOUDINARY_ACCOUNTS'];
    const missing  = required.filter(k => !env[k]);
    if (missing.length) {
        throw new ConfigError(`Missing required environment variables: ${missing.join(', ')}. Go to Cloudflare Dashboard → Worker → Settings → Variables and add them.`);
    }
    // Validate CLOUDINARY_ACCOUNTS is valid JSON array
    try {
        const arr = JSON.parse(env.CLOUDINARY_ACCOUNTS);
        if (!Array.isArray(arr) || arr.length === 0)
            throw new Error('must be a non-empty array');
        for (const [i, acc] of arr.entries()) {
            const fields = ['id', 'cloud_name', 'api_key', 'api_secret'];
            const missingFields = fields.filter(f => !acc[f]);
            if (missingFields.length)
                throw new Error(`account[${i}] missing fields: ${missingFields.join(', ')}`);
        }
    } catch (e) {
        throw new ConfigError(`CLOUDINARY_ACCOUNTS secret is invalid: ${e.message}. Expected format: [{"id":"account1","cloud_name":"...","api_key":"...","api_secret":"..."}]`);
    }
    // Validate Firebase DB URL format
    if (!env.FIREBASE_DB_URL.startsWith('https://') || !env.FIREBASE_DB_URL.includes('firebaseio.com')) {
        throw new ConfigError(`FIREBASE_DB_URL looks wrong: "${env.FIREBASE_DB_URL}". Expected format: "https://YOUR-PROJECT-default-rtdb.firebaseio.com"`);
    }
}

/* ─── Entry ─────────────────────────────────────────────────── */
export default {
    async fetch(request, env) {
        // remember the caller's Origin for CORS (copy of env, so concurrent requests never mix)
        env = Object.assign({}, env, { __origin: request.headers.get('Origin') || '' });
        if (request.method === 'OPTIONS') return corsPreflightResponse(env);

        // Check all env vars first — return clear error if anything missing
        try { checkEnv(env); }
        catch (e) {
            console.error('[CONFIG ERROR]', e.message);
            return jsonResponse({
                error: e.message,
                hint: 'Fix the environment variables in Cloudflare Dashboard → Worker → Settings → Variables',
                type: 'ConfigError'
            }, 500, env);
        }

        const url  = new URL(request.url);
        const path = url.pathname;

        try {
            if (path.startsWith('/drive/'))          return await handleDrive(request, url, env);
            if (path === '/cloudinary/upload')        return await handleCloudinaryUpload(request, env);
            if (path === '/cloudinary/delete')        return await handleCloudinaryDelete(request, env);
            if (path === '/cloudinary/sync-usage')    return await handleSyncUsage(request, env);
            if (path === '/key')                      return await handleKey(request, env);
            if (path === '/health')                   return await handleHealth(request, env);
        } catch (e) {
            const isKnown = e instanceof AuthError || e instanceof ConfigError || e instanceof AppError;
            console.error('[UNHANDLED]', e.constructor.name, e.message, e.stack || '');
            return jsonResponse({
                error:   e.message || 'Internal server error',
                type:    e.constructor.name || 'Error',
                hint:    isKnown ? undefined : 'Unexpected error — check Cloudflare Worker logs (Observability tab)',
            }, e.status || 500, env);
        }

        return jsonResponse({ error: `Route not found: ${path}`, hint: 'Valid routes: /cloudinary/upload, /cloudinary/delete, /cloudinary/sync-usage, /health' }, 404, env);
    }
};

/* ══════════════════════════════════════════════════════════════
   GET /health  — diagnose all env vars + connectivity
   ══════════════════════════════════════════════════════════════ */
async function handleHealth(request, env) {
    const report = {
        status: 'checking',
        timestamp: new Date().toISOString(),
        checks: {}
    };

    // 1. Env vars
    const required = ['FIREBASE_PROJECT_ID', 'FIREBASE_DB_URL', 'ALLOWED_UID', 'ALLOWED_ORIGIN', 'CLOUDINARY_ACCOUNTS'];
    const optional = ['GOOGLE_SERVICE_ACCOUNT_EMAIL', 'GOOGLE_PRIVATE_KEY', 'MASTER_KEY'];
    report.checks.env_vars = {};
    for (const k of required) {
        report.checks.env_vars[k] = env[k] ? '✅ set' : '❌ MISSING';
    }
    for (const k of optional) {
        report.checks.env_vars[k] = env[k] ? '✅ set' : '⚠️ not set (Drive feature disabled)';
    }

    // 2. CLOUDINARY_ACCOUNTS parse
    try {
        const arr = JSON.parse(env.CLOUDINARY_ACCOUNTS || '[]');
        report.checks.cloudinary_accounts = arr.map((a, i) => ({
            index: i,
            id:         a.id         ? '✅' : '❌ missing id',
            cloud_name: a.cloud_name ? '✅' : '❌ missing cloud_name',
            api_key:    a.api_key    ? '✅' : '❌ missing api_key',
            api_secret: a.api_secret ? '✅' : '❌ missing api_secret',
        }));
    } catch (e) {
        report.checks.cloudinary_accounts = `❌ JSON parse failed: ${e.message}`;
    }

    // 3. Firebase DB reachability (unauthenticated ping)
    try {
        const fbUrl = `${env.FIREBASE_DB_URL}/.json?shallow=true&print=silent`;
        const res = await fetch(fbUrl, { signal: AbortSignal.timeout(5000) });
        report.checks.firebase_db = res.status === 401
            ? '✅ reachable (401 expected without auth)'
            : res.status === 200
            ? '✅ reachable (200 — check DB rules, should require auth)'
            : `⚠️ unexpected status ${res.status}`;
    } catch (e) {
        report.checks.firebase_db = `❌ unreachable: ${e.message} — check FIREBASE_DB_URL`;
    }

    // 4. Google certs reachability
    try {
        const res = await fetch(GOOGLE_CERTS_URL, { signal: AbortSignal.timeout(5000) });
        report.checks.google_certs = res.ok ? '✅ reachable' : `❌ status ${res.status}`;
    } catch (e) {
        report.checks.google_certs = `❌ unreachable: ${e.message}`;
    }

    // 5. Cloudinary reachability (ping first account)
    try {
        const arr = JSON.parse(env.CLOUDINARY_ACCOUNTS || '[]');
        if (arr.length > 0) {
            const a = arr[0];
            const basicAuth = btoa(`${a.api_key}:${a.api_secret}`);
            const res = await fetch(`https://api.cloudinary.com/v1_1/${a.cloud_name}/ping`, {
                headers: { Authorization: `Basic ${basicAuth}` },
                signal: AbortSignal.timeout(5000)
            });
            const data = await res.json().catch(() => ({}));
            report.checks.cloudinary_ping = res.ok && data.status === 'ok'
                ? `✅ account "${a.id}" (${a.cloud_name}) reachable`
                : `❌ account "${a.id}" failed (${res.status}): ${JSON.stringify(data)} — check api_key/api_secret/cloud_name`;
        }
    } catch (e) {
        report.checks.cloudinary_ping = `❌ error: ${e.message}`;
    }

    // Overall status
    const allValues = JSON.stringify(report.checks);
    report.status = allValues.includes('❌') ? 'ERROR' : allValues.includes('⚠️') ? 'WARNING' : 'OK';
    report.hint = report.status === 'OK'
        ? 'All checks passed. If upload still fails, check Firebase Auth rules and ALLOWED_UID.'
        : 'Fix the ❌ items above, then try uploading again.';

    return jsonResponse(report, report.status === 'OK' ? 200 : 500, env);
}

/* ══════════════════════════════════════════════════════════════
   POST /key — returns the master encryption key (owner only)
   Secret MASTER_KEY = any long secret text you choose (24+ chars)
   ══════════════════════════════════════════════════════════════ */
async function handleKey(request, env) {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, env);
    const secret = (env.MASTER_KEY || '').trim();
    if (!secret) return jsonResponse({ error: 'MASTER_KEY secret is not set on the Worker.' }, 501, env);
    if (secret.length < 24) return jsonResponse({ error: 'MASTER_KEY is too short — use at least 24 characters (32+ recommended).' }, 500, env);
    try {
        await verifyFirebaseIdToken(getBearerToken(request), env, { requireOwnerUid: true });
    } catch (e) {
        return jsonResponse({ error: e.message, type: e.constructor.name }, e.status || 401, env);
    }
    // Your secret text -> 32-byte AES-256 key (SHA-256)
    const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret));
    const res = jsonResponse({ key: bufToB64Url(raw).replace(/-/g, '+').replace(/_/g, '/') + '=' }, 200, env);
    res.headers.set('Cache-Control', 'no-store');
    return res;
}

/* ══════════════════════════════════════════════════════════════
   ERROR CLASSES
   ══════════════════════════════════════════════════════════════ */
class AuthError   extends Error { constructor(msg, status) { super(msg); this.status = status; } }
class ConfigError extends Error { constructor(msg)         { super(msg); this.status = 500;    } }
class AppError    extends Error { constructor(msg, status) { super(msg); this.status = status; } }

function getBearerToken(request) {
    const h = request.headers.get('Authorization') || '';
    return h.startsWith('Bearer ') ? h.slice(7) : null;
}

/* ══════════════════════════════════════════════════════════════
   AUTH — Firebase ID token verification (no npm / no jose)
   ══════════════════════════════════════════════════════════════ */
function b64urlDecode(str) {
    str = str.replace(/-/g, '+').replace(/_/g, '/');
    while (str.length % 4) str += '=';
    const bin = atob(str);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
}

function parseJwtParts(token) {
    const parts = token.split('.');
    if (parts.length !== 3) throw new AuthError('Malformed JWT token (expected 3 parts separated by ".")', 401);
    let header, payload;
    try {
        header  = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
        payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    } catch (e) {
        throw new AuthError(`JWT decode failed: ${e.message}`, 401);
    }
    return { header, payload, parts };
}

function extractSpkiFromCert(certDer) {
    const der = new Uint8Array(certDer);
    function readLength(buf, offset) {
        if (buf[offset] < 0x80) return { len: buf[offset], next: offset + 1 };
        const numBytes = buf[offset] & 0x7f;
        let len = 0;
        for (let i = 0; i < numBytes; i++) len = (len << 8) | buf[offset + 1 + i];
        return { len, next: offset + 1 + numBytes };
    }
    function skipTag(buf, offset) {
        offset++;
        const { len, next } = readLength(buf, offset);
        return next + len;
    }
    function enterSeq(buf, offset) {
        offset++;
        const { next } = readLength(buf, offset);
        return next;
    }
    let pos = enterSeq(der, 0);
    pos = enterSeq(der, pos);
    if (der[pos] === 0xa0) pos = skipTag(der, pos);
    pos = skipTag(der, pos); // serialNumber
    pos = skipTag(der, pos); // signature
    pos = skipTag(der, pos); // issuer
    pos = skipTag(der, pos); // validity
    pos = skipTag(der, pos); // subject
    const spkiStart = pos;
    pos = skipTag(der, pos);
    return certDer.slice(spkiStart, pos);
}

function pemCertToDer(pem) {
    const b64 = pem
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, '');
    return b64ToBuf(b64);
}

async function verifyFirebaseIdToken(idToken, env, { requireOwnerUid = true } = {}) {
    if (!idToken) throw new AuthError('No Authorization token provided. Make sure you are logged in.', 401);
    if (!env.FIREBASE_PROJECT_ID) throw new ConfigError('FIREBASE_PROJECT_ID env var is missing');

    let header, payload, parts;
    try {
        ({ header, payload, parts } = parseJwtParts(idToken));
    } catch (e) {
        throw new AuthError(`Token parse error: ${e.message}`, 401);
    }

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp < now)
        throw new AuthError(`Token expired ${Math.round((now - payload.exp) / 60)} min ago. Refresh the page and log in again.`, 401);
    if (payload.iat > now + 300)
        throw new AuthError('Token issued in the future — check your device clock.', 401);
    if (payload.aud !== env.FIREBASE_PROJECT_ID)
        throw new AuthError(`Token audience "${payload.aud}" does not match FIREBASE_PROJECT_ID "${env.FIREBASE_PROJECT_ID}". Check the FIREBASE_PROJECT_ID env var.`, 401);
    if (payload.iss !== `https://securetoken.google.com/${env.FIREBASE_PROJECT_ID}`)
        throw new AuthError(`Token issuer mismatch. Expected "https://securetoken.google.com/${env.FIREBASE_PROJECT_ID}". Got "${payload.iss}"`, 401);
    if (!payload.sub)
        throw new AuthError('Token missing subject (uid). Token may be corrupt.', 401);

    // Fetch Google public certs
    let certs;
    try {
        const certsRes = await fetch(GOOGLE_CERTS_URL, { signal: AbortSignal.timeout(5000) });
        if (!certsRes.ok) throw new Error(`HTTP ${certsRes.status}`);
        certs = await certsRes.json();
    } catch (e) {
        throw new AuthError(`Could not fetch Google verification keys: ${e.message}`, 500);
    }

    const pem = certs[header.kid];
    if (!pem) throw new AuthError(`Unknown signing key id "${header.kid}". Token may be from wrong Firebase project.`, 401);

    // Verify signature
    let publicKey;
    try {
        const certDer = pemCertToDer(pem);
        const spki    = extractSpkiFromCert(certDer);
        publicKey = await crypto.subtle.importKey(
            'spki', spki, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
        );
    } catch (e) {
        throw new AuthError(`Failed to import public key: ${e.message}`, 500);
    }

    let valid;
    try {
        const signingInput = `${parts[0]}.${parts[1]}`;
        const signature    = b64urlDecode(parts[2]);
        valid = await crypto.subtle.verify(
            'RSASSA-PKCS1-v1_5', publicKey, signature, new TextEncoder().encode(signingInput)
        );
    } catch (e) {
        throw new AuthError(`Signature verification error: ${e.message}`, 500);
    }
    if (!valid) throw new AuthError('Invalid token signature. Token may have been tampered with.', 401);

    if (requireOwnerUid && payload.sub !== env.ALLOWED_UID) {
        throw new AuthError(
            `UID mismatch. Token UID "${payload.sub}" does not match ALLOWED_UID "${env.ALLOWED_UID}". ` +
            `Go to Firebase Console → Authentication → Users → copy the UID and update ALLOWED_UID in Cloudflare Worker Settings.`,
            403
        );
    }

    return payload;
}

/* ══════════════════════════════════════════════════════════════
   CLOUDINARY helpers
   ══════════════════════════════════════════════════════════════ */
function getCloudinaryAccounts(env) {
    if (!env.CLOUDINARY_ACCOUNTS)
        throw new ConfigError('CLOUDINARY_ACCOUNTS secret is not set. Go to Cloudflare → Worker → Settings → Variables → Add Secret named CLOUDINARY_ACCOUNTS');
    let accounts;
    try { accounts = JSON.parse(env.CLOUDINARY_ACCOUNTS); }
    catch (e) { throw new ConfigError(`CLOUDINARY_ACCOUNTS is not valid JSON: ${e.message}`); }
    if (!Array.isArray(accounts) || !accounts.length)
        throw new ConfigError('CLOUDINARY_ACCOUNTS must be a non-empty JSON array like [{"id":"account1","cloud_name":"...","api_key":"...","api_secret":"..."}]');
    for (const [i, acc] of accounts.entries()) {
        const missing = ['id','cloud_name','api_key','api_secret'].filter(f => !acc[f]);
        if (missing.length)
            throw new ConfigError(`CLOUDINARY_ACCOUNTS[${i}] is missing fields: ${missing.join(', ')}`);
    }
    return accounts;
}

function pickAccount(accountsConfig, usageData, preferredId) {
    const withRatio = accountsConfig.map(acc => {
        const u       = usageData?.[acc.id] || {};
        const usedMb  = Number(u.used_mb)  || 0;
        const limitMb = Number(u.limit_mb) || 20000;
        const enabled = u.enabled !== false;
        return { ...acc, usedMb, limitMb, enabled, ratio: limitMb > 0 ? usedMb / limitMb : 1 };
    }).filter(a => a.enabled);

    if (!withRatio.length)
        throw new AppError('No enabled Cloudinary accounts found. Check Firebase → cloudinary_accounts → enabled field.', 507);

    if (preferredId) {
        const pref = withRatio.find(a => a.id === preferredId);
        if (!pref) throw new AppError(`Requested account "${preferredId}" not found or not enabled.`, 400);
        if (pref.ratio >= 1) throw new AppError(`Account "${preferredId}" is full (${Math.round(pref.ratio*100)}% used).`, 507);
        return { account: pref, nearCapacity: pref.ratio >= USAGE_THRESHOLD };
    }

    const underThreshold = withRatio.filter(a => a.ratio < USAGE_THRESHOLD);
    if (underThreshold.length) return { account: underThreshold[0], nearCapacity: false };

    const notFull = withRatio.filter(a => a.ratio < 1);
    if (notFull.length) {
        notFull.sort((a, b) => a.ratio - b.ratio);
        return { account: notFull[0], nearCapacity: true };
    }
    throw new AppError('All Cloudinary accounts are full. Add another account to CLOUDINARY_ACCOUNTS secret.', 507);
}

/* ══════════════════════════════════════════════════════════════
   FIREBASE RTDB helpers
   ══════════════════════════════════════════════════════════════ */
async function fbGet(path, idToken, env) {
    if (!env.FIREBASE_DB_URL) throw new ConfigError('FIREBASE_DB_URL env var is missing');
    const res = await fetch(`${env.FIREBASE_DB_URL}/${path}.json?auth=${idToken}`, { signal: AbortSignal.timeout(8000) });
    if (res.status === 401) throw new AppError(`Firebase read forbidden (401) on path "${path}" — check Firebase Realtime Database rules.`, 401);
    if (res.status === 403) throw new AppError(`Firebase read forbidden (403) on path "${path}" — check Firebase Realtime Database rules.`, 403);
    if (!res.ok) throw new AppError(`Firebase read failed on path "${path}": HTTP ${res.status}`, 502);
    return res.json();
}

async function fbIncrement(path, deltaMb, idToken, env) {
    const res = await fetch(`${env.FIREBASE_DB_URL}/${path}.json?auth=${idToken}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ '.sv': { increment: deltaMb } }),
        signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) {
        const body = await res.text().catch(() => '');
        console.error(`Firebase increment failed on "${path}": ${res.status} ${body}`);
    }
}

async function fbSet(path, value, idToken, env) {
    const res = await fetch(`${env.FIREBASE_DB_URL}/${path}.json?auth=${idToken}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(value),
        signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) throw new AppError(`Firebase write failed on "${path}": HTTP ${res.status}`, 502);
}

/* ══════════════════════════════════════════════════════════════
   POST /cloudinary/upload
   ══════════════════════════════════════════════════════════════ */
async function handleCloudinaryUpload(request, env) {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, env);

    const idToken = getBearerToken(request);
    try {
        await verifyFirebaseIdToken(idToken, env, { requireOwnerUid: true });
    } catch (e) {
        console.error('[AUTH FAIL]', e.message);
        return jsonResponse({ error: e.message, type: e.constructor.name, hint: e instanceof ConfigError ? 'Fix environment variables' : 'Re-login or check ALLOWED_UID' }, e.status || 401, env);
    }

    let form;
    try { form = await request.formData(); }
    catch (e) { return jsonResponse({ error: `Could not parse form data: ${e.message}` }, 400, env); }

    const file = form.get('file');
    if (!file || typeof file === 'string')
        return jsonResponse({ error: 'No file field in form data. Expected multipart/form-data with a "file" field.' }, 400, env);

    const accountsConfig = getCloudinaryAccounts(env);
    const preferredId    = (form.get('account') || '').trim() || null;

    let usageData;
    try { usageData = await fbGet('cloudinary_accounts', idToken, env); }
    catch (e) {
        console.error('[FIREBASE READ FAIL]', e.message);
        return jsonResponse({ error: `Firebase error reading usage: ${e.message}`, hint: 'Check Firebase DB URL and rules' }, e.status || 502, env);
    }

    let account, nearCapacity;
    try { ({ account, nearCapacity } = pickAccount(accountsConfig, usageData, preferredId)); }
    catch (e) { return jsonResponse({ error: e.message }, e.status || 507, env); }

    // Upload to Cloudinary
    const timestamp = Math.floor(Date.now() / 1000);
    const signature  = await cloudinarySignature({ timestamp }, account.api_secret);

    const cForm = new FormData();
    cForm.append('file', file, file.name || 'upload');
    cForm.append('api_key', account.api_key);
    cForm.append('timestamp', String(timestamp));
    cForm.append('signature', signature);

    let cRes, cData;
    try {
        cRes  = await fetch(`https://api.cloudinary.com/v1_1/${account.cloud_name}/auto/upload`, {
            method: 'POST', body: cForm, signal: AbortSignal.timeout(60000)
        });
        cData = await cRes.json();
    } catch (e) {
        return jsonResponse({ error: `Cloudinary request failed: ${e.message}`, hint: 'Check cloud_name and network connectivity' }, 502, env);
    }

    if (!cRes.ok) {
        const errMsg = cData?.error?.message || `HTTP ${cRes.status}`;
        console.error('[CLOUDINARY FAIL]', errMsg, JSON.stringify(cData));
        return jsonResponse({
            error: `Cloudinary upload failed: ${errMsg}`,
            cloudinary_response: cData,
            hint: cRes.status === 401
                ? 'Check api_key and api_secret in CLOUDINARY_ACCOUNTS'
                : cRes.status === 400
                ? 'Check cloud_name in CLOUDINARY_ACCOUNTS'
                : 'Check Cloudinary account status'
        }, 502, env);
    }

    // Update usage counter (non-fatal)
    const bytesMb = (cData.bytes || 0) / 1024 / 1024;
    await fbIncrement(`cloudinary_accounts/${account.id}/used_mb`, bytesMb, idToken, env);

    console.log(`[UPLOAD OK] ${file.name} → ${account.cloud_name} (${bytesMb.toFixed(2)} MB)`);
    return jsonResponse({
        secure_url:   cData.secure_url,
        publicId:     cData.public_id,
        resourceType: cData.resource_type,
        bytes:        cData.bytes,
        account:      account.id,
        cloud_name:   account.cloud_name,
        nearCapacity,
    }, 200, env);
}

/* ══════════════════════════════════════════════════════════════
   POST /cloudinary/delete
   ══════════════════════════════════════════════════════════════ */
async function handleCloudinaryDelete(request, env) {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, env);

    const idToken = getBearerToken(request);
    try {
        await verifyFirebaseIdToken(idToken, env, { requireOwnerUid: true });
    } catch (e) {
        return jsonResponse({ error: e.message, type: e.constructor.name }, e.status || 401, env);
    }

    let body;
    try { body = await request.json(); }
    catch (e) { return jsonResponse({ error: `Invalid JSON body: ${e.message}` }, 400, env); }

    const { publicId, account: accountId, resourceType = 'image', sizeMb = 0 } = body;
    if (!publicId) return jsonResponse({ error: 'Missing required field: publicId' }, 400, env);
    if (!accountId) return jsonResponse({ error: 'Missing required field: account' }, 400, env);

    const accountsConfig = getCloudinaryAccounts(env);
    const account = accountsConfig.find(a => a.id === accountId);
    if (!account)
        return jsonResponse({ error: `Account "${accountId}" not found in CLOUDINARY_ACCOUNTS. Available: ${accountsConfig.map(a=>a.id).join(', ')}` }, 400, env);

    const timestamp = Math.floor(Date.now() / 1000);
    const signature  = await cloudinarySignature({ public_id: publicId, timestamp }, account.api_secret);

    const cForm = new FormData();
    cForm.append('public_id', publicId);
    cForm.append('api_key', account.api_key);
    cForm.append('timestamp', String(timestamp));
    cForm.append('signature', signature);

    let cRes, cData;
    try {
        cRes  = await fetch(`https://api.cloudinary.com/v1_1/${account.cloud_name}/${resourceType}/destroy`, { method: 'POST', body: cForm });
        cData = await cRes.json();
    } catch (e) {
        return jsonResponse({ error: `Cloudinary delete request failed: ${e.message}` }, 502, env);
    }

    if (!cRes.ok || (cData.result !== 'ok' && cData.result !== 'not found')) {
        return jsonResponse({
            error: `Cloudinary delete failed: ${cData?.error?.message || `HTTP ${cRes.status}`}`,
            cloudinary_response: cData
        }, 502, env);
    }

    if (sizeMb > 0) await fbIncrement(`cloudinary_accounts/${accountId}/used_mb`, -sizeMb, idToken, env);

    console.log(`[DELETE OK] ${publicId} from ${account.cloud_name}`);
    return jsonResponse({ ok: true, result: cData.result }, 200, env);
}

/* ══════════════════════════════════════════════════════════════
   POST /cloudinary/sync-usage
   ══════════════════════════════════════════════════════════════ */
async function handleSyncUsage(request, env) {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, env);

    const idToken = getBearerToken(request);
    try {
        await verifyFirebaseIdToken(idToken, env, { requireOwnerUid: true });
    } catch (e) {
        return jsonResponse({ error: e.message, type: e.constructor.name }, e.status || 401, env);
    }

    const accountsConfig = getCloudinaryAccounts(env);
    const results = [];

    for (const account of accountsConfig) {
        try {
            const basicAuth = btoa(`${account.api_key}:${account.api_secret}`);
            const uRes  = await fetch(`https://api.cloudinary.com/v1_1/${account.cloud_name}/usage`, {
                headers: { Authorization: `Basic ${basicAuth}` }, signal: AbortSignal.timeout(10000)
            });
            const uData = await uRes.json();
            if (!uRes.ok) throw new Error(`${uData?.error?.message || `HTTP ${uRes.status}`}`);
            const usedMb = (uData.storage?.usage || 0) / 1024 / 1024;
            await fbSet(`cloudinary_accounts/${account.id}/used_mb`, Math.round(usedMb * 100) / 100, idToken, env);
            results.push({ account: account.id, cloud_name: account.cloud_name, used_mb: usedMb, ok: true });
        } catch (e) {
            results.push({ account: account.id, ok: false, error: e.message,
                hint: 'Check api_key, api_secret, cloud_name for this account in CLOUDINARY_ACCOUNTS' });
        }
    }

    return jsonResponse({ results }, 200, env);
}

/* ══════════════════════════════════════════════════════════════
   GOOGLE DRIVE
   ══════════════════════════════════════════════════════════════ */
async function handleDrive(request, url, env) {
    if (!env.GOOGLE_SERVICE_ACCOUNT_EMAIL || !env.GOOGLE_PRIVATE_KEY)
        return jsonResponse({ error: 'Google Drive not configured. Set GOOGLE_SERVICE_ACCOUNT_EMAIL and GOOGLE_PRIVATE_KEY env vars.' }, 501, env);

    const parts   = url.pathname.replace('/drive/', '').split('/');
    const fileId  = parts[0];
    const isThumb = parts[1] === 'thumb';
    if (!fileId) return jsonResponse({ error: 'Missing file ID in /drive/:fileId' }, 400, env);

    const token = url.searchParams.get('token');
    try {
        await verifyFirebaseIdToken(token, env, { requireOwnerUid: false });
    } catch (e) {
        return jsonResponse({ error: e.message, type: e.constructor.name }, e.status || 401, env);
    }

    let gToken;
    try {
        gToken = await getGoogleAccessToken(env.GOOGLE_SERVICE_ACCOUNT_EMAIL, env.GOOGLE_PRIVATE_KEY);
    } catch (e) {
        return jsonResponse({ error: `Google auth failed: ${e.message}`, hint: 'Check GOOGLE_SERVICE_ACCOUNT_EMAIL and GOOGLE_PRIVATE_KEY' }, 500, env);
    }

    if (isThumb) {
        const metaRes = await fetch(`https://www.googleapis.com/drive/v3/files/${fileId}?fields=thumbnailLink`, { headers: { Authorization: `Bearer ${gToken}` } });
        if (!metaRes.ok) return jsonResponse({ error: `Drive metadata error: HTTP ${metaRes.status}` }, 502, env);
        const meta = await metaRes.json();
        if (!meta.thumbnailLink) return jsonResponse({ error: 'No thumbnail available for this file' }, 404, env);
        return Response.redirect(meta.thumbnailLink.replace('=s220', '=s400'), 302);
    }

    const dl = url.searchParams.get('dl') === '1';
    const driveRes = await fetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, { headers: { Authorization: `Bearer ${gToken}` } });
    if (!driveRes.ok) return jsonResponse({ error: `Drive file fetch error: HTTP ${driveRes.status}` }, 502, env);

    const headers = {
        'Content-Type':  driveRes.headers.get('Content-Type') || 'application/octet-stream',
        'Cache-Control': 'private, max-age=3600',
        'Access-Control-Allow-Origin': corsOrigin(env),
    };
    if (dl) headers['Content-Disposition'] = `attachment; filename="${url.searchParams.get('name') || fileId}"`;
    return new Response(driveRes.body, { status: 200, headers });
}

/* ══════════════════════════════════════════════════════════════
   Cloudinary SHA-1 signature
   ══════════════════════════════════════════════════════════════ */
async function cloudinarySignature(params, apiSecret) {
    const toSign  = Object.keys(params).sort().map(k => `${k}=${params[k]}`).join('&') + apiSecret;
    const hashBuf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(toSign));
    return [...new Uint8Array(hashBuf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

/* ══════════════════════════════════════════════════════════════
   Google Service Account → access token
   ══════════════════════════════════════════════════════════════ */
async function getGoogleAccessToken(email, privateKeyPem) {
    privateKeyPem = privateKeyPem.replace(/\\n/g, '\n');
    const now     = Math.floor(Date.now() / 1000);
    const header  = { alg: 'RS256', typ: 'JWT' };
    const payload = { iss: email, scope: 'https://www.googleapis.com/auth/drive.readonly', aud: 'https://oauth2.googleapis.com/token', exp: now + 3600, iat: now };
    const b64u    = obj => btoa(JSON.stringify(obj)).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
    const signingInput = `${b64u(header)}.${b64u(payload)}`;
    const privKey = await crypto.subtle.importKey('pkcs8', pemToDer(privateKeyPem), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    const sig     = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privKey, new TextEncoder().encode(signingInput));
    const jwt     = `${signingInput}.${bufToB64Url(sig)}`;
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${jwt}`
    });
    if (!tokenRes.ok) throw new Error(`Token exchange failed: ${await tokenRes.text()}`);
    return (await tokenRes.json()).access_token;
}

function pemToDer(pem) { return b64ToBuf(pem.replace(/-----BEGIN[^-]+-----/g,'').replace(/-----END[^-]+-----/g,'').replace(/\s+/g,'')); }
function b64ToBuf(b64) { const bin=atob(b64),buf=new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) buf[i]=bin.charCodeAt(i); return buf.buffer; }
function bufToB64Url(buf) { let bin=''; new Uint8Array(buf).forEach(b=>bin+=String.fromCharCode(b)); return btoa(bin).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'); }

/* ══════════════════════════════════════════════════════════════
   Response helpers
   ══════════════════════════════════════════════════════════════ */
/** ALLOWED_ORIGIN may hold several origins separated by commas. The Android app (bundled web
 *  code) runs from https://localhost, so that's always allowed too. */
function corsOrigin(env) {
    const list = String(env?.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
    const extra = ['https://localhost', 'http://localhost', 'capacitor://localhost'];
    const o = env?.__origin || '';
    if (o && (list.includes(o) || extra.includes(o))) return o;
    return list[0] || '*';
}

function corsPreflightResponse(env) {
    return new Response(null, {
        status: 204,
        headers: {
            'Access-Control-Allow-Origin':  corsOrigin(env),
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization',
            'Access-Control-Max-Age':       '86400',
            'Vary': 'Origin',
        }
    });
}
function jsonResponse(obj, status, env) {
    return new Response(JSON.stringify(obj, null, 2), {
        status,
        headers: {
            'Access-Control-Allow-Origin':  corsOrigin(env),
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization',
            'Content-Type': 'application/json',
        }
    });
}
