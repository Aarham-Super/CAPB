import { clearSessionCookie, createRecaptchaAssessment, createSession, digest, getAccountId, hashPassword, hashSignupIp, json, randomToken, sameOrigin, sessionCookie, verifyPassword } from '../../_utils/customer-api.js';

function cookieResponse(accountId, secret) {
  return createSession(accountId, secret).then(token => json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(token) }));
}

function safeCallback(value, origin) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === origin && !url.username && !url.password ? url.href : null;
  } catch { return null; }
}

export async function onRequest({ request, env, params }) {
  const missing = [];
  if (!env.CUSTOMER_DB) missing.push('CUSTOMER_DB');
  if (!(env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET)) missing.push('CUSTOMER_SESSION_SECRET');
  if (!env.RECAPTCHA_PROJECT_ID) missing.push('RECAPTCHA_PROJECT_ID');
  if (!env.RECAPTCHA_ENTERPRISE_API_KEY) missing.push('RECAPTCHA_ENTERPRISE_API_KEY');
  if (missing.length) return json({ error: `Customer API is not configured. Missing: ${missing.join(', ')}.` }, 503);
  if (request.method !== 'GET' && !sameOrigin(request)) return json({ error: 'Request origin rejected.' }, 403);
  const parts = (params.path || []).filter(Boolean);
  const route = parts.join('/');

  if (route === 'register' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Invalid request.' }, 400); }
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!/^[A-Za-z0-9_-]{3,8}$/.test(username)) return json({ error: 'Username must be 3–8 letters, numbers, underscores, or hyphens.' }, 400);
    if (password.length < 8 || password.length > 128) return json({ error: 'Password must be 8–128 characters.' }, 400);
    const clientIp = request.headers.get('CF-Connecting-IP')?.trim();
    if (!clientIp) return json({ error: 'Account creation requires a Cloudflare-verified client IP.' }, 403);
    const signupIpHash = await hashSignupIp(clientIp, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
    const priorAccount = await env.CUSTOMER_DB.prepare('SELECT id FROM customer_accounts WHERE signup_ip_hash = ?').bind(signupIpHash).first();
    if (priorAccount) return json({ error: 'An account has already been created from this IP. Please sign in instead.' }, 409);
    let accountAssessment;
    try { accountAssessment = await createRecaptchaAssessment(body.recaptchaToken, 'capb_account_register', env, request); }
    catch { return json({ error: 'Could not reach the reCAPTCHA assessment service. Try again shortly.' }, 502); }
    if (!accountAssessment.success) return json({ error: 'The account anti-bot check failed. Refresh the page and try again.' }, 400);
    const id = randomToken(18);
    const passwordData = await hashPassword(password);
    try {
      await env.CUSTOMER_DB.prepare('INSERT INTO customer_accounts (id, username, password_salt, password_hash, signup_ip_hash) VALUES (?, ?, ?, ?, ?)')
        .bind(id, username, passwordData.salt, passwordData.hash, signupIpHash).run();
    } catch (error) {
      if (String(error).includes('signup_ip_hash')) return json({ error: 'An account has already been created from this IP. Please sign in instead.' }, 409);
      if (String(error).includes('UNIQUE')) return json({ error: 'That username is already in use.' }, 409);
      throw error;
    }
    return cookieResponse(id, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  }

  if (route === 'login' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Invalid request.' }, 400); }
    let loginAssessment;
    try { loginAssessment = await createRecaptchaAssessment(body.recaptchaToken, 'capb_account_login', env, request); }
    catch { return json({ error: 'Could not reach the reCAPTCHA assessment service. Try again shortly.' }, 502); }
    if (!loginAssessment.success) return json({ error: 'The sign-in anti-bot check failed. Refresh the page and try again.' }, 400);
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const account = await env.CUSTOMER_DB.prepare('SELECT id, password_salt, password_hash FROM customer_accounts WHERE username = ?').bind(username).first();
    const passwordValid = password.length <= 128 && await verifyPassword(password, account?.password_salt || 'not-a-real-account-salt', account?.password_hash || '0'.repeat(64));
    const valid = Boolean(account && passwordValid);
    if (!valid) return json({ error: 'Username or password is incorrect.' }, 401);
    return cookieResponse(account.id, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  }

  if (route === 'logout' && request.method === 'POST') return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie });

  const accountId = await getAccountId(request, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  if (!accountId) return json({ error: 'Sign in required.' }, 401);
  if (route === 'me' && request.method === 'GET') {
    const account = await env.CUSTOMER_DB.prepare('SELECT username, created_at FROM customer_accounts WHERE id = ?').bind(accountId).first();
    return account ? json(account) : json({ error: 'Account not found.' }, 404);
  }

  if (route === 'me' && request.method === 'DELETE') {
    await env.CUSTOMER_DB.prepare('DELETE FROM api_checks WHERE api_key_id IN (SELECT id FROM api_keys WHERE account_id = ?)').bind(accountId).run();
    await env.CUSTOMER_DB.prepare('DELETE FROM api_keys WHERE account_id = ?').bind(accountId).run();
    await env.CUSTOMER_DB.prepare('DELETE FROM customer_accounts WHERE id = ?').bind(accountId).run();
    return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie });
  }

  if (route === 'keys' && request.method === 'GET') {
    const keys = await env.CUSTOMER_DB.prepare(`SELECT id, label, key_prefix, site_origin, daily_limit, created_at, revoked_at,
      (SELECT COUNT(*) FROM api_checks c WHERE c.api_key_id = api_keys.id AND c.created_at >= strftime('%Y-%m-%dT00:00:00Z','now')) AS used_today
      FROM api_keys WHERE account_id = ? ORDER BY created_at DESC`).bind(accountId).all();
    return json({ keys: keys.results || [] });
  }

  if (route === 'keys' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Invalid request.' }, 400); }
    const count = await env.CUSTOMER_DB.prepare('SELECT COUNT(*) AS total FROM api_keys WHERE account_id = ? AND revoked_at IS NULL').bind(accountId).first();
    if (count.total >= 5) return json({ error: 'Each account can have up to 5 active API keys.' }, 409);
    const originUrl = (() => { try { return new URL(body.siteOrigin); } catch { return null; } })();
    const origin = originUrl?.origin;
    if (!originUrl || originUrl.protocol !== 'https:' || originUrl.origin !== body.siteOrigin || originUrl.username || originUrl.password) return json({ error: 'Enter a secure website origin only, such as https://example.com.' }, 400);
    const successUrl = safeCallback(body.successUrl, origin);
    const failureUrl = safeCallback(body.failureUrl, origin);
    if (!successUrl || !failureUrl) return json({ error: 'Success and failure URLs must both be HTTPS pages on the registered website origin.' }, 400);
    const label = typeof body.label === 'string' ? body.label.trim().slice(0, 60) : '';
    const dailyLimit = Number(body.dailyLimit || 100);
    if (!label) return json({ error: 'Enter a name for this key.' }, 400);
    if (!Number.isInteger(dailyLimit) || dailyLimit < 10 || dailyLimit > 5000) return json({ error: 'Daily limit must be between 10 and 5,000 checks.' }, 400);
    const id = randomToken(18);
    const secret = `APIKEYCHECK-${randomToken(32)}`;
    await env.CUSTOMER_DB.prepare(`INSERT INTO api_keys (id, account_id, label, key_hash, key_prefix, site_origin, success_url, failure_url, daily_limit)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(id, accountId, label, await digest(secret), secret.slice(0, 22), origin, successUrl, failureUrl, dailyLimit).run();
    return json({ id, key: secret, message: 'Copy this key now. It will not be shown again.' }, 201);
  }

  if (parts[0] === 'keys' && parts[1] && request.method === 'DELETE') {
    const result = await env.CUSTOMER_DB.prepare(`UPDATE api_keys SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
      WHERE id = ? AND account_id = ? AND revoked_at IS NULL`).bind(parts[1], accountId).run();
    return result.meta.changes ? json({ ok: true }) : json({ error: 'Active API key not found.' }, 404);
  }

  return json({ error: 'Not found.' }, 404);
}
