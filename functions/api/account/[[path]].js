import { clearSessionCookie, createRecaptchaAssessment, createSession, digest, getAccountId, hashPassword, hashSignupIp, json, randomToken, sameOrigin, sessionCookie, verifyPassword } from '../../_utils/customer-api.js';
import { checkRateLimit, readJsonLimited } from '../../_utils/request-guard.js';

function cookieResponse(accountId, secret) {
  return createSession(accountId, secret).then(token => json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(token) }));
}

function safeCallback(value, origin) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === origin && !url.username && !url.password ? url.href : null;
  } catch { return null; }
}

function requestCookie(request, name) {
  const match = (request.headers.get('Cookie') || '').match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match?.[1] || '';
}

function emailIsValid(email) {
  return typeof email === 'string' && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function googleRedirect(request, path) {
  return new URL(path, new URL(request.url).origin).href;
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
  const authRoute = ['register', 'login', 'google/start', 'google/callback'].includes(route);
  const rate = await checkRateLimit(request, env, `account:${route}`, authRoute ? 10 : 90, authRoute ? 900 : 60);
  if (!rate.allowed) return json({ error: 'Too many requests. Wait a little and try again.' }, 429, { 'Retry-After': String(rate.retryAfter) });

  if (route === 'google/start' && request.method === 'GET') {
    if (!env.GOOGLE_CLIENT_ID) return json({ error: 'Google sign-in is not configured.' }, 503);
    const state = randomToken(24);
    const redirectUri = googleRedirect(request, '/api/account/google/callback');
    const authorization = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    authorization.search = new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account'
    }).toString();
    return new Response(null, { status: 302, headers: {
      Location: authorization.href,
      'Cache-Control': 'no-store',
      'Set-Cookie': `capb_google_oauth_state=${state}; Path=/api/account/google; HttpOnly; Secure; SameSite=Lax; Max-Age=600`
    } });
  }

  if (route === 'google/callback' && request.method === 'GET') {
    const url = new URL(request.url);
    try {
    const state = url.searchParams.get('state') || '';
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !state || state !== requestCookie(request, 'capb_google_oauth_state')) {
      return Response.redirect(new URL('/login?google_error=1', url.origin), 303);
    }
    const redirectUri = googleRedirect(request, '/api/account/google/callback');
    const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET,
        code: url.searchParams.get('code') || '', grant_type: 'authorization_code', redirect_uri: redirectUri })
    });
    const tokenData = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok || typeof tokenData.id_token !== 'string') {
      return Response.redirect(new URL('/login?google_error=1', url.origin), 303);
    }
    const verifyResponse = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tokenData.id_token)}`);
    const identity = await verifyResponse.json().catch(() => ({}));
    const email = typeof identity.email === 'string' ? identity.email.trim().toLowerCase() : '';
    if (!verifyResponse.ok || identity.aud !== env.GOOGLE_CLIENT_ID || !['accounts.google.com', 'https://accounts.google.com'].includes(identity.iss) || identity.email_verified !== 'true' || !identity.sub || !emailIsValid(email)) {
      return Response.redirect(new URL('/login?google_error=1', url.origin), 303);
    }
    const existing = await env.CUSTOMER_DB.prepare('SELECT id FROM customer_accounts WHERE google_sub = ? OR email = ?').bind(identity.sub, email).first();
    let accountId = existing?.id;
    if (accountId) {
      await env.CUSTOMER_DB.prepare('UPDATE customer_accounts SET email = ?, google_sub = ? WHERE id = ?').bind(email, identity.sub, accountId).run();
    } else {
      const clientIp = request.headers.get('CF-Connecting-IP')?.trim();
      if (!clientIp) return Response.redirect(new URL('/signup?google_error=1', url.origin), 303);
      const signupIpHash = await hashSignupIp(clientIp, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
      const priorAccount = await env.CUSTOMER_DB.prepare('SELECT id FROM customer_accounts WHERE signup_ip_hash = ?').bind(signupIpHash).first();
      if (priorAccount) return Response.redirect(new URL('/signup?google_error=ip', url.origin), 303);
      accountId = randomToken(18);
      const syntheticUsername = `google_${randomToken(10)}`;
      const randomPassword = await hashPassword(randomToken(32));
      try {
        await env.CUSTOMER_DB.prepare('INSERT INTO customer_accounts (id, username, password_salt, password_hash, signup_ip_hash, email, google_sub, password_set) VALUES (?, ?, ?, ?, ?, ?, ?, 0)')
          .bind(accountId, syntheticUsername, randomPassword.salt, randomPassword.hash, signupIpHash, email, identity.sub).run();
      } catch (error) {
        if (String(error).includes('signup_ip_hash')) return Response.redirect(new URL('/signup?google_error=ip', url.origin), 303);
        throw error;
      }
    }
    const token = await createSession(accountId, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
    const headers = new Headers({ Location: new URL('/api', url.origin).href, 'Cache-Control': 'no-store' });
    headers.append('Set-Cookie', sessionCookie(token));
    headers.append('Set-Cookie', 'capb_google_oauth_state=; Path=/api/account/google; HttpOnly; Secure; SameSite=Lax; Max-Age=0');
    return new Response(null, { status: 303, headers });
    } catch (error) {
      console.error('Google sign-in callback failed', error);
      return Response.redirect(new URL('/login?google_error=1', url.origin), 303);
    }
  }

  if (route === 'register' && request.method === 'POST') {
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message, code: error.status === 413 ? 'payload_too_large' : 'invalid_json' }, error.status || 400); }
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!emailIsValid(email)) return json({ error: 'Enter a valid email address.' }, 400);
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
      const emailName = `email_${randomToken(10)}`;
      await env.CUSTOMER_DB.prepare('INSERT INTO customer_accounts (id, username, password_salt, password_hash, signup_ip_hash, email, password_set) VALUES (?, ?, ?, ?, ?, ?, 1)')
        .bind(id, emailName, passwordData.salt, passwordData.hash, signupIpHash, email).run();
    } catch (error) {
      if (String(error).includes('signup_ip_hash')) return json({ error: 'An account has already been created from this IP. Please sign in instead.' }, 409);
      if (String(error).includes('email')) return json({ error: 'That email is already registered. Please sign in instead.' }, 409);
      if (String(error).includes('UNIQUE')) return json({ error: 'An account with those details already exists.' }, 409);
      throw error;
    }
    return cookieResponse(id, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  }

  if (route === 'login' && request.method === 'POST') {
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message, code: error.status === 413 ? 'payload_too_large' : 'invalid_json' }, error.status || 400); }
    let loginAssessment;
    try { loginAssessment = await createRecaptchaAssessment(body.recaptchaToken, 'capb_account_login', env, request); }
    catch { return json({ error: 'Could not reach the reCAPTCHA assessment service. Try again shortly.' }, 502); }
    if (!loginAssessment.success) return json({ error: 'The sign-in anti-bot check failed. Refresh the page and try again.' }, 400);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const account = await env.CUSTOMER_DB.prepare('SELECT id, password_salt, password_hash FROM customer_accounts WHERE email = ? OR (email IS NULL AND username = ?)').bind(email, email).first();
    const passwordValid = password.length <= 128 && await verifyPassword(password, account?.password_salt || 'not-a-real-account-salt', account?.password_hash || '0'.repeat(64));
    const valid = Boolean(account && passwordValid);
    if (!valid) return json({ error: 'Username or password is incorrect.' }, 401);
    return cookieResponse(account.id, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  }

  if (route === 'logout' && request.method === 'POST') return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie });

  const accountId = await getAccountId(request, env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET);
  if (!accountId) return json({ error: 'Sign in required.' }, 401);
  if (route === 'password' && request.method === 'POST') {
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message, code: error.status === 413 ? 'payload_too_large' : 'invalid_json' }, error.status || 400); }
    if (typeof body.password !== 'string' || body.password.length < 8 || body.password.length > 128) return json({ error: 'Password must be 8–128 characters.' }, 400);
    const passwordData = await hashPassword(body.password);
    await env.CUSTOMER_DB.prepare('UPDATE customer_accounts SET password_salt = ?, password_hash = ?, password_set = 1 WHERE id = ?')
      .bind(passwordData.salt, passwordData.hash, accountId).run();
    return json({ ok: true });
  }
  if (route === 'me' && request.method === 'GET') {
    const account = await env.CUSTOMER_DB.prepare('SELECT email, username, password_set, created_at FROM customer_accounts WHERE id = ?').bind(accountId).first();
    return account ? json(account) : json({ error: 'Account not found.' }, 404);
  }

  if (route === 'stats' && request.method === 'GET') {
    const stats = await env.CUSTOMER_DB.prepare(`SELECT
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ?) AS total,
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ? AND c.status = 'passed') AS passed,
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ? AND c.status = 'failed') AS failed,
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ? AND c.status = 'failed' AND instr(COALESCE(c.failed_checks, ''), 'recaptcha') > 0) AS recaptchaFailed,
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ? AND c.status = 'failed' AND instr(COALESCE(c.failed_checks, ''), 'turnstile') > 0) AS turnstileFailed,
      (SELECT COUNT(*) FROM api_keys WHERE account_id = ? AND revoked_at IS NULL) AS activeKeys,
      (SELECT COUNT(*) FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE k.account_id = ? AND c.created_at >= strftime('%Y-%m-%dT00:00:00Z','now')) AS checksToday`)
      .bind(accountId, accountId, accountId, accountId, accountId, accountId, accountId).first();
    return json(stats || { total: 0, passed: 0, failed: 0, recaptchaFailed: 0, turnstileFailed: 0, activeKeys: 0, checksToday: 0 });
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
    const account = await env.CUSTOMER_DB.prepare('SELECT password_set FROM customer_accounts WHERE id = ?').bind(accountId).first();
    if (!account?.password_set) return json({ error: 'Set an account password before creating API keys.' }, 403);
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message, code: error.status === 413 ? 'payload_too_large' : 'invalid_json' }, error.status || 400); }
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
