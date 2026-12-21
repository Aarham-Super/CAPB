import { authorizedKey, createRecaptchaAssessment, digest, json, randomToken } from '../../_utils/customer-api.js';
import { checkRateLimit, readJsonLimited } from '../../_utils/request-guard.js';

const MAX_STATE_LENGTH = 200;

async function readJson(request) {
  try { return { body: await readJsonLimited(request, 24 * 1024) }; }
  catch (error) { return { response: json({ error: error.message, code: error.status === 413 ? 'payload_too_large' : 'invalid_json' }, error.status || 400) }; }
}

async function createCheck(request, env) {
  const key = await authorizedKey(request, env);
  if (!key) return json({ error: 'A valid, active API key is required.' }, 401);
  const parsed = await readJson(request);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  if (!body || (body.state !== undefined && (typeof body.state !== 'string' || body.state.length > MAX_STATE_LENGTH))) {
    return json({ error: `Send JSON with an optional state value of at most ${MAX_STATE_LENGTH} characters.` }, 400);
  }
  const id = randomToken(24);
  const state = body.state || '';
  await env.CUSTOMER_DB.prepare("DELETE FROM api_checks WHERE expires_at < strftime('%Y-%m-%dT00:00:00Z','now','-7 days')").run();
  const inserted = await env.CUSTOMER_DB.prepare(`INSERT INTO api_checks (id, api_key_id, state, success_url, failure_url, expires_at)
    SELECT ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now','+10 minutes')
    WHERE (SELECT COUNT(*) FROM api_checks WHERE api_key_id = ? AND created_at >= strftime('%Y-%m-%dT00:00:00Z','now')) < ?`)
    .bind(id, key.id, state, key.success_url, key.failure_url, key.id, key.daily_limit).run();
  if (!inserted.meta.changes) return json({ error: 'Daily check limit reached.', limit: key.daily_limit }, 429);
  const usage = await env.CUSTOMER_DB.prepare(`SELECT COUNT(*) AS total FROM api_checks
    WHERE api_key_id = ? AND created_at >= strftime('%Y-%m-%dT00:00:00Z','now')`).bind(key.id).first();
  return json({ checkUrl: `https://capb.pages.dev/check/${id}`, expiresIn: 600, remainingToday: Math.max(0, key.daily_limit - usage.total) }, 201);
}

async function verifyProviders(body, env, request) {
  const errors = [];
  const turnstileSecret = env.TURNSTILE_SECRET || env.TURNSTILE_SSECRET || env.TURNSTILE_sSECRET || env.TURNSLIE_SECRET;
  if (!turnstileSecret) throw new Error('Turnstile secret is not configured');
  const [google, turnstileResponse] = await Promise.all([
    createRecaptchaAssessment(body.googleToken, 'capb_check', env, request),
    fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: turnstileSecret, response: body.turnstileToken })
    })
  ]);
  if (!turnstileResponse.ok) throw new Error('Turnstile provider unavailable');
  const turnstile = await turnstileResponse.json();
  if (!google.success) errors.push('recaptcha');
  if (!turnstile.success || turnstile.hostname !== 'capb.pages.dev') errors.push('turnstile');
  return errors;
}

async function verifyCheck(id, request, env) {
  const parsed = await readJson(request);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  if (!body || typeof body.googleToken !== 'string' || typeof body.turnstileToken !== 'string' || body.googleToken.length > 8192 || body.turnstileToken.length > 8192) {
    return json({ error: 'Both CAPTCHA response tokens are required.' }, 400);
  }
  const check = await env.CUSTOMER_DB.prepare(`SELECT c.id, c.api_key_id, c.state, c.success_url, c.failure_url, c.status, c.expires_at
    FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id WHERE c.id = ? AND k.revoked_at IS NULL`).bind(id).first();
  if (!check || check.status || Date.parse(check.expires_at) <= Date.now()) return json({ error: 'This check has expired or has already been used.' }, 410);
  let failedChecks;
  try { failedChecks = await verifyProviders(body, env, request); }
  catch { return json({ error: 'A verification provider could not be reached. Please try again.' }, 502); }

  const status = failedChecks.length ? 'failed' : 'passed';
  const resultCode = randomToken(32);
  const now = new Date().toISOString();
  const update = await env.CUSTOMER_DB.prepare(`UPDATE api_checks SET status = ?, failed_checks = ?, result_hash = ?,
    result_expires_at = ?, result_used_at = NULL WHERE id = ? AND status IS NULL AND expires_at > ?`)
    .bind(status, JSON.stringify(failedChecks), await digest(resultCode), new Date(Date.now() + 5 * 60_000).toISOString(), id, now).run();
  if (!update.meta.changes) return json({ error: 'This check has expired or has already been used.' }, 410);

  const destination = new URL(status === 'passed' ? check.success_url : check.failure_url);
  destination.searchParams.set('capb_result', resultCode);
  return json({ redirectUrl: destination.href });
}

async function exchangeResult(request, env) {
  const key = await authorizedKey(request, env);
  if (!key) return json({ error: 'A valid, active API key is required.' }, 401);
  const parsed = await readJson(request);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  if (!body || typeof body.code !== 'string' || body.code.length > 100) return json({ error: 'A result code is required.' }, 400);
  const hash = await digest(body.code);
  const result = await env.CUSTOMER_DB.prepare(`SELECT c.id, c.state, c.status, c.failed_checks
    FROM api_checks c JOIN api_keys k ON k.id = c.api_key_id
    WHERE c.result_hash = ? AND c.api_key_id = ? AND c.result_used_at IS NULL AND c.result_expires_at > ? AND k.revoked_at IS NULL`)
    .bind(hash, key.id, new Date().toISOString()).first();
  if (!result) return json({ error: 'Result code is invalid, expired, already used, or belongs to another key.' }, 404);
  const used = await env.CUSTOMER_DB.prepare('UPDATE api_checks SET result_used_at = ? WHERE id = ? AND result_used_at IS NULL AND result_expires_at > ?')
    .bind(new Date().toISOString(), result.id, new Date().toISOString()).run();
  if (!used.meta.changes) return json({ error: 'Result code has already been used.' }, 409);
  return json({ status: result.status, failedChecks: JSON.parse(result.failed_checks || '[]'), state: result.state });
}

export async function onRequest({ request, env, params }) {
  if (!env.CUSTOMER_DB) return json({ error: 'Customer database is not configured.' }, 503);
  const parts = (params.path || []).filter(Boolean);
  const route = parts.join('/');
  const rate = await checkRateLimit(request, env, 'api-v1', 120, 60);
  if (!rate.allowed) return json({ error: 'Too many requests. Wait a little and try again.' }, 429, { 'Retry-After': String(rate.retryAfter) });
  if (route === 'checks' && request.method === 'POST') return createCheck(request, env);
  if (route === 'results' && request.method === 'POST') return exchangeResult(request, env);
  if (parts[0] === 'session' && parts[1] && parts.length === 2 && request.method === 'GET') {
    const check = await env.CUSTOMER_DB.prepare(`SELECT c.id, c.expires_at, c.status FROM api_checks c
      JOIN api_keys k ON k.id = c.api_key_id WHERE c.id = ? AND k.revoked_at IS NULL`).bind(parts[1]).first();
    if (!check || check.status || Date.parse(check.expires_at) <= Date.now()) return json({ error: 'This check has expired or has already been used.' }, 410);
    return json({ id: check.id, expiresAt: check.expires_at });
  }
  if (parts[0] === 'session' && parts[1] && parts[2] === 'verify' && request.method === 'POST') return verifyCheck(parts[1], request, env);
  return json({ error: 'Not found.' }, 404);
}
