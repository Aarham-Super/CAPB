const SESSION_COOKIE = 'capb_customer_session';
const SESSION_SECONDS = 60 * 60 * 8;
const COOKIE_WARNING_PREFIX = 'DONT_SHARE_THIS_COOKIE_VALUE_THIS_WILL_ALLOW_PEOPLE_TO_LOG_IN_TO_YOUR_ACCOUNT_WITHOUT_PASSWORD_OR_USERNAME__';
const encoder = new TextEncoder();

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }
  });
}

export function randomToken(bytes = 32) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

export async function digest(value) {
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(value));
  return [...new Uint8Array(hash)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(signature))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

export function hashSignupIp(ipAddress, secret) {
  return sign(`signup-ip:${ipAddress}`, secret);
}

export async function hashPassword(password, salt = randomToken(16)) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: encoder.encode(salt), iterations: 210000, hash: 'SHA-256' }, material, 256);
  return { salt, hash: [...new Uint8Array(bits)].map(byte => byte.toString(16).padStart(2, '0')).join('') };
}

export async function verifyPassword(password, salt, expected) {
  const result = await hashPassword(password, salt);
  let difference = result.hash.length ^ expected.length;
  for (let index = 0; index < result.hash.length; index++) difference |= result.hash.charCodeAt(index) ^ (expected.charCodeAt(index) || 0);
  return difference === 0;
}

export async function createSession(accountId, secret) {
  const payload = btoa(JSON.stringify({ sub: accountId, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${payload}.${await sign(payload, secret)}`;
}

export async function getAccountId(request, secret) {
  if (!secret) return null;
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
  if (!match) return null;
  const value = match[1].startsWith(COOKIE_WARNING_PREFIX) ? match[1].slice(COOKIE_WARNING_PREFIX.length) : match[1];
  const [payload, signature] = value.split('.');
  if (!payload || !signature) return null;
  const expected = await sign(payload, secret);
  let difference = expected.length ^ signature.length;
  for (let index = 0; index < expected.length; index++) difference |= expected.charCodeAt(index) ^ (signature.charCodeAt(index) || 0);
  if (difference !== 0) return null;
  try {
    const padded = payload.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - payload.length % 4) % 4);
    const data = JSON.parse(atob(padded));
    return data.exp > Math.floor(Date.now() / 1000) ? data.sub : null;
  } catch { return null; }
}

export function sessionCookie(token) {
  return `${SESSION_COOKIE}=${COOKIE_WARNING_PREFIX}${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`;
}

export const clearSessionCookie = `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;

export function sameOrigin(request) {
  return request.headers.get('Origin') === new URL(request.url).origin;
}

export async function verifyTurnstile(token, env, remoteIp) {
  const secret = env.TURNSTILE_SECRET || env.TURNSTILE_SSECRET || env.TURNSTILE_sSECRET || env.TURNSLIE_SECRET;
  if (!token || !secret) return false;
  const form = new URLSearchParams({ secret, response: token });
  if (remoteIp) form.set('remoteip', remoteIp);
  const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
  if (!response.ok) return false;
  const result = await response.json();
  return result.success === true;
}

export const RECAPTCHA_SITE_KEY = '6Ld-L0MuAAAAAJ-jndckJGl3SlglqjSxZ2gYZ_IX';

export async function createRecaptchaAssessment(token, action, env, request) {
  if (!token || !env.RECAPTCHA_PROJECT_ID || !env.RECAPTCHA_ENTERPRISE_API_KEY) {
    throw new Error('reCAPTCHA Enterprise is not configured');
  }
  const endpoint = new URL(`https://recaptchaenterprise.googleapis.com/v1/projects/${encodeURIComponent(env.RECAPTCHA_PROJECT_ID)}/assessments`);
  endpoint.searchParams.set('key', env.RECAPTCHA_ENTERPRISE_API_KEY);
  const event = {
    token,
    siteKey: RECAPTCHA_SITE_KEY,
    expectedAction: action,
    userAgent: request.headers.get('User-Agent') || ''
  };
  const remoteIp = request.headers.get('CF-Connecting-IP');
  if (remoteIp) event.userIpAddress = remoteIp;
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event })
  });
  if (!response.ok) throw new Error('reCAPTCHA Enterprise assessment request failed');
  const assessment = await response.json();
  const properties = assessment.tokenProperties || {};
  const score = Number(assessment.riskAnalysis?.score);
  return {
    success: properties.valid === true && properties.action === action && properties.hostname === 'capb.pages.dev' && score >= 0.5,
    score: Number.isFinite(score) ? score : null,
    hostname: properties.hostname || null,
    action: properties.action || null
  };
}

export async function authorizedKey(request, env) {
  const match = (request.headers.get('Authorization') || '').match(/^Bearer\s+(APIKEYCHECK-[A-Za-z0-9_-]{30,80})$/);
  if (!match) return null;
  const keyHash = await digest(match[1]);
  return env.CUSTOMER_DB.prepare(`SELECT id, account_id, daily_limit, site_origin, success_url, failure_url
    FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL`).bind(keyHash).first();
}
