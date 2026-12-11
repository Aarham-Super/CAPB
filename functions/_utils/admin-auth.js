const COOKIE_NAME = 'capb_admin_session';
const SESSION_SECONDS = 60 * 60 * 2;
const COOKIE_WARNING_PREFIX = 'DONT_SHARE_THIS_COOKIE_VALUE_THIS_WILL_ALLOW_PEOPLE_TO_LOG_IN_TO_YOUR_ADMIN_PANEL_WITHOUT_PASSWORD_OR_USERNAME__';

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  return Uint8Array.from(atob(base64), character => character.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toBase64Url(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value))));
}

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers } });
}

export function isSameOrigin(request) {
  return request.headers.get('Origin') === new URL(request.url).origin;
}

export async function verifyPassword(input, expected) {
  const encoder = new TextEncoder();
  const [left, right] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(input)),
    crypto.subtle.digest('SHA-256', encoder.encode(expected))
  ]);
  const a = new Uint8Array(left);
  const b = new Uint8Array(right);
  let difference = 0;
  for (let index = 0; index < a.length; index++) difference |= a[index] ^ b[index];
  return difference === 0;
}

export async function makeSession(secret) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ sub: 'The Admin', exp: expires })));
  return `${payload}.${await sign(payload, secret)}`;
}

export async function hasAdminSession(request, secret) {
  if (!secret) return false;
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
  if (!match) return false;
  const value = match[1].startsWith(COOKIE_WARNING_PREFIX) ? match[1].slice(COOKIE_WARNING_PREFIX.length) : match[1];
  const [payload, signature] = value.split('.');
  if (!payload || !signature || await sign(payload, secret) !== signature) return false;
  try {
    const session = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    return session.sub === 'The Admin' && session.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

export const sessionCookie = token => `${COOKIE_NAME}=${COOKIE_WARNING_PREFIX}${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`;
export const expiredSessionCookie = `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
