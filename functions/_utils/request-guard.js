import { hashSignupIp } from './customer-api.js';

export async function checkRateLimit(request, env, scope, limit, windowSeconds) {
  const ip = request.headers.get('CF-Connecting-IP')?.trim();
  const secret = env.CUSTOMER_SESSION_SECRET || env.ADMIN_SESSION_SECRET;
  if (!ip || !secret || !env.CUSTOMER_DB) return { allowed: false, retryAfter: windowSeconds };

  const now = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
  const bucketKey = await hashSignupIp(`${scope}:${ip}`, secret);
  const row = await env.CUSTOMER_DB.prepare(`INSERT INTO request_rate_limits (bucket_key, window_start, request_count)
    VALUES (?, ?, 1)
    ON CONFLICT(bucket_key) DO UPDATE SET
      request_count = CASE WHEN request_rate_limits.window_start = excluded.window_start THEN request_rate_limits.request_count + 1 ELSE 1 END,
      window_start = excluded.window_start
    RETURNING request_count`).bind(bucketKey, windowStart).first();

  if (row?.request_count % 64 === 0) {
    await env.CUSTOMER_DB.prepare('DELETE FROM request_rate_limits WHERE window_start < ?').bind(now - 3600).run();
  }
  return { allowed: row?.request_count <= limit, retryAfter: Math.max(1, windowStart + windowSeconds - now) };
}

export async function readJsonLimited(request, maxBytes = 16 * 1024) {
  const length = Number(request.headers.get('Content-Length') || 0);
  if (length > maxBytes) throw Object.assign(new Error('Request body is too large.'), { status: 413 });
  if (!request.body) throw new Error('Request body is empty.');

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw Object.assign(new Error('Request body is too large.'), { status: 413 });
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder().decode(body)); }
  catch { throw new Error('Request body must be valid JSON.'); }
}
