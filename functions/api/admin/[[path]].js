import { expiredSessionCookie, hasAdminSession, isSameOrigin, json, makeSession, sessionCookie, verifyPassword } from '../../_utils/admin-auth.js';
import { checkRateLimit, readJsonLimited } from '../../_utils/request-guard.js';

export async function onRequest(context) {
  const { request, env } = context;
  const route = new URL(request.url).pathname.replace(/\/$/, '').split('/').pop();

  if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.ADMIN_SESSION_SECRET || !env.SITE_CONTENT) {
    return json({ error: 'Admin is not configured. Add ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_SESSION_SECRET, and the SITE_CONTENT KV binding.' }, 503);
  }

  if (request.method !== 'GET' && !isSameOrigin(request)) return json({ error: 'Request origin rejected.' }, 403);
  const rate = await checkRateLimit(request, env, `admin:${route}`, route === 'login' ? 10 : 90, route === 'login' ? 900 : 60);
  if (!rate.allowed) return json({ error: 'Too many requests. Wait a little and try again.' }, 429, { 'Retry-After': String(rate.retryAfter) });

  if (route === 'login' && request.method === 'POST') {
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message }, error.status || 400); }
    if (typeof body.username !== 'string' || body.username.length > 128 || typeof body.password !== 'string' || body.password.length > 256) {
      return json({ error: 'Username or password is incorrect.' }, 401);
    }
    const [validUsername, validPassword] = await Promise.all([
      verifyPassword(body.username, env.ADMIN_USERNAME),
      verifyPassword(body.password, env.ADMIN_PASSWORD)
    ]);
    if (!validUsername || !validPassword) return json({ error: 'Username or password is incorrect.' }, 401);
    return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(await makeSession(env.ADMIN_SESSION_SECRET)) });
  }

  if (!await hasAdminSession(request, env.ADMIN_SESSION_SECRET)) return json({ error: 'Sign in required.' }, 401);

  if (route === 'logout' && request.method === 'POST') {
    return json({ ok: true }, 200, { 'Set-Cookie': expiredSessionCookie });
  }

  if (route === 'content' && request.method === 'GET') {
    const saved = await env.SITE_CONTENT.get('site-content-v1', 'json');
    if (saved) return json(saved);
    const banner = await env.SITE_CONTENT.get('announcement-banner') || '';
    return json({ banner, headline: '', intro: '', theme: 'original', seasonalMessage: '' });
  }

  if (route === 'content' && request.method === 'PUT') {
    let body;
    try { body = await readJsonLimited(request); } catch (error) { return json({ error: error.message }, error.status || 400); }
    const current = await env.SITE_CONTENT.get('site-content-v1', 'json') || {};
    const limits = { banner: 300, headline: 15, intro: 500, project1Title: 120, project1Description: 500, project2Title: 120, project2Description: 500, project3Title: 120, project3Description: 500, seasonalMessage: 240 };
    const content = { ...current };
    for (const [field, limit] of Object.entries(limits)) {
      if (Object.hasOwn(body, field) && (typeof body[field] !== 'string' || body[field].length > limit)) {
        return json({ error: `${field} must be text with at most ${limit} characters.` }, 400);
      }
      if (Object.hasOwn(body, field)) content[field] = body[field].trim();
    }
    const allowedThemes = ['original', 'ocean', 'sunset', 'winter', 'holiday', 'spring'];
    if (Object.hasOwn(body, 'theme')) {
      if (!allowedThemes.includes(body.theme)) return json({ error: 'Choose one of the available themes.' }, 400);
      content.theme = body.theme;
    }
    content.theme ||= 'original';
    for (const field of Object.keys(limits)) content[field] ??= '';
    await env.SITE_CONTENT.put('site-content-v1', JSON.stringify(content));
    return json({ ok: true });
  }

  return json({ error: 'Not found.' }, 404);
}
