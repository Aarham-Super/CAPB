import { createRecaptchaAssessment } from './_utils/customer-api.js';

export async function onRequest({ request, env }) {
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405 });

  let body;
  try { body = await request.json(); }
  catch { return json({ error: 'Invalid JSON request.' }, 400); }
  if (!body?.googleToken || !body?.turnstileToken) return json({ error: 'Missing tokens.' }, 400);

  const turnstileSecret = env.TURNSTILE_SECRET || env.TURNSTILE_SSECRET || env.TURNSTILE_sSECRET || env.TURNSLIE_SECRET;
  if (!turnstileSecret || !env.RECAPTCHA_PROJECT_ID || !env.RECAPTCHA_ENTERPRISE_API_KEY) {
    return json({ error: 'Server verification is not configured.' }, 500);
  }

  try {
    const [google, turnstileResponse] = await Promise.all([
      createRecaptchaAssessment(body.googleToken, 'submit', env, request),
      fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        body: new URLSearchParams({ secret: turnstileSecret, response: body.turnstileToken })
      })
    ]);
    if (!turnstileResponse.ok) return json({ error: 'Turnstile verification service unavailable.' }, 502);
    const turnstile = await turnstileResponse.json();
    return json({ google, turnstile });
  } catch {
    return json({ error: 'A verification provider could not be reached.' }, 502);
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}
