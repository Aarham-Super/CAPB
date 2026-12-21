export async function errorPage(context, code, fallbackMessage = 'The request could not be completed.') {
  const pageUrl = new URL(`/error/${code}.html`, context.request.url);
  try {
    const page = await context.next(new Request(pageUrl, { method: 'GET', headers: context.request.headers }));
    if (page.ok) {
      const headers = new Headers(page.headers);
      headers.set('Cache-Control', 'no-store');
      headers.set('X-Content-Type-Options', 'nosniff');
      return new Response(page.body, { status: code, headers });
    }
  } catch (error) {
    console.error('Could not load custom error page', code, error?.name || 'UnknownError');
  }
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${code} · CAPTCHA Both</title><link rel="stylesheet" href="/site.css"><main class="app-shell error-shell"><h1>${code}</h1><p>${fallbackMessage}</p><a class="main-page-btn" href="/">Main page</a></main>`, {
    status: code,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}
