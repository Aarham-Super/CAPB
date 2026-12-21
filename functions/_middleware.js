import { errorPage } from './_utils/error-page.js';

function forbidden(message) {
  const safeMessage = message.replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>403 · Access denied</title><link rel="stylesheet" href="/site.css"></head>
<body><main class="app-shell error-shell error-shell--403"><p class="hero__eyebrow">ACCESS RESTRICTED</p><h1>403</h1><p>${safeMessage}</p><div class="error-actions"><a class="main-page-btn" href="/">Go to Main Page</a></div><footer class="footer"><span>Made By Aarham</span><span>CAPTCHA Both</span><span><strong>Copyright 2026 &copy;</strong></span><a href="/legal.html#terms">Terms</a><a href="/legal.html#privacy">Privacy</a></footer></main></body></html>`;
  return new Response(html, {
    status: 403,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    }
  });
}

function overloaded() {
  return new Response('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>503 · Temporarily unavailable</title><link rel="stylesheet" href="/site.css"></head><body><main class="app-shell error-shell"><h1>503</h1><p>CAPB is temporarily busy or unavailable. Please wait a moment and try again.</p><div class="error-actions"><a class="main-page-btn" href="/">Go to Main Page</a></div></main></body></html>', {
    status: 503,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Retry-After': '30' }
  });
}

async function continueSafely(context) {
  try { return await context.next(); }
  catch (error) {
    console.error('CAPB request failed', error?.name || 'UnknownError');
    return errorPage(context, 503, 'CAPB is temporarily busy or unavailable. Please try again shortly.');
  }
}

function normalizedPath(pathname) {
  try { return decodeURIComponent(pathname).replace(/\/{2,}/g, '/'); }
  catch { return null; }
}

function isProtectedPath(pathname) {
  const path = pathname?.toLowerCase();
  if (!path) return 'private';

  if (path === '/admin' || path.startsWith('/admin/')) return 'admin';
  if (path === '/api/admin' || path.startsWith('/api/admin/')) return 'admin';
  if (path === '/migrations' || path.startsWith('/migrations/')) return 'private';
  if (path === '/functions' || path.startsWith('/functions/')) return 'private';
  return false;
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const pathname = normalizedPath(url.pathname);
  const access = isProtectedPath(pathname);
  if (!access) return continueSafely(context);

  if (access === 'admin') {
    const country = context.request.cf?.country;
    const clientIp = context.request.headers.get('CF-Connecting-IP')?.trim();
    if (!clientIp || country !== 'AU') {
      return errorPage(context, 403, 'Admin access is restricted to Australia.');
    }
    if (pathname.toLowerCase() === '/admin' || pathname.toLowerCase().startsWith('/admin/')) {
      let canonicalPath = `/Admin${pathname.slice(6)}`;
      if (!pathname.slice(6)) canonicalPath += '/';
      if (canonicalPath !== url.pathname) {
        return Response.redirect(new URL(`${canonicalPath}${url.search}`, url.origin), 302);
      }
    }
    return continueSafely(context);
  }

  return errorPage(context, 403, 'This path is private and is not available as a public file.');
}
