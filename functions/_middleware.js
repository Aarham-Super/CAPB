function forbidden(message) {
  const safeMessage = message.replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>403 · Access denied</title><link rel="stylesheet" href="/functions/styles.css"></head>
<body><main class="app-shell error-shell"><p class="hero__eyebrow">ACCESS RESTRICTED</p><h1>403</h1><p>${safeMessage}</p><div class="error-actions"><a class="main-page-btn" href="/">Go to Main Page</a></div><footer class="footer"><span>Made By Aarham</span><span>CAPTCHA Both</span><span><strong>Copyright 2026 &copy;</strong></span><a href="/legal.html#terms">Terms</a><a href="/legal.html#privacy">Privacy</a></footer></main></body></html>`;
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

function isProtectedPath(pathname) {
  let path;
  try { path = decodeURIComponent(pathname); }
  catch { return true; }
  path = path.replace(/\/{2,}/g, '/').toLowerCase();

  if (path === '/admin' || path.startsWith('/admin/')) return 'admin';
  if (path === '/api/admin' || path.startsWith('/api/admin/')) return 'admin';
  if (path === '/migrations' || path.startsWith('/migrations/')) return 'private';
  if ((path === '/functions' || path.startsWith('/functions/')) && path !== '/functions/styles.css') return 'private';
  return false;
}

export async function onRequest(context) {
  const access = isProtectedPath(new URL(context.request.url).pathname);
  if (!access) return context.next();

  if (access === 'admin') {
    const country = context.request.cf?.country;
    const clientIp = context.request.headers.get('CF-Connecting-IP')?.trim();
    if (!clientIp || country !== 'AU') {
      return forbidden('Admin access is available only from Australia. Requests without a verifiable Cloudflare IP and country are denied.');
    }
    return context.next();
  }

  return forbidden('This path is private and is not available as a public file.');
}
