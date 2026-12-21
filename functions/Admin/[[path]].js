import { hasAdminSession } from '../_utils/admin-auth.js';

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const isLoginPage = context.request.method === 'GET' && ['/Admin', '/Admin/', '/Admin/index.html'].includes(url.pathname);
  const dashboardPaths = ['/Admin/dashboard', '/Admin/dashboard/', '/Admin/dashboard.html'];
  const isDashboard = dashboardPaths.includes(url.pathname);
  if (!isLoginPage && !isDashboard) return context.next();
  const signedIn = await hasAdminSession(context.request, context.env.ADMIN_SESSION_SECRET);
  if (isLoginPage && !signedIn) return context.next();
  if (isLoginPage && signedIn) return Response.redirect(new URL('/Admin/dashboard', url), 302);
  if (isDashboard && signedIn && url.pathname !== '/Admin/dashboard') {
    return Response.redirect(new URL('/Admin/dashboard', url), 302);
  }

  if (!signedIn) {
    return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>403 · Access denied</title><link rel="stylesheet" href="/functions/styles.css"></head><body><main class="app-shell error-shell error-shell--403"><h1>403</h1><p>This admin page needs an active owner sign-in.</p><div class="error-actions"><a class="main-page-btn" href="/Admin/">Go to Admin sign in</a><a class="main-page-btn" href="/">Go to Main Page</a></div><footer class="footer"><span>Made By Aarham</span><span>CAPTCHA Both</span><span><strong>Copyright 2026 &copy;</strong></span><a href="/">Home</a></footer></main></body></html>`, {
      status: 403,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
    });
  }
  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'no-store');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
