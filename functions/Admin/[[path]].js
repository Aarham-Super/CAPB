import { hasAdminSession } from '../_utils/admin-auth.js';
import { errorPage } from '../_utils/error-page.js';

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
    return errorPage(context, 403, 'This admin page needs an active owner sign-in.');
  }
  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'no-store');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
