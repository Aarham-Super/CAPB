export async function onRequest({ request, params }) {
  const remainder = params.path;
  const target = remainder ? `/Admin/${remainder}` : '/Admin/';
  return Response.redirect(new URL(target, request.url), 302);
}
