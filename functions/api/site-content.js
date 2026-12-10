import { json } from '../_utils/admin-auth.js';

export async function onRequestGet({ env }) {
  if (!env.SITE_CONTENT) return json({ banner: '', headline: '', intro: '', theme: 'original', seasonalMessage: '' });
  const saved = await env.SITE_CONTENT.get('site-content-v1', 'json');
  if (saved) return json(saved);
  const banner = await env.SITE_CONTENT.get('announcement-banner') || '';
  return json({ banner, headline: '', intro: '', theme: 'original', seasonalMessage: '' });
}
