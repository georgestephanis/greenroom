// The dashboard CSP is script-src 'self'; style-src 'self', so inline handlers (onchange=…), inline <script>
// and style= attributes are silently blocked in browsers. Behaviour belongs in app.js, looks in app.css.
import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, setupAdmin } from './helpers.js';

const inlineCode = (html) => [
  ...[...html.matchAll(/<[a-z][^>]*?\s(on[a-z]+)\s*=/gi)].map((m) => `${m[1]}= handler`),
  ...[...html.matchAll(/<[a-z][^>]*?\sstyle\s*=/gi)].map(() => 'style= attribute'),
  ...[...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>/gi)].map(() => 'inline <script>'),
  ...[...html.matchAll(/<style[\s>]/gi)].map(() => '<style> block'),
  ...[...html.matchAll(/href\s*=\s*["']?javascript:/gi)].map(() => 'javascript: URL'),
];

test('dashboard pages carry no inline code the CSP would block', async (t) => {
  const app = await boot();
  t.after(app.close);
  const admin = await setupAdmin(app);
  await admin.post('/api/spaces', { name: 'Site', slug: 'site' });
  await admin.post('/api/invites', { role: 'member' });
  const pages = ['/', '/team', '/account', '/access', '/instance', '/instance/migrate', '/spaces/site'];
  for (const p of pages) {
    const r = await admin.fetch(p);
    assert.equal(r.status, 200, p);
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'; style-src 'self'/, p);
    assert.deepEqual(inlineCode(await r.text()), [], p);
  }
  for (const p of ['/login', '/signup', '/setup']) {
    const r = await client(app.base).fetch(p);
    if (r.status === 200) assert.deepEqual(inlineCode(await r.text()), [], p);
  }
});
