// MCP create_upload_link: publish a zip from disk without its bytes passing through the model.
import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, setupAdmin } from './helpers.js';
import { makeZip } from './zipbuilder.js';

async function world(x, perms = ['publish', 'read']) {
  const t = await boot(); x.after(t.close);
  const admin = await setupAdmin(t);
  await admin.post('/api/spaces', { name: 'Alpha', slug: 'alpha' });
  await admin.post('/api/spaces/alpha/versions', { message: 'First', files: [{ path: 'index.html', content: '<h1>1</h1>' }, { path: 'old.css', content: 'x{}' }] });
  const minted = await (await admin.post('/api/tokens', { name: 'Claude', spaces: ['alpha'], perms })).json();
  const call = async (args, token = minted.token) => {
    const r = await fetch(t.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'create_upload_link', arguments: { slug: 'alpha', ...args } } }) });
    return { status: r.status, body: await r.json() };
  };
  const link = async (args) => {
    const r = await call(args);
    assert.equal(r.status, 200);
    assert.ok(!r.body.result.isError, JSON.stringify(r.body));
    return new URL(r.body.result.structuredContent.url);
  };
  const put = (u, body, method = 'PUT') => fetch(t.base + u.pathname, { method, body });
  const live = (p) => t.store.file(t.store.space('alpha').live_version_id, p);
  return { t, admin, minted, call, link, put, live };
}
const zip = (files) => makeZip(Object.entries(files).map(([name, data]) => ({ name, data, deflate: true })));

test('an upload link publishes a zip as the whole site, once', async (x) => {
  const { t, link, put, live } = await world(x);
  const u = await link({ message: 'From disk' });
  assert.match(u.pathname, /^\/upload\/gru_[\w-]+$/);
  const r = await put(u, zip({ 'site/index.html': '<h1>2</h1>', 'site/data.js': 'window.d=[1,2,3]' }));
  assert.equal(r.status, 201);
  const out = await r.json();
  assert.equal(out.version.number, 2);
  assert.equal(out.version.message, 'From disk');
  assert.equal(out.version.source, 'mcp');
  assert.match(out.version.author, /^Claude \(via /, 'authored by the credential that made the link');
  assert.match(out.url, /\/s\/alpha\/$/);
  assert.ok(live('data.js'), 'one shared top folder is dropped, as for dashboard uploads');
  assert.equal(live('old.css'), undefined, 'without base the version holds exactly the zip');
  assert.equal((await put(u, zip({ 'index.html': 'again' }))).status, 404, 'single use');
  assert.equal(t.store.versions(t.store.space('alpha').id).length, 2);
});

test('with base, the zip patches that version and delete applies; paths are kept as zipped', async (x) => {
  const { link, put, live } = await world(x);
  const u = await link({ base: 'live', delete: ['old.css'] });
  const r = await put(u, zip({ 'img/a.svg': '<svg/>', 'img/b.svg': '<svg/>' }), 'POST');
  assert.equal(r.status, 201);
  assert.ok(live('index.html'), 'kept from the base');
  assert.ok(live('img/a.svg'), 'not stripped to a.svg');
  assert.equal(live('old.css'), undefined);
});

test('a refused zip leaves the link usable; a good one then publishes', async (x) => {
  const { link, put } = await world(x);
  const u = await link({});
  assert.equal((await put(u, Buffer.from('not a zip'))).status, 400);
  assert.equal((await put(u, zip({ 'index.html': 'ok' }))).status, 201);
});

test('upload links: scope, validation, expiry and revocation', async (x) => {
  const { t, admin, minted, call, link, put } = await world(x);
  // Needs publish.
  const ro = await (await admin.post('/api/tokens', { name: 'ro', spaces: ['alpha'], perms: ['read'] })).json();
  const denied = await call({}, ro.token);
  assert.equal(denied.status, 403);
  // Arguments are checked when the link is made, not after the upload.
  for (const [args, re] of [[{ base: 99 }, /No such base version/], [{ base: 'x' }, /base must be/], [{ delete: ['a'] }, /delete needs a base/], [{ delete: 'a' }, /delete must be a list/]]) {
    const r = await call(args);
    assert.ok(r.body.result.isError, JSON.stringify(args));
    assert.match(r.body.result.content[0].text, re);
  }
  // Only PUT and POST.
  const u = await link({});
  assert.equal((await fetch(t.base + u.pathname)).status, 405);
  assert.equal((await put(new URL('/upload/gru_' + 'a'.repeat(32), t.base), zip({ 'index.html': 'x' }))).status, 404, 'unknown token');
  // Expired.
  t.db.prepare('UPDATE upload_links SET expires_at = ?').run('2020-01-01T00:00:00.000Z');
  assert.equal((await put(u, zip({ 'index.html': 'x' }))).status, 404);
  // Dies with its credential.
  const v = await link({});
  t.db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ?').run('2020-01-01T00:00:00.000Z', minted.id ?? t.db.prepare("SELECT id FROM api_keys WHERE name = 'Claude'").get().id);
  assert.equal((await put(v, zip({ 'index.html': 'x' }))).status, 404);
});

test('an upload link dies with its space', async (x) => {
  const { t, link, put } = await world(x);
  const u = await link({});
  t.store.deleteSpace(null, t.store.space('alpha'));
  assert.equal((await put(u, zip({ 'index.html': 'x' }))).status, 404);
});
