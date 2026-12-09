// Pasted tokens and OAuth grants: Full access, All spaces, and changing an existing key's access.
import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, setupAdmin } from './helpers.js';

const mcp = async (t, token, name, args = {}) => {
  const r = await fetch(t.base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
  return { status: r.status, body: await r.json() };
};
const publish = (t, token, slug) => mcp(t, token, 'publish', { slug, files: [{ path: 'index.html', content: 'hi' }] });
const keyId = (t, name) => t.db.prepare('SELECT id FROM api_keys WHERE name = ?').get(name).id;

test('a Full access token can do anything in any space, including ones made in the dashboard later', async (t) => {
  const app = await boot();
  t.after(app.close);
  const ada = await setupAdmin(app);
  const { token, scope } = await (await ada.post('/api/tokens', { name: 'claude', full: '1', perms: ['read'] })).json();
  assert.equal(scope, 'space:* spaces:create publish db share export read', 'full=1 wins over the boxes below it');
  await ada.post('/api/spaces', { name: 'Later', slug: 'later' });
  assert.equal((await publish(app, token, 'later')).status, 200);
  assert.equal((await mcp(app, token, 'create_space', { name: 'Mine' })).status, 200);
  assert.match(await (await ada.fetch('/access')).text(), /<strong>Full access<\/strong>/);
});

test('All spaces with read only: every space, but no publishing', async (t) => {
  const app = await boot();
  t.after(app.close);
  const ada = await setupAdmin(app);
  const { token } = await (await ada.post('/api/tokens', { name: 'reader', spaces: ['*', 'nope'], perms: ['read'] })).json();
  await ada.post('/api/spaces', { name: 'Later', slug: 'later' });
  assert.equal((await mcp(app, token, 'get_space', { slug: 'later' })).status, 200);
  assert.equal((await publish(app, token, 'later')).status, 403);
});

test('the owner can change an existing token\'s access and label; it applies at once; nobody else can', async (t) => {
  const app = await boot();
  t.after(app.close);
  const ada = await setupAdmin(app);
  await ada.post('/api/spaces', { name: 'Alpha', slug: 'alpha' });
  await ada.post('/api/spaces', { name: 'Beta', slug: 'beta' });
  const { token } = await (await ada.post('/api/tokens', { name: 'bot', spaces: ['alpha'], perms: ['read'] })).json();
  const id = keyId(app, 'bot');
  assert.equal((await publish(app, token, 'beta')).status, 403);

  const page = await (await ada.fetch(`/access/${id}`)).text();
  assert.match(page, /action="\/api\/tokens\/[^"]+"/);
  assert.match(page, /value="alpha" checked/);
  assert.match(await (await ada.fetch('/access')).text(), new RegExp(`href="/access/${id}">Edit`));

  const r = await ada.post(`/api/tokens/${id}`, { name: 'bot 2', spaces: ['alpha', 'beta'], perms: ['read', 'publish'] });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).scope, 'space:alpha space:beta read publish');
  assert.equal((await publish(app, token, 'beta')).status, 200, 'same token, wider access, no re-mint');
  assert.ok(keyId(app, 'bot 2'));
  assert.equal((await ada.post(`/api/tokens/${id}`, { perms: ['root'] })).status, 400);
  assert.equal((await ada.post(`/api/tokens/${id}`, { perms: [] })).status, 200, 'narrowing works too');
  assert.equal((await mcp(app, token, 'get_space', { slug: 'alpha' })).status, 403);

  // Another admin sees the key (to revoke it) but can neither open its edit page nor change it.
  const { invite } = await (await ada.post('/api/invites', { role: 'admin' })).json();
  const bob = client(app.base);
  await bob.json('/api/invites/accept', { token: invite.split('/').pop(), name: 'Bob', email: 'bob@example.com', password: 'bob password 123' });
  const csrf = /name="csrf" content="([^"]+)"/.exec(await (await bob.fetch('/access')).text())[1];
  assert.doesNotMatch(await (await bob.fetch('/access')).text(), /href="\/access\/key_/);
  assert.equal((await bob.fetch(`/access/${id}`)).status, 404);
  const w = await bob.fetch(`/api/tokens/${id}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': csrf }, body: JSON.stringify({ full: '1' }) });
  assert.equal(w.status, 404);

  // Scoped credentials can't edit keys (escalation set), not even their own.
  const self = await fetch(`${app.base}/api/tokens/${id}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ full: '1' }) });
  assert.equal(self.status, 403);
  // A revoked key can't be edited back to life.
  await ada.post(`/api/tokens/${id}/revoke`, {});
  assert.equal((await ada.post(`/api/tokens/${id}`, { full: '1' })).status, 404);
});
