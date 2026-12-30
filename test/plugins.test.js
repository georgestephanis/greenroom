// M5: plugin loader, per-space enablement, the sqlite plugin and the watermark plugin.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { boot, client, setupAdmin } from './helpers.js';
import { definePlugin } from '../src/plugins.js';
import { signDocToken } from '../src/security.js';
import { withZip, ZipWriter } from '../src/zip.js';
import { DatabaseSync } from 'node:sqlite';

const DOC = { 'sec-fetch-dest': 'document' };
const files = (o) => Object.entries(o).map(([p, content]) => ({ path: p, content }));
const PAGE = '<html><head></head><body><h1>hi</h1></body></html>';

async function world(x, { enable = ['sqlite', 'watermark'], on = ['sqlite', 'watermark'], overrides } = {}) {
  const t = await boot(overrides); x.after(t.close);
  const admin = await setupAdmin(t);
  await admin.post('/api/spaces', { name: 'Demo', slug: 'demo' });
  assert.equal((await admin.post('/api/spaces/demo/versions', { files: files({ 'index.html': PAGE, 'a.css': 'x{}' }) })).status, 201);
  for (const n of enable) assert.equal((await admin.post(`/api/admin/plugins/${n}`, { enabled: true })).status, 200);
  for (const n of on) assert.equal((await admin.post(`/api/spaces/demo/plugins/${n}`, { enabled: true }, 'PUT')).status, 200);
  return { t, admin };
}
const mcp = async (t, token, name, args = {}) => {
  const r = await fetch(t.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
  return { status: r.status, body: await r.json() };
};
const token = async (admin, perms) => (await (await admin.post('/api/tokens', { name: 't' + perms.join(''), spaces: ['demo'], perms })).json()).token;
const sc = (r) => r.body.result?.structuredContent;

// ------------------------------------------------------------------ loader

test('loader: plugins are off until an admin enables them, and a space opts in separately', async (x) => {
  const { t, admin } = await world(x, { enable: [], on: [] });
  assert.equal((await admin.post('/api/spaces/demo/plugins/watermark', { enabled: true }, 'PUT')).status, 409, 'not enabled on the instance');
  await admin.post('/api/admin/plugins/watermark', { enabled: true });
  await admin.post('/api/spaces/demo/plugins/watermark', { enabled: true }, 'PUT');
  assert.deepEqual(t.plugins.active(t.store.space('demo')), ['watermark']);
  await admin.post('/api/admin/plugins/watermark', { enabled: false });
  assert.deepEqual(t.plugins.active(t.store.space('demo')), [], 'instance off beats space on');
  const list = await (await admin.fetch('/api/spaces/demo/plugins')).json();
  assert.deepEqual(list.plugins.map((p) => [p.name, p.enabled, p.instance_enabled]), [['sqlite', false, false], ['watermark', true, false]]);
});

test('loader: only an admin enables at the instance level, only a session configures a space', async (x) => {
  const { t, admin } = await world(x, { enable: [], on: [] });
  const tok = await token(admin, ['publish', 'db', 'share', 'export', 'read']);
  const bearer = { authorization: `Bearer ${tok}`, 'content-type': 'application/json' };
  assert.equal((await fetch(t.base + '/api/admin/plugins/watermark', { method: 'POST', headers: bearer, body: '{"enabled":true}' })).status, 403);
  assert.equal(t.plugins.instanceEnabled('watermark'), false);
  await admin.post('/api/admin/plugins/watermark', { enabled: true });
  assert.equal((await fetch(t.base + '/api/spaces/demo/plugins/watermark', { method: 'PUT', headers: bearer, body: '{"enabled":true}' })).status, 403);
});

test('loader: a plugin sees a narrow ctx, never core tables or credentials', async (x) => {
  let seen;
  const spy = definePlugin({
    name: 'spy', version: '1.0.0', description: 'test', spaceSettings: {},
    register(ctx) {
      seen = ctx;
      ctx.serve({ path: '/_gr/who', auth: 'token', handler: (req) => ({ json: { keys: Object.keys(req).sort() } }) });
      ctx.mcp.tool('spy_args', { description: 'test', inputSchema: { type: 'object', properties: {} }, perm: 'read' }, (a) => ({ keys: Object.keys(a).sort() }));
    },
  });
  const { t, admin } = await world(x, { enable: [], on: [], overrides: { plugins: [spy] } });
  await admin.post('/api/admin/plugins/spy', { enabled: true });
  await admin.post('/api/spaces/demo/plugins/spy', { enabled: true }, 'PUT');
  // Registered lazily at first use; trigger it with a document so the route has a token.
  const html = await (await admin.fetch('/s/demo/', { headers: DOC })).text();
  assert.ok(seen, 'register ran');
  for (const k of ['db', 'store', 'auth', 'cas', 'sessions']) assert.ok(!(k === 'cas' ? false : k in seen), `ctx.${k}`);
  assert.equal(typeof seen.cas.read, 'function');
  assert.equal(seen.cas.storeBuffer, undefined, 'no write-by-hash into the shared CAS beyond streaming');
  const flat = JSON.stringify(Object.keys(seen));
  assert.doesNotMatch(flat, /credential|session|csrf|secret|password/i);
  const tokenValue = /greenroom-doc-token" content="([^"]+)"/.exec(html);
  assert.equal(tokenValue, null, 'a plugin without the sqlite transform gets no doc token for free');
  // The route handler is handed the request data only, no credential and no db.
  const r = await fetch(t.base + '/s/demo/_gr/who', { headers: { 'sec-fetch-site': 'same-origin' } });
  assert.equal(r.status, 401, 'token routes need the doc token');
  // A tool handler gets the call's data, not core objects (the plugin's own ctx has the narrow CAS).
  assert.deepEqual(sc(await mcp(t, await token(admin, ['read']), 'spy_args', { slug: 'demo' })).keys, ['args', 'dir', 'settings', 'space']);
});

test('loader: cookies a plugin route sets are renamed and scoped to the space (rule 5)', async (x) => {
  const jar = definePlugin({
    name: 'jar', register(ctx) {
      ctx.serve({ path: '/_gr/jar', auth: 'none', handler: () => ({ json: {}, cookies: ['pref=dark; Path=/; Domain=evil.test; SameSite=Lax; Max-Age=60', 'gr_session=stolen', '__Host-x=1'], headers: { 'set-cookie': 'raw=1', 'x-gr-doc-token': 'junk' } }) });
    },
  });
  const { t, admin } = await world(x, { enable: [], on: [], overrides: { plugins: [jar] } });
  await admin.post('/api/admin/plugins/jar', { enabled: true });
  await admin.post('/api/spaces/demo/plugins/jar', { enabled: true }, 'PUT');
  await admin.post('/api/spaces/demo', { privacy: 'public' }, 'PATCH');
  const r = await fetch(t.base + '/s/demo/_gr/jar');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-gr-doc-token'), null, 'only core sets the doc token');
  const sp = t.store.space('demo');
  assert.deepEqual(r.headers.getSetCookie(), [`grp_${sp.id.slice(4, 12)}_pref=dark; Path=/s/demo/; Secure; SameSite=None; Max-Age=60`]);
});

test('loader: a space that lists a plugin this instance lacks keeps its data and says so', async (x) => {
  const { t, admin } = await world(x, { enable: [], on: [] });
  t.db.prepare(`UPDATE spaces SET plugins_json = '["ghost"]'`).run();
  const list = await (await admin.fetch('/api/spaces/demo/plugins')).json();
  assert.ok(list.plugins.some((p) => p.name === 'ghost' && p.installed === false));
});

// ------------------------------------------------------------------ watermark

const link = async (admin, label) => (await (await admin.post('/api/spaces/demo/links', { label })).json()).link;
const asLink = async (t, l, p = '/') => { const c = client(t.base); const u = new URL(l.url); await c.fetch(u.pathname + u.search, { headers: DOC }); return c.fetch('/s/demo' + p, { headers: DOC }); };

test('watermark: shown only to share-link viewers, document views only', async (x) => {
  const { t, admin } = await world(x);
  const l = await link(admin, 'Acme Corp');
  const viaLink = await (await asLink(t, l)).text();
  assert.match(viaLink, /Confidential — prepared for Acme Corp/);
  assert.match(viaLink, /<\/div><\/body>/, 'before the last </body>');
  assert.doesNotMatch(await (await admin.fetch('/s/demo/', { headers: DOC })).text(), /Confidential/, 'team member');
  assert.equal((await (await asLink(t, l, '/a.css')).text()), 'x{}', 'subresources untouched');
  // public viewers
  await admin.post('/api/spaces/demo', { privacy: 'public' }, 'PATCH');
  assert.doesNotMatch(await (await client(t.base).fetch('/s/demo/', { headers: DOC })).text(), /Confidential/);
});

test('watermark: the 404 page gets the banner and the doc token too', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/versions', { files: files({ 'index.html': PAGE, '404.html': PAGE }) });
  const r = await asLink(t, await link(admin, 'Acme'), '/missing');
  assert.equal(r.status, 404);
  const html = await r.text();
  assert.match(html, /Confidential — prepared for Acme/);
  assert.match(html, /greenroom-doc-token/);
});

test('watermark: off by default, and stored files never change', async (x) => {
  const { t, admin } = await world(x, { enable: ['watermark'], on: [] });
  const l = await link(admin, 'Acme');
  assert.doesNotMatch(await (await asLink(t, l)).text(), /Confidential/);
  await admin.post('/api/spaces/demo/plugins/watermark', { enabled: true }, 'PUT');
  assert.match(await (await asLink(t, l)).text(), /Confidential/);
  const sp = t.store.space('demo');
  const f = t.store.manifest(sp.live_version_id).find((m) => m.path === 'index.html');
  assert.equal(t.store.cas.size(f.sha256), PAGE.length);
});

test('watermark: the link label and the template are HTML-escaped', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/plugins/watermark', { enabled: true, settings: { text: '<b>{client}</b> & co' } }, 'PUT');
  const l = await link(admin, '"><script>alert(1)</script>');
  const html = await (await asLink(t, l)).text();
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /&lt;b&gt;.*&lt;\/b&gt; &amp; co/);
});

// ------------------------------------------------------------------ sqlite

const docToken = async (c) => /greenroom-doc-token" content="([^"]+)"/.exec(await (await c.fetch('/s/demo/', { headers: DOC })).text())?.[1];
const api = (t, tok, body, method = 'POST') => fetch(t.base + '/s/demo/_gr/db', { method, headers: { 'content-type': 'application/json', ...(tok && { 'x-gr-doc-token': tok }) }, body: JSON.stringify(body) });

test('sqlite: MCP creates the database; the browser API obeys the per-table policy and the doc token', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'read']);
  assert.equal((await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)', 'CREATE TABLE secrets (id INTEGER PRIMARY KEY, v TEXT)', "INSERT INTO secrets (v) VALUES ('x')"] })).status, 200);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { tables: { notes: 'read+insert' } } }, 'PUT');
  const dt = await docToken(admin);
  assert.ok(dt, 'documents get a doc token');

  assert.equal((await api(t, null, { op: 'tables' })).status, 401, 'no token');
  assert.equal((await api(t, 'bogus', { op: 'tables' })).status, 401);
  // a refused token says why, in words a page can show (db.js puts `error` in the Error it throws)
  const why = async (tok) => { const r = await api(t, tok, { op: 'tables' }); assert.equal(r.status, 401); assert.match(r.headers.get('access-control-allow-origin') || '', /null/); return r.json(); };
  assert.equal((await why(null)).code, 'token_invalid');
  assert.equal((await why('bogus')).code, 'token_invalid');
  const expired = await why(signDocToken(t.config.secret, t.store.space('demo'), { kind: 'public' }, -1));
  assert.equal(expired.code, 'token_expired');
  assert.match(expired.error, /open too long.*reload/);
  assert.doesNotMatch(expired.error, /\.$/, 'no closing full stop: pages wrap it in their own text');
  assert.equal((await why(signDocToken('another-secret', t.store.space('demo'), { kind: 'public' }, -1))).code, 'token_invalid', 'a forged token is not called expired');
  const first = await api(t, dt, { op: 'tables' });
  const fresh = first.headers.get('x-gr-doc-token');
  assert.ok(fresh && fresh !== dt, 'each call hands back a fresh doc token');
  assert.match(first.headers.get('access-control-expose-headers') || '', /x-gr-doc-token/i, 'readable from the sandboxed page');
  assert.equal((await api(t, fresh, { op: 'tables' })).status, 200, 'the fresh token works');
  assert.equal((await api(t, null, { op: 'tables' })).headers.get('x-gr-doc-token'), null, 'no token without a valid one');
  assert.equal((await api(t, dt, { op: 'select', table: 'secrets' })).headers.get('x-gr-doc-token'), null, 'a failed call does not renew');
  const tables = await (await api(t, dt, { op: 'tables' })).json();
  assert.deepEqual(tables.tables.map((x) => x.name), ['notes'], 'secrets is off, so invisible');
  assert.equal((await api(t, dt, { op: 'insert', table: 'notes', values: { body: 'hello' } })).status, 200);
  const rows = await (await api(t, dt, { op: 'select', table: 'notes' })).json();
  assert.equal(rows.rows[0].body, 'hello');
  assert.equal((await api(t, dt, { op: 'select', table: 'secrets' })).status, 404, 'an off table does not even admit it exists');
  assert.equal((await api(t, dt, { op: 'delete', table: 'notes', where: { id: 1 } })).status, 403, 'read+insert cannot delete');
  assert.equal((await api(t, dt, { op: 'select', table: 'notes; DROP TABLE notes' })).status >= 400, true, 'names are checked against the schema');
  assert.equal((await api(t, dt, { sql: 'select 1' })).status >= 400, true, 'no raw SQL from the browser');
  assert.equal((await api(t, dt, { op: 'select', table: 'notes', order: 'id' })).status, 400, 'order must be an array');
});

test('configure_plugin: an agent with db switches sqlite on and opens a table to pages read-only', async (x) => {
  const { t, admin } = await world(x, { on: [] });
  const tok = await token(admin, ['publish', 'db', 'read']);
  const on = await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true });
  assert.deepEqual([sc(on).enabled, sc(on).active], [true, true]);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)', "INSERT INTO notes (body) VALUES ('hi')"] });
  const r = await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { notes: 'read' } } });
  assert.deepEqual(sc(r).settings.tables, { notes: 'read' });
  const dt = await docToken(admin);
  assert.equal((await (await api(t, dt, { op: 'select', table: 'notes' })).json()).rows[0].body, 'hi');
  assert.equal((await api(t, dt, { op: 'insert', table: 'notes', values: { body: 'x' } })).status, 403, 'read only');
  const log = t.db.prepare("SELECT detail_json FROM activity_log WHERE action = 'plugin.configured'").all();
  assert.equal(log.length, 2, 'each change is logged');
});

test('configure_plugin: making a table writable from pages also needs share; map settings merge per key', async (x) => {
  const { t, admin } = await world(x);
  const db = await token(admin, ['db', 'read']);
  const dbShare = await token(admin, ['db', 'share', 'read']);
  await mcp(t, db, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE a (x)', 'CREATE TABLE b (x)'] });
  await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { a: 'read' } } });
  for (const level of ['read+insert', 'read+write']) {
    const no = await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { b: level } } });
    assert.equal(no.status, 403, level);
    assert.match(no.body.error.message, /share/);
  }
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').tables, { a: 'read' }, 'a refused change writes nothing');
  const ok = await mcp(t, dbShare, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { b: 'read+write' } } });
  assert.deepEqual(sc(ok).settings.tables, { a: 'read', b: 'read+write' }, 'a is kept');
  const off = await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { b: 'off' } } });
  assert.deepEqual(sc(off).settings.tables, { a: 'read' }, 'off removes the key, and closing a table needs only db');
  const bad = await mcp(t, dbShare, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { a: 'admin' } } });
  assert.ok(bad.body.result?.isError, 'values are checked against the spec');
  const unknown = await mcp(t, dbShare, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { nope: 1 } });
  assert.ok(unknown.body.result?.isError, 'unknown settings are refused');
});

test('configure_plugin: needs the plugin\'s perm and the space, an instance-enabled plugin, and a plugin that allows agents', async (x) => {
  const { t, admin } = await world(x, { enable: ['watermark'], on: [] });
  const all = await token(admin, ['publish', 'db', 'share', 'export', 'read']);
  const noDb = await token(admin, ['publish', 'share', 'read']);
  assert.equal((await mcp(t, noDb, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true })).status, 403, 'needs db');
  const off = await mcp(t, all, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true });
  assert.match(off.body.result.content[0].text, /admin/, 'not enabled for the instance');
  const wm = await mcp(t, all, 'configure_plugin', { slug: 'demo', plugin: 'watermark', enabled: true });
  assert.match(wm.body.result.content[0].text, /Only a person/);
  assert.deepEqual(t.plugins.listed(t.store.space('demo')), [], 'nothing switched on');
  const none = await mcp(t, all, 'configure_plugin', { slug: 'demo', plugin: 'nope', enabled: true });
  assert.match(none.body.result.content[0].text, /No such plugin/);
  await admin.post('/api/spaces', { name: 'Other', slug: 'other' });
  assert.equal((await mcp(t, all, 'configure_plugin', { slug: 'other', plugin: 'sqlite', enabled: true })).status, 403, 'space outside the token');
});

test('configure_plugin: switching sqlite back on over writable tables needs share', async (x) => {
  const { t, admin } = await world(x);
  const db = await token(admin, ['db', 'read']);
  await mcp(t, db, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE guestbook (x)' });
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { tables: { guestbook: 'read+write' } } }, 'PUT');
  await admin.post('/api/spaces/demo/plugins/sqlite', { enabled: false }, 'PUT');
  const r = await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true });
  assert.equal(r.status, 403, 're-enabling reopens guestbook to writes');
  assert.deepEqual(t.plugins.listed(t.store.space('demo')), ['watermark'], 'still off');
  const shrink = await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true, settings: { tables: { guestbook: 'read' } } });
  assert.equal(sc(shrink).active, true, 'on again with guestbook read-only needs only db');
  assert.equal((await mcp(t, db, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { snapshots: 'publish' } })).status, 200, 'other settings need only db');
});

test('configure_plugin: nothing changes for a plugin the instance has not enabled, and agents cannot use the read perm', async (x) => {
  const { t, admin } = await world(x, { enable: [], on: [] });
  const all = await token(admin, ['db', 'share', 'read']);
  const r = await mcp(t, all, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { a: 'read+write' } } });
  assert.match(r.body.result.content[0].text, /admin/);
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').tables, {}, 'settings untouched');
  const bad = definePlugin({ name: 'loose', agent: { perm: 'read' }, register() {} });
  await assert.rejects(boot({ plugins: [bad] }), /other than read/);
  const stranger = await mcp(t, all, 'configure_plugin', { slug: 'nowhere', plugin: 'watermark' });
  assert.equal(stranger.status, 403, 'scope is checked before the plugin is looked up');
});

test('sqlite: an insert-only table takes rows from pages but never shows them; a view shows only what it selects', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: [
    'CREATE TABLE signatures (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL)',
    'CREATE VIEW recent AS SELECT name FROM signatures ORDER BY id DESC LIMIT 2',
    'CREATE VIEW total AS SELECT count(*) AS n FROM signatures',
  ] });
  const set = await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { signatures: 'insert', recent: 'read', total: 'read+write' } } });
  assert.equal(sc(set).settings.tables.signatures, 'insert');
  const dt = await docToken(admin);
  for (const [name, email] of [['Ann', 'a@x.test'], ['Bo', 'b@x.test'], ['Cy', 'c@x.test']]) {
    assert.equal((await api(t, dt, { op: 'insert', table: 'signatures', values: { name, email } })).status, 200);
  }
  assert.equal((await api(t, dt, { op: 'select', table: 'signatures' })).status, 403, 'insert-only: no reading back');
  assert.equal((await api(t, dt, { op: 'update', table: 'signatures', values: { name: 'x' }, where: [{ col: 'id', op: '=', value: 1 }] })).status, 403);
  assert.deepEqual((await (await api(t, dt, { op: 'select', table: 'recent' })).json()).rows, [{ name: 'Cy' }, { name: 'Bo' }], 'the view has names only');
  assert.equal((await (await api(t, dt, { op: 'select', table: 'total' })).json()).rows[0].n, 3);
  assert.equal((await api(t, dt, { op: 'insert', table: 'total', values: { n: 9 } })).status, 403, 'a view is never written, whatever its level');
  const listed = (await (await api(t, dt, { op: 'tables' })).json()).tables;
  assert.deepEqual(listed.map((x) => [x.name, x.access, !!x.view]), [['recent', 'read', true], ['signatures', 'insert', false], ['total', 'read+write', true]]);
  const schema = sc(await mcp(t, tok, 'db_schema', { slug: 'demo' })).tables;
  assert.ok(schema.find((x) => x.name === 'recent').view, 'db_schema marks views');
  // insert-only still lets viewers add rows, so making a table insert-only needs share like the other write levels
  const dbOnly = await token(admin, ['db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE more (x)' });
  assert.equal((await mcp(t, dbOnly, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { more: 'insert' } } })).status, 403);
  // ...and db alone can never widen a private insert-only table: not to read, not to write
  for (const level of ['read', 'read+insert', 'read+write']) {
    assert.equal((await mcp(t, dbOnly, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { signatures: level } } })).status, 403, level);
  }
  assert.equal(t.plugins.settings(t.store.space('demo'), 'sqlite').tables.signatures, 'insert');
  assert.equal((await mcp(t, dbOnly, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { recent: 'off' } } })).status, 200, 'narrowing needs only db');
});

test('sqlite: an insert into a table pages cannot read reveals nothing about its rows', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE signers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE)', "INSERT INTO signers (email) VALUES ('known@example.test')"] });
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { signers: 'insert' } } });
  const dt = await docToken(admin);
  const ok = await (await api(t, dt, { op: 'insert', table: 'signers', values: { email: 'new@example.test' } })).json();
  assert.deepEqual(ok, { changes: 1 }, 'no row id: it would count the rows');
  const dup = await api(t, dt, { op: 'insert', table: 'signers', values: { email: 'known@example.test' } });
  assert.equal(dup.status, 400);
  assert.doesNotMatch((await dup.json()).error, /UNIQUE|signers\.email/, 'no constraint text: it would confirm the value exists');
  // a table pages can read still returns the row id
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { signers: 'read+insert' } } });
  assert.equal(typeof (await (await api(t, dt, { op: 'insert', table: 'signers', values: { email: 'third@example.test' } })).json()).lastInsertRowid, 'number');
});

test('sqlite: the doc token is bound to the viewer, re-checked on every call', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)' });
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { tables: { notes: 'read+write' } } }, 'PUT');
  const tables = (dt) => api(t, dt, { op: 'tables' }).then((r) => r.status);

  // a share-link viewer loses access the moment the link is revoked
  const l = await link(admin, 'Acme');
  const c = client(t.base);
  const u = new URL(l.url);
  await c.fetch(u.pathname + u.search, { headers: DOC });
  const lt = await docToken(c);
  assert.equal(await tables(lt), 200);
  const ltFresh = (await api(t, lt, { op: 'tables' })).headers.get('x-gr-doc-token');
  await admin.post(`/api/spaces/demo/links/${l.id}/revoke`, {});
  assert.equal(await tables(lt), 401, 'revoked link');
  assert.equal((await (await api(t, lt, { op: 'tables' })).json()).code, 'access_ended');
  assert.equal(await tables(ltFresh), 401, 'a refreshed token is bound to the same link');

  // ...and when the space goes team-only
  const l2 = await link(admin, 'Beta');
  const c2 = client(t.base);
  await c2.fetch(new URL(l2.url).pathname + new URL(l2.url).search, { headers: DOC });
  const lt2 = await docToken(c2);
  assert.equal(await tables(lt2), 200);
  assert.equal((await c2.fetch('/s/demo/_gr/db.js')).status, 200, 'link viewer');
  await admin.post('/api/spaces/demo', { privacy: 'team' }, 'PATCH');
  assert.equal(await tables(lt2), 401, 'team-only now');

  // `none` routes answer only viewers of a non-public space
  assert.equal((await fetch(t.base + '/s/demo/_gr/db.js')).status, 401, 'anonymous on a team-only space');
  assert.equal((await admin.fetch('/s/demo/_gr/db.js')).status, 200, 'team member');

  // a team member's token dies with their session
  const tt = await docToken(admin);
  assert.equal(await tables(tt), 200);
  const ttFresh = (await api(t, tt, { op: 'tables' })).headers.get('x-gr-doc-token');
  await admin.post('/api/logout', {});
  assert.equal(await tables(tt), 401, 'signed out');
  assert.equal(await tables(ttFresh), 401, 'a refreshed token dies with the session too');
});

test('sqlite: stamped columns record the signed-in person, and a page cannot write them itself', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['db', 'share', 'read']);
  const dbOnly = await token(admin, ['db', 'read']);
  const set = (tk, settings) => mcp(t, tk, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings });
  const rows = async () => sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT done, by, by_id FROM tasks ORDER BY id' })).rows;
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE tasks (id INTEGER PRIMARY KEY, done INT, by TEXT, by_id TEXT)' });
  // the table name matches in any case, as in SQLite, so a slip can't leave the column open
  assert.ok(!(await set(tok, { tables: { tasks: 'read+write' }, stamp: { Tasks: { by: 'name', by_id: 'id' } } })).body.result.isError);
  const me = t.db.prepare('SELECT id FROM users').get().id;
  const where = [{ col: 'id', op: '=', value: 1 }];

  const dt = await docToken(admin);
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: { done: 0 } })).status, 200);
  assert.deepEqual(await rows(), [{ done: 0, by: 'Ada', by_id: me }]);
  for (const op of ['insert', 'update']) {
    const r = await api(t, dt, { op, table: 'tasks', values: { done: 1, by: 'Mallory' }, where });
    assert.equal(r.status, 400, op);
    assert.match((await r.json()).error, /by is filled in by the server/);
  }

  // a share-link viewer can write, and overwrites the stamp with "no account"
  const c = client(t.base), u = new URL((await link(admin, 'Acme')).url);
  await c.fetch(u.pathname + u.search, { headers: DOC });
  assert.equal((await api(t, await docToken(c), { op: 'update', table: 'tasks', values: { done: 1 }, where })).status, 200);
  assert.deepEqual(await rows(), [{ done: 1, by: null, by_id: null }]);
  // a member with no display name never shows as their email
  t.db.prepare('UPDATE users SET display_name = NULL').run();
  assert.equal((await api(t, await docToken(admin), { op: 'update', table: 'tasks', values: { done: 2 }, where })).status, 200);
  assert.deepEqual(await rows(), [{ done: 2, by: 'Team member', by_id: me }]);
  // on a public space everyone is anonymous, a member's older token included
  await admin.post('/api/spaces/demo', { privacy: 'public' }, 'PATCH');
  for (const pt of [await docToken(client(t.base)), dt]) {
    assert.equal((await api(t, pt, { op: 'insert', table: 'tasks', values: { done: 3 } })).status, 200);
    assert.deepEqual((await rows()).at(-1), { done: 3, by: null, by_id: null });
  }

  // changing a stamp needs share; a missing column is refused with its name, not written around
  assert.equal((await set(dbOnly, { stamp: { Tasks: 'off' } })).status, 403);
  assert.ok((await set(tok, { stamp: { Tasks: { by: 'email' } } })).body.result.isError);
  await set(tok, { stamp: { Tasks: { nope: 'name' } } });
  const bad = await api(t, dt, { op: 'insert', table: 'tasks', values: { done: 4 } });
  assert.equal(bad.status, 409);
  assert.match((await bad.json()).error, /"nope".*"tasks"/);

  // the dashboard shows it as table.column lines and saves it back
  assert.match(await (await admin.fetch('/spaces/demo')).text(), /<textarea name="s_stamp"[^>]*>Tasks\.nope: name</);
  const save = (s_stamp, was) => admin.post('/api/spaces/demo/plugins/sqlite', { enabled: '1', s_stamp, ...(was !== undefined && { 's_stamp.was': was }) }, 'PUT').then((r) => r.status);
  const stamp = () => JSON.parse(JSON.stringify(t.plugins.settings(t.store.space('demo'), 'sqlite').stamp));
  assert.equal(await save('tasks.by: name\ntasks.by_id: id\n'), 200);
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').stamp, { tasks: { by: 'name', by_id: 'id' } });
  assert.equal(await save('tasks: name'), 400);
  assert.equal(await save('tasks.by: name\ntasks.by_id', 'tasks.by: name'), 400, 'an unfinished line is refused, not dropped');

  // a form drawn before the stamp was set doesn't undo it, and an edit changes only the lines edited
  assert.match(await (await admin.fetch('/spaces/demo')).text(), /name="s_stamp\.was" value="tasks\.by: name\ntasks\.by_id: id"/);
  assert.equal(await save('', ''), 200);
  assert.deepEqual(stamp(), { tasks: { by: 'name', by_id: 'id' } });
  assert.equal(await save('other.by: name', ''), 200);
  assert.deepEqual(stamp(), { tasks: { by: 'name', by_id: 'id' }, other: { by: 'name' } });
  assert.equal(await save('tasks.by: name\r\n', 'tasks.by: name\r\nother.by: name'), 200);
  assert.deepEqual(stamp(), { tasks: { by: 'name', by_id: 'id' } });

  assert.equal(await save('tasks.by: name\ntasks.done: id', 'tasks.by: name'), 200);
  assert.deepEqual(stamp(), { tasks: { by: 'name', by_id: 'id', done: 'id' } }, "a column added meanwhile stays");
  assert.equal(await save('tasks.by: name', 'tasks.by: name\ntasks.done: id'), 200);
  assert.deepEqual(stamp(), { tasks: { by: 'name', by_id: 'id' } });

  // one table, one rule, however it is spelled
  assert.equal(await save('tasks.by: name\nTasks.by: id'), 400);
  assert.equal(await save('tasks.by: name\ntasks.BY: id'), 400);
  await set(tok, { stamp: { TASKS: { BY: 'id' } } });
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: { by: 'Mallory' } })).status, 400);
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: { done: 5 } })).status, 200, 'columns match in any case too');
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: {} })).status, 200, 'the stamp alone is a row');
  assert.equal((await api(t, dt, { op: 'update', table: 'tasks', values: {}, where })).status, 200);
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks' })).status, 400);
  await set(tok, { stamp: { TASKS: { by: 'id' } } });
  assert.deepEqual(stamp(), { TASKS: { by: 'id' } });
  assert.deepEqual(sc(await mcp(t, tok, 'db_schema', { slug: 'demo' })).tables.find((r) => r.name === 'tasks').stamp, { by: 'id' });
  await set(tok, { stamp: { tasks: 'off' } });
  assert.deepEqual(stamp(), {});
  await save('__proto__.polluted: name');
  assert.equal({}.polluted, undefined);
  assert.equal(await save(''), 200);
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').stamp, {});
});

test('sqlite: a member who opens a share link is still stamped as themselves', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE tasks (id INTEGER PRIMARY KEY, by TEXT, n INT)' });
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { tasks: 'read+write' }, stamp: { tasks: { by: 'name' } } } });
  const u = new URL((await link(admin, 'Acme')).url);
  const last = async () => sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT by FROM tasks ORDER BY id DESC LIMIT 1' })).rows[0].by;
  const add = async (dt) => assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: { n: 1 } })).status, 200);
  // link first (the dashboard cookie not sent), dashboard after: the member comes first
  const c = client(t.base), jar = (re) => [...c.jar].filter(([k]) => re.test(k));
  await c.fetch(u.pathname + u.search, { headers: DOC });
  await add(await docToken(c));
  assert.equal(await last(), null);
  const linkCookie = jar(/^grv_/);
  for (const [k, v] of admin.jar) if (!/^grv_/.test(k)) c.jar.set(k, v);
  await add(await docToken(c));
  assert.equal(await last(), 'Ada');
  assert.match((await c.fetch('/s/demo/', { headers: DOC })).headers.get('set-cookie'), /_t=/, 'renewed on every visit from the dashboard');
  // the member cookie alone, as from the sandbox, still names them, and following the link again doesn't change that
  for (const [k] of admin.jar) if (!/^grv_/.test(k)) c.jar.delete(k);
  const memberOnly = jar(/_t$/).map(([k, v]) => `${k}=${v}`).join();
  assert.equal((await fetch(t.base + '/s/demo/_gr/db.js', { headers: { cookie: memberOnly } })).status, 200);
  await c.fetch(u.pathname + u.search, { headers: DOC });
  await add(await docToken(c));
  assert.equal(await last(), 'Ada');
  // when it runs out, the link they opened still lets them in
  for (const [k] of jar(/_t$/)) c.jar.delete(k);
  assert.deepEqual(jar(/^grv_/), linkCookie);
  await add(await docToken(c));
  assert.equal(await last(), null);
});

test('sqlite: signing in as someone else on the same browser stamps the new person', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE tasks (id INTEGER PRIMARY KEY, by TEXT, n INT)' });
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { tasks: 'read+write' }, stamp: { tasks: { by: 'name' } } } });
  const insert = (dt) => api(t, dt, { op: 'insert', table: 'tasks', values: { n: 1 } });
  const last = () => mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT by FROM tasks ORDER BY id DESC LIMIT 1' }).then((r) => sc(r).rows[0].by);
  const adas = await docToken(admin); // leaves Ada's viewer cookie in this browser
  assert.equal((await insert(adas)).status, 200);
  assert.equal(await last(), 'Ada');
  const { invite } = await (await admin.post('/api/invites', { role: 'member' })).json();
  // Ada signing in again keeps the pages she has open working, without a longer session
  const live = () => t.db.prepare('SELECT id, expires_at FROM sessions WHERE revoked_at IS NULL').all();
  const before = live();
  assert.equal((await admin.post('/api/login', { email: 'ada@example.com', password: 'correct horse battery' })).status, 200);
  assert.equal((await insert(adas)).status, 200);
  assert.deepEqual(live(), before);
  assert.equal((await admin.json('/api/invites/accept', { token: invite.split('/').pop(), name: 'Bob', email: 'bob@example.com', password: 'bob password 123' }, 'POST', { 'x-csrf-token': admin.csrf })).status, 201);
  assert.equal((await insert(adas)).status, 401, "Ada's session ended when Bob's replaced it");
  // even with that session live, the dashboard cookie decides
  t.db.prepare('UPDATE sessions SET revoked_at = NULL').run();
  assert.equal((await insert(await docToken(admin))).status, 200);
  assert.equal(await last(), 'Bob');
});

test('sqlite: raw SQL over MCP needs the db scope, stays in this space file, and is guarded', async (x) => {
  const { t, admin } = await world(x);
  const rw = await token(admin, ['publish', 'db', 'read']);
  const noDb = await token(admin, ['publish', 'read']);
  assert.equal((await mcp(t, noDb, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE a (x)' })).status, 403);
  await mcp(t, rw, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE a (x)' });
  assert.equal(sc(await mcp(t, rw, 'db_query', { slug: 'demo', sql: 'SELECT count(*) AS n FROM a' })).rows[0].n, 0);
  for (const sql of ["ATTACH DATABASE '/etc/passwd' AS p", 'PRAGMA writable_schema = 1', 'VACUUM', 'DELETE FROM a; DROP TABLE a']) {
    const r = await mcp(t, rw, 'db_exec', { slug: 'demo', sql });
    assert.ok(r.status >= 400 || r.body.error || r.body.result?.isError, sql);
  }
  const w = await mcp(t, rw, 'db_query', { slug: 'demo', sql: 'DELETE FROM a' });
  assert.ok(w.status >= 400 || w.body.error || w.body.result?.isError, 'db_query is read-only');
  // the core tables are in another file
  const core = await mcp(t, rw, 'db_query', { slug: 'demo', sql: 'SELECT * FROM api_keys' });
  assert.ok(core.status >= 400 || core.body.error || core.body.result?.isError);
});

test('sqlite: results are capped in size and BLOBs come back as base64', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE b (id INTEGER PRIMARY KEY, v BLOB)', "INSERT INTO b (v) VALUES (x'00ff10')"] });
  assert.deepEqual(sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT v FROM b' })).rows, [{ v: { base64: 'AP8Q' } }]);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { tables: { b: 'read' } } }, 'PUT');
  assert.deepEqual((await (await api(t, await docToken(admin), { op: 'select', table: 'b' })).json()).rows, [{ id: 1, v: { base64: 'AP8Q' } }]);
  const huge = await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT zeroblob(300000000)' });
  assert.ok(huge.status >= 400 || huge.body.error || huge.body.result?.isError, 'values above 8 MB fail');
  // many mid-size values: the response stops at 16 MB and says so
  const big = sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 40) SELECT zeroblob(1000000) AS z FROM n' }));
  assert.equal(big.truncated, true);
  assert.ok(big.rows.length < 40);
});

test('sqlite: a plugin tool from a space without the plugin is not found', async (x) => {
  const { t, admin } = await world(x, { on: [] });
  const tok = await token(admin, ['publish', 'db', 'read']);
  const r = await mcp(t, tok, 'db_schema', { slug: 'demo' });
  assert.ok(r.status === 404 || r.body.error || r.body.result?.isError);
  assert.equal((await api(t, 'x', { op: 'tables' })).status, 405, 'the route is gone: a POST falls through to static hosting');
});

async function entries(file) {
  return withZip(file, {}, async ({ raw, open }) => {
    const out = new Map();
    for (const r of raw) { const parts = []; for await (const c of await open(r)) parts.push(c); out.set(r.name, Buffer.concat(parts)); }
    return out;
  });
}
const exportTo = async (admin, slug, history) => {
  const r = await admin.fetch(`/spaces/${slug}/export${history ? '?history=1' : ''}`);
  assert.equal(r.status, 200, await r.clone().text());
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fsx-')), 'b.zip');
  fs.writeFileSync(f, Buffer.from(await r.arrayBuffer()));
  return f;
};

/** Rebuild a bundle: `mutate(map, doc)` edits entries (name -> Buffer) and the parsed space.json. */
async function rezip(file, mutate) {
  const m = await entries(file);
  const doc = JSON.parse(m.get('space.json'));
  await mutate(m, doc);
  m.set('space.json', Buffer.from(JSON.stringify(doc)));
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fsx-')), 'r.zip');
  const w = new ZipWriter(out);
  for (const [k, v] of m) await w.add(k, v);
  await w.finish();
  return fs.readFileSync(out);
}
/** Make a zip's central directory claim `name` is `usize` bytes (a lying archive). */
function lie(buf, name, usize) {
  const at = buf.lastIndexOf(Buffer.from(name));
  buf.writeUInt32LE(usize, at - 46 + 24);
  return buf;
}
const importAs = (a, body, slug = 'copy') => a.fetch(`/api/import?slug=${slug}`, { method: 'POST', body, headers: { 'content-type': 'application/zip', 'x-csrf-token': a.csrf } });

test('import: plugin files count against the space size limit, installed or not', async (x) => {
  const { admin } = await world(x, { overrides: { maxSpaceBytes: 64 * 1024 } });
  const base = await exportTo(admin, 'demo', true);
  for (const plugin of ['ghost', 'sqlite']) {
    const zip = await rezip(base, (m, doc) => {
      doc.space.plugins = [plugin];
      m.set(`plugins/${plugin}/big.bin`, Buffer.alloc(1024 * 1024));
    });
    assert.equal((await importAs(admin, zip, 'big-' + plugin)).status, 413, plugin);
  }
  // An entry that inflates past its declared size is skipped.
  const lying = lie(await rezip(base, (m, doc) => {
    doc.space.plugins = ['ghost'];
    m.set('plugins/ghost/a.bin', Buffer.alloc(40 * 1024));
  }), 'plugins/ghost/a.bin', 10);
  const r = await importAs(admin, lying, 'liar');
  assert.equal(r.status, 201, await r.clone().text());
  assert.ok((await r.json()).warnings.some((w) => /ghost.*skipped|larger than its zip entry/.test(w)));
  // At most 100 snapshots come in.
  const many = await rezip(base, (m, doc) => {
    doc.space.plugins = ['sqlite'];
    for (let i = 0; i < 101; i++) m.set(`history/plugins/sqlite/snapshots/${crypto.createHash('sha256').update(String(i)).digest('hex')}.sqlite`, Buffer.from(String(i)));
  });
  const r2 = await importAs(admin, many, 'many');
  assert.equal(r2.status, 201, await r2.clone().text());
  assert.ok((await r2.json()).warnings.some((w) => /More than 100 snapshots/.test(w)));
});

test('sqlite: an imported database is checked, and its size cap follows its page size', async (x) => {
  const { t, admin } = await world(x);
  const base = await exportTo(admin, 'demo', false);
  const withDb = (buf) => rezip(base, (m) => { m.set('plugins/sqlite/app.sqlite', buf); });
  for (const [name, buf] of [['garbage', Buffer.from('not a database at all')], ['damaged', Buffer.concat([Buffer.from('SQLite format 3\0'), Buffer.alloc(4096, 7)])]]) {
    const r = await importAs(admin, await withDb(buf), name);
    assert.equal(r.status, 201, await r.clone().text());
    assert.ok((await r.json()).warnings.some((w) => /sqlite database was not imported/.test(w)), name);
  }
  // A 64 KiB-page database still stops at ~100 MB.
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fsq-')), 'big.sqlite');
  const d = new DatabaseSync(f);
  d.exec('PRAGMA page_size = 65536; VACUUM; CREATE TABLE b (v BLOB)');
  d.close();
  assert.equal((await importAs(admin, await withDb(fs.readFileSync(f)), 'wide')).status, 201);
  const tok = (await (await admin.post('/api/tokens', { name: 'w', spaces: ['wide'], perms: ['db', 'read'] })).json()).token;
  const fill = await fetch(t.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'db_exec', arguments: { slug: 'wide', sql: Array(14).fill('INSERT INTO b VALUES (zeroblob(8000000))') } } }) });
  const body = await fill.json();
  assert.match(JSON.stringify(body), /full/, 'full at 100 MB, not 1.6 GB');
});

test('sqlite: snapshots follow versions, and a database round-trips through both export zips', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { snapshots: 'publish' } }, 'PUT');
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE n (v TEXT)', "INSERT INTO n VALUES ('one')"] });
  await admin.post('/api/spaces/demo/versions', { files: files({ 'index.html': PAGE }) });
  const list = sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'list' }));
  assert.equal(list.snapshots.length, 1, 'publishing took a snapshot');
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: "UPDATE n SET v = 'two'" });
  assert.equal(sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'restore', id: list.snapshots[0].id })).restored, list.snapshots[0].id);
  assert.equal(sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT v FROM n' })).rows[0].v, 'one');

  const cur = await entries(await exportTo(admin, 'demo', false));
  assert.ok([...cur.keys()].some((k) => /^plugins\/sqlite\/.*\.sqlite$/.test(k)), 'current zip carries the database');
  assert.ok(![...cur.keys()].some((k) => k.startsWith('history/')));
  const his = await entries(await exportTo(admin, 'demo', true));
  assert.ok([...his.keys()].some((k) => /^history\/plugins\/sqlite\//.test(k)), 'history zip carries the snapshots');
  assert.ok(his.has('plugins/sqlite/settings.json'));

  // Import it as a new space on a fresh instance with sqlite enabled.
  const t2 = await boot(); x.after(t2.close);
  const a2 = await setupAdmin(t2);
  await a2.post('/api/admin/plugins/sqlite', { enabled: true });
  const hz = fs.readFileSync(await exportTo(admin, 'demo', true));
  const up = await a2.fetch('/api/import?slug=copy', { method: 'POST', body: hz, headers: { 'content-type': 'application/zip', 'x-csrf-token': a2.csrf } });
  assert.equal(up.status, 201, await up.clone().text());
  assert.deepEqual(JSON.parse(t2.store.space('copy').plugins_json), ['sqlite', 'watermark']);
  const tok2 = (await (await a2.post('/api/tokens', { name: 'x', spaces: ['copy'], perms: ['db', 'read'] })).json()).token;
  const q = await (await fetch(t2.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${tok2}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'db_query', arguments: { slug: 'copy', sql: 'SELECT v FROM n' } } }) })).json();
  assert.equal(q.result.structuredContent.rows[0].v, 'one');
});

test('sqlite: an import for a plugin this instance has not enabled keeps the files and re-exports them', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE n (v TEXT)', "INSERT INTO n VALUES ('kept')"] });
  const zip = fs.readFileSync(await exportTo(admin, 'demo', false));
  const t2 = await boot(); x.after(t2.close);
  const a2 = await setupAdmin(t2); // sqlite NOT enabled here
  const up = await a2.fetch('/api/import?slug=copy', { method: 'POST', body: zip, headers: { 'content-type': 'application/zip', 'x-csrf-token': a2.csrf } });
  assert.equal(up.status, 201, await up.clone().text());
  assert.ok((await up.json()).warnings.some((w) => /sqlite/.test(w)));
  const again = await entries(await exportTo(a2, 'copy', false));
  assert.deepEqual([...again.keys()].filter((k) => k.startsWith('plugins/sqlite/')).sort(), [...(await entries(await exportTo(admin, 'demo', false))).keys()].filter((k) => k.startsWith('plugins/sqlite/')).sort());
});

test('sqlite: restore picks a snapshot by id even when versions repeat', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { snapshots: 'manual' } }, 'PUT');
  const tok = await token(admin, ['publish', 'db', 'read']);
  const q = async () => sc(await mcp(t, tok, 'db_query', { slug: 'demo', sql: 'SELECT v FROM n' })).rows[0].v;
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE n (v TEXT)', "INSERT INTO n VALUES ('a')"] });
  const a = sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'create' })).snapshot;
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: "UPDATE n SET v = 'b'" });
  const b = sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'create' })).snapshot;
  assert.equal(a.version, b.version);
  await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'restore', id: a.id });
  assert.equal(await q(), 'a');
  await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'restore', id: b.id });
  assert.equal(await q(), 'b');
});

test('sqlite: snapshots round-trip while the plugin is switched off', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { snapshots: 'manual' } }, 'PUT');
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE n (v TEXT)' });
  const { snapshot } = sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'create' }));
  await admin.post('/api/admin/plugins/sqlite', { enabled: false });
  const zip = await exportTo(admin, 'demo', true);
  const keys = [...(await entries(zip)).keys()];
  assert.ok(keys.includes(`history/plugins/sqlite/snapshots/${snapshot.sha256}.sqlite`), 'the CAS blob is exported');
  assert.ok(keys.includes('history/plugins/sqlite/snapshots.json'));
  assert.ok(!keys.some((k) => k.startsWith('plugins/sqlite/history/')));
  // into an instance where sqlite is installed but off, then switched on
  const t2 = await boot(); x.after(t2.close);
  const a2 = await setupAdmin(t2);
  assert.equal((await importAs(a2, fs.readFileSync(zip))).status, 201);
  await a2.post('/api/admin/plugins/sqlite', { enabled: true });
  const tok2 = (await (await a2.post('/api/tokens', { name: 'x', spaces: ['copy'], perms: ['db', 'read'] })).json()).token;
  const list = await (await fetch(t2.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${tok2}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'db_checkpoint', arguments: { slug: 'copy', action: 'list' } } }) })).json();
  assert.equal(list.result.structuredContent.snapshots[0].sha256, snapshot.sha256);
});

test('sqlite: snapshot blobs survive garbage collection', async (x) => {
  const { t, admin } = await world(x);
  await admin.post('/api/spaces/demo/plugins/sqlite', { settings: { snapshots: 'manual' } }, 'PUT');
  const tok = await token(admin, ['publish', 'db', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE n (v TEXT)' });
  await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'create' });
  const [snap] = sc(await mcp(t, tok, 'db_checkpoint', { slug: 'demo', action: 'list' })).snapshots;
  t.db.prepare("DELETE FROM meta WHERE key = 'last_gc'").run();
  await t.store.maybeGc(true);
  assert.notEqual(t.store.cas.size(snap.sha256), null);
});

test('export activity is logged', async (x) => {
  const { t, admin } = await world(x);
  await exportTo(admin, 'demo', false);
  assert.ok(t.db.prepare("SELECT 1 FROM activity_log WHERE action = 'space.exported'").get());
});

test('dashboard: the Instance table counts spaces, and the space checkbox turns a plugin on and off', async (x) => {
  const { t, admin } = await world(x, { on: ['watermark'] });
  assert.match(await (await admin.fetch('/instance')).text(), /<strong>watermark<\/strong>[\s\S]*?1 using it/);
  const form = (body) => admin.fetch('/api/spaces/demo/plugins/watermark', { method: 'POST', body: `_csrf=${admin.csrf}&_method=PUT&${body}`, headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  const on = () => JSON.parse(t.store.space('demo').plugins_json).includes('watermark');
  assert.equal((await form('enabled=0')).status, 303); // unchecked: only the hidden 0 is sent
  assert.equal(on(), false);
  await form('enabled=0&enabled=1'); // checked: the box's 1 comes last
  assert.equal(on(), true);
});

test('dashboard: sqlite access is a checkbox per table, saved as the smallest level that covers them', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)', 'CREATE TABLE forms (x)', 'CREATE TABLE keys (x)', 'CREATE VIEW totals AS SELECT count(*) AS n FROM notes'] });
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { notes: 'read+insert', gone: 'read' } } });
  const page = await (await admin.fetch('/spaces/demo')).text();
  assert.match(page, /name="s_tables\.row\.notes" value="select"[^>]*checked/, 'current access is ticked');
  assert.match(page, /name="s_tables\.row\.notes" value="update"(?![^>]*checked)/);
  assert.match(page, /name="s_tables\.row\.totals" value="insert"[^>]*disabled/, 'views can only be read');
  assert.match(page, /<code>gone<\/code> <small>not in the database<\/small>/, 'a configured name with no table still shows, so it can be cleared');
  assert.match(page, /download\?all=1"/);
  assert.match(page, /download\?key=notes"/);
  assert.doesNotMatch(page, /<textarea name="s_tables"/);

  const save = (rows) => admin.post('/api/spaces/demo/plugins/sqlite', { enabled: '1', 's_tables.rows': Object.keys(rows), ...Object.fromEntries(Object.entries(rows).map(([k, v]) => [`s_tables.row.${k}`, v])) }, 'PUT');
  assert.equal((await save({ notes: ['select'], forms: ['insert'], keys: ['update'], totals: ['select'], gone: [] })).status, 200);
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').tables, { notes: 'read', forms: 'insert', keys: 'read+write', totals: 'read' }, 'edit implies read and add; nothing ticked drops the name');
  // only the rows on the page change; a table set since it was drawn keeps its access
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'CREATE TABLE rsvp (x)' });
  await mcp(t, tok, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { rsvp: 'insert' } } });
  assert.equal((await save({ notes: ['select', 'insert'] })).status, 200);
  assert.deepEqual(t.plugins.settings(t.store.space('demo'), 'sqlite').tables, { notes: 'read+insert', forms: 'insert', keys: 'read+write', totals: 'read', rsvp: 'insert' });

  // table names reach only credentials with db, and only while the plugin is active
  const readOnly = await token(admin, ['read', 'publish']);
  const listed = await (await fetch(t.base + '/api/spaces/demo/plugins', { headers: { authorization: `Bearer ${readOnly}` } })).json();
  assert.equal(listed.plugins.find((p) => p.name === 'sqlite').keys, undefined, 'no table names without db');
  await admin.post('/api/admin/plugins/sqlite', { enabled: false });
  assert.doesNotMatch(await (await admin.fetch('/spaces/demo')).text(), /s_tables\.row\./, 'nothing while the instance has it off');
  assert.equal((await admin.fetch('/spaces/demo/plugins/sqlite/download?key=notes')).status, 404, 'no downloads either');
});

test('dashboard: sqlite tables download as CSV, one at a time or zipped, for a signed-in person only', async (x) => {
  const { t, admin } = await world(x);
  const tok = await token(admin, ['publish', 'db', 'share', 'read']);
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE msgs (id INTEGER PRIMARY KEY, name TEXT, body TEXT)', 'CREATE VIEW n AS SELECT count(*) AS n FROM msgs'] });
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: 'INSERT INTO msgs (name, body) VALUES (?, ?), (?, ?)', params: ['Ann', 'Hi, "there"\nline two', 'Bo', '=HYPERLINK("http://x.test")'] });
  const r = await admin.fetch('/spaces/demo/plugins/sqlite/download?key=msgs');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-disposition'), /attachment; filename="demo-msgs\.csv"/);
  assert.equal(await r.text(), 'id,name,body\r\n1,Ann,"Hi, ""there""\nline two"\r\n2,Bo,"\'=HYPERLINK(""http://x.test"")"\r\n', 'quoted per RFC 4180; formulas defused');
  const z = await admin.fetch('/spaces/demo/plugins/sqlite/download?all=1');
  assert.equal(z.headers.get('content-type'), 'application/zip');
  const zip = Buffer.from(await z.arrayBuffer());
  assert.ok(zip.includes(Buffer.from('msgs.csv')) && zip.includes(Buffer.from('n.csv')), 'every table and view');
  assert.equal((await admin.fetch('/spaces/demo/plugins/sqlite/download?key=nope')).status, 404);
  // column order is the table's, even for number-like names; odd table names make safe file names; a broken
  // view is noted in the zip instead of failing it
  await mcp(t, tok, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE years (name TEXT, "2024" INTEGER)', "INSERT INTO years VALUES ('a', 5)", 'CREATE TABLE "../../evil" (x)', 'CREATE TABLE gone (x)', 'CREATE VIEW broken AS SELECT * FROM gone', 'DROP TABLE gone'] });
  assert.equal(await (await admin.fetch('/spaces/demo/plugins/sqlite/download?key=years')).text(), 'name,2024\r\na,5\r\n');
  assert.equal((await admin.fetch('/spaces/demo/plugins/sqlite/download?key=broken')).status, 409);
  const z2 = Buffer.from(await (await admin.fetch('/spaces/demo/plugins/sqlite/download?all=1')).arrayBuffer());
  assert.ok(!z2.includes(Buffer.from('../')), 'no path separators in zip entries');
  assert.ok(z2.includes(Buffer.from('_could_not_export.txt')) && z2.includes(Buffer.from('years.csv')));
  // the client can finish reading just before the server's cleanup runs; give it a moment, then insist
  const left = () => fs.readdirSync(t.config.tmpDir).filter((f) => f.startsWith('csv-'));
  for (let i = 0; i < 20 && left().length; i++) await new Promise((r) => setTimeout(r, 25));
  assert.deepEqual(left(), [], 'temp files are cleaned up');
  const asAgent = await fetch(t.base + '/spaces/demo/plugins/sqlite/download?key=msgs', { redirect: 'manual', headers: { authorization: `Bearer ${tok}` } });
  assert.notEqual(asAgent.status, 200, 'not with an agent token');
  assert.doesNotMatch(await asAgent.text(), /Ann/);
  assert.ok(t.db.prepare("SELECT 1 FROM activity_log WHERE action = 'plugin.downloaded'").get(), 'downloads are logged');
});
