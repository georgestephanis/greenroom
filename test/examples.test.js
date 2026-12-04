// The worked examples in examples/ and skills/greenroom/SKILL.md, run against a real instance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { boot, setupAdmin } from './helpers.js';
import { connect } from '../examples/status-page/status-db.mjs';

const DOC = { 'sec-fetch-dest': 'document' };
const read = (p) => fs.readFileSync(new URL(`../examples/${p}`, import.meta.url), 'utf8');

async function world(x, perms) {
  const t = await boot(); x.after(t.close);
  const admin = await setupAdmin(t);
  await admin.post('/api/spaces', { name: 'Demo', slug: 'demo' });
  await admin.post('/api/admin/plugins/sqlite', { enabled: true });
  const token = (await (await admin.post('/api/tokens', { name: 'agent', spaces: ['demo'], perms })).json()).token;
  return { t, admin, token };
}
const docToken = async (c) => /greenroom-doc-token" content="([^"]+)"/.exec(await (await c.fetch('/s/demo/', { headers: DOC })).text())?.[1];
const api = (t, tok, body) => fetch(t.base + '/s/demo/_gr/db', { method: 'POST', headers: { 'content-type': 'application/json', 'x-gr-doc-token': tok }, body: JSON.stringify(body) });
const mcp = async (t, token, name, args) => (await (await fetch(t.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) })).json()).result;

test('status page example: save and load round-trip, revisions, and read-only tables for the page', async (x) => {
  const { t, admin, token } = await world(x, ['publish', 'db', 'read']);
  const db = connect({ url: t.base, token, slug: 'demo' });
  const sample = JSON.parse(read('status-page/sample.json'));
  assert.equal(await db.load(), null, 'nothing saved yet');
  assert.equal(await db.save(sample, 'first'), 1);
  assert.deepStrictEqual(await db.load(), sample, 'exact round trip, nulls and nested lists included');

  // a later save may add fields and lists; the page flips to it in one step
  const next = structuredClone(sample);
  next.tasks[3].status = 'in progress';
  next.tasks[3].notes = 'Started; a semicolon; and "quotes" are fine';
  next.risks = [{ what: 'Launch date', level: 'medium' }];
  assert.equal(await db.save(next, 'second'), 2);
  assert.deepStrictEqual(await db.load(), next);
  await db.save(next); await db.save(next);
  assert.deepEqual((await db.query('SELECT DISTINCT rev FROM tasks ORDER BY rev')).map((r) => r.rev), [2, 3, 4], 'keeps two revisions back');

  // the page: publish it, then read as a team member would; the tables are read-only to it
  assert.equal((await admin.post('/api/spaces/demo/versions', { files: [{ path: 'index.html', content: read('status-page/index.html') }] })).status, 201);
  const dt = await docToken(admin);
  assert.ok(dt);
  const rev = (await (await api(t, dt, { op: 'select', table: 'meta', where: [{ col: 'key', op: '=', value: 'rev' }] })).json()).rows[0].value;
  assert.equal(rev, '4');
  const tasks = (await (await api(t, dt, { op: 'select', table: 'tasks', where: [{ col: 'rev', op: '=', value: 4 }], order: [{ col: 'pos' }] })).json()).rows;
  assert.equal(JSON.parse(tasks[3].notes), next.tasks[3].notes);
  assert.equal((await api(t, dt, { op: 'insert', table: 'tasks', values: { rev: 9, pos: 0 } })).status, 403, 'pages cannot write');
});

test('shared checklist example: a read+write table needs db and share, then the page writes rows', async (x) => {
  const { t, admin, token } = await world(x, ['publish', 'db', 'share', 'read']);
  const dbOnly = (await (await admin.post('/api/tokens', { name: 'db only', spaces: ['demo'], perms: ['db', 'read'] })).json()).token;
  await mcp(t, token, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true });
  await mcp(t, token, 'db_exec', { slug: 'demo', sql: ['CREATE TABLE checklist (id INTEGER PRIMARY KEY, item TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, updated_at TEXT)', "INSERT INTO checklist (item) VALUES ('First item')"] });
  const refused = await fetch(t.base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${dbOnly}`, 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'configure_plugin', arguments: { slug: 'demo', plugin: 'sqlite', settings: { tables: { checklist: 'read+write' } } } } }) });
  assert.equal(refused.status, 403, 'writable from pages needs share');
  const ok = await mcp(t, token, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables: { checklist: 'read+write' } } });
  assert.equal(ok.structuredContent.settings.tables.checklist, 'read+write');

  await admin.post('/api/spaces/demo/versions', { files: [{ path: 'index.html', content: read('shared-checklist/index.html') }] });
  const dt = await docToken(admin);
  assert.equal((await api(t, dt, { op: 'insert', table: 'checklist', values: { item: 'Added from the page' } })).status, 200);
  assert.equal((await api(t, dt, { op: 'update', table: 'checklist', values: { done: 1 }, where: [{ col: 'id', op: '=', value: 1 }] })).status, 200);
  const rows = (await mcp(t, token, 'db_query', { slug: 'demo', sql: 'SELECT item, done FROM checklist ORDER BY id' })).structuredContent.rows;
  assert.deepEqual(rows, [{ item: 'First item', done: 1 }, { item: 'Added from the page', done: 0 }]);
});

// Each form example's setup.sql, run as the skill says: one db_exec with the statements as an array.
const statements = (p) => read(p).split('\n').filter((l) => !l.startsWith('--')).join('\n').split(/;\s*\n/).map((s) => s.trim().replace(/;$/, '')).filter(Boolean);
async function formWorld(x, example, tables) {
  const w = await world(x, ['publish', 'db', 'share', 'read']);
  const { t, admin, token } = w;
  await mcp(t, token, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', enabled: true });
  const made = await mcp(t, token, 'db_exec', { slug: 'demo', sql: statements(`${example}/setup.sql`) });
  assert.ok(!made.isError, made.content?.[0]?.text);
  await mcp(t, token, 'configure_plugin', { slug: 'demo', plugin: 'sqlite', settings: { tables } });
  await admin.post('/api/spaces/demo/versions', { files: [{ path: 'index.html', content: read(`${example}/index.html`) }] });
  return { ...w, dt: await docToken(admin), q: async (sql) => (await mcp(t, token, 'db_query', { slug: 'demo', sql })).structuredContent.rows };
}
const rowsOf = async (r) => { assert.equal(r.status, 200); return (await r.json()).rows; };

test('contact form example: the page sends messages it can never read back', async (x) => {
  const { t, dt, q } = await formWorld(x, 'contact-form', { messages: 'insert' });
  assert.equal((await api(t, dt, { op: 'insert', table: 'messages', values: { name: 'Ann', email: 'ann@example.test', topic: 'Question', message: 'Hi; is this on?' } })).status, 200);
  assert.equal((await api(t, dt, { op: 'select', table: 'messages' })).status, 403);
  assert.equal((await api(t, dt, { op: 'insert', table: 'messages', values: { name: 'No message' } })).status, 400, 'NOT NULL columns still apply');
  assert.deepEqual(await q('SELECT name, message FROM messages'), [{ name: 'Ann', message: 'Hi; is this on?' }]);
});

test('survey example: answers are private, the page shows only totals', async (x) => {
  const { t, dt } = await formWorld(x, 'survey', { responses: 'insert', survey_summary: 'read', survey_ratings: 'read', survey_channels: 'read' });
  for (const [rating, channel, comment] of [[5, 'Email', 'Great'], [4, 'Chat', null], [5, 'Email', 'private note']]) {
    assert.equal((await api(t, dt, { op: 'insert', table: 'responses', values: { rating, channel, comment } })).status, 200);
  }
  assert.equal((await api(t, dt, { op: 'insert', table: 'responses', values: { rating: 9, channel: 'Email' } })).status, 400, 'CHECK constraints still apply');
  assert.equal((await api(t, dt, { op: 'select', table: 'responses' })).status, 403, 'comments stay private');
  assert.deepEqual(await rowsOf(await api(t, dt, { op: 'select', table: 'survey_summary' })), [{ responses: 3, avg_rating: 4.67 }]);
  assert.deepEqual(await rowsOf(await api(t, dt, { op: 'select', table: 'survey_ratings', order: [{ col: 'rating' }] })), [{ rating: 4, n: 1 }, { rating: 5, n: 2 }]);
  assert.deepEqual(await rowsOf(await api(t, dt, { op: 'select', table: 'survey_channels', order: [{ col: 'channel' }] })), [{ channel: 'Chat', n: 1 }, { channel: 'Email', n: 2 }]);
});

test('petition example: collects more than it shows; the page sees five names and a total', async (x) => {
  const { t, dt, q } = await formWorld(x, 'petition', { signatures: 'insert', petition_recent: 'read', petition_total: 'read' });
  for (const n of ['Ann', 'Bo', 'Cy', 'Di', 'Ed', 'Flo', 'Gus']) {
    assert.equal((await api(t, dt, { op: 'insert', table: 'signatures', values: { name: n, email: `${n.toLowerCase()}@example.test`, city: 'Springfield', comment: 'Yes' } })).status, 200);
  }
  const recent = await rowsOf(await api(t, dt, { op: 'select', table: 'petition_recent' }));
  assert.deepEqual(recent.map((r) => r.name), ['Gus', 'Flo', 'Ed', 'Di', 'Cy']);
  assert.deepEqual(Object.keys(recent[0]).sort(), ['created_at', 'name'], 'no email, town or comment');
  assert.deepEqual(await rowsOf(await api(t, dt, { op: 'select', table: 'petition_total' })), [{ signed: 7 }]);
  assert.equal((await api(t, dt, { op: 'select', table: 'signatures' })).status, 403);
  assert.equal((await q('SELECT count(*) AS n FROM signatures WHERE email LIKE \'%@example.test\''))[0].n, 7, 'the organisers have everything');
});
