// Keep a status page's data in its space's SQLite database, so an agent refreshes the data and never
// republishes the page. No dependencies; Node 24+.
//
//   GREENROOM_URL=https://greenroom.example.com GREENROOM_TOKEN=gra_… \
//     node status-db.mjs save <slug> data.json "what changed"
//   … node status-db.mjs load <slug> > data.json
//
// Or import { connect } and call save(data, note) / load() from your own script.
//
// The data is one JSON object. Its top-level lists of objects (or of plain values) become one table each;
// everything else goes in a `page` table. Every field is stored as its JSON value (NULL means the field
// was absent), so save then load gives back exactly the same object, nested lists included.
//
// Why revisions: db_exec runs one statement per call when it has ? parameters (and text holding ';' needs
// them), so a refresh can't be one transaction. Each save writes its rows under a new `rev`, reads them
// back, then flips meta.rev in one small statement. A page that loads mid-save still sees the old revision.

// SQLite names are case-insensitive, so every check on names compares them lowercased.
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';

const RESERVED = new Set(['rev', 'pos', '_item']);
const lc = (s) => s.toLowerCase();
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const quote = (name) => {
  if (!IDENT.test(name)) throw new Error(`Not usable as a column or table name: ${name}`);
  return `"${name}"`;
};

export function connect({ url = process.env.GREENROOM_URL, token = process.env.GREENROOM_TOKEN, slug }) {
  if (!url || !token || !slug) throw new Error('Needs a Greenroom URL, a token and a space slug');
  let id = 0;
  async function call(name, args) {
    const r = await fetch(new URL('/mcp', url), {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name, arguments: { slug, ...args } } }),
    });
    const body = await r.json().catch(() => ({}));
    if (body.error) throw new Error(`${name}: ${body.error.message}`);
    const res = body.result;
    if (!res || res.isError) throw new Error(`${name}: ${res?.content?.[0]?.text ?? `HTTP ${r.status}`}`);
    return res.structuredContent;
  }
  const query = async (sql, params) => (await call('db_query', { sql, ...(params && { params }) })).rows;
  const exec = (sql, params) => call('db_exec', { sql, ...(params && { params }) });

  async function all(table, rev, order) {
    const out = [];
    for (let off = 0; ; off += 1000) {
      const rows = await query(`SELECT * FROM ${quote(table)} WHERE rev = ? ORDER BY ${order} LIMIT 1000 OFFSET ?`, [rev, off]);
      out.push(...rows);
      if (rows.length < 1000) return out;
    }
  }

  async function columns(table) {
    return (await query('SELECT name FROM pragma_table_info(?)', [table])).map((r) => r.name);
  }

  /** Insert rows of one list: one INSERT per chunk, adding a column the first time a field appears. */
  async function insertList(table, rev, items) {
    await exec(`CREATE TABLE IF NOT EXISTS ${quote(table)} (rev INTEGER NOT NULL, pos INTEGER NOT NULL, _item TEXT, PRIMARY KEY (rev, pos))`);
    const have = new Map((await columns(table)).map((c) => [lc(c), c]));
    const fields = [], seen = new Map();
    for (const it of items) {
      if (it && typeof it === 'object' && !Array.isArray(it)) for (const k of Object.keys(it)) {
        if (RESERVED.has(lc(k))) throw new Error(`"${k}" is reserved; rename that field in ${table}`);
        if (seen.has(lc(k)) && seen.get(lc(k)) !== k) throw new Error(`"${seen.get(lc(k))}" and "${k}" in ${table} differ only in case; SQLite treats them as one column`);
        if (!seen.has(lc(k))) { seen.set(lc(k), k); fields.push(k); }
      }
    }
    for (const k of fields) {
      const existing = have.get(lc(k));
      if (existing === undefined) await exec(`ALTER TABLE ${quote(table)} ADD COLUMN ${quote(k)} TEXT`);
      // A column made as "Title" serves a field now called "title": SQLite matches either spelling, and
      // load() reads the field name back from the row, so rename the column to the new spelling.
      else if (existing !== k) await exec(`ALTER TABLE ${quote(table)} RENAME COLUMN ${quote(existing)} TO ${quote(k)}`);
    }
    const cols = ['rev', 'pos', '_item', ...fields];
    const per = Math.max(1, Math.floor(30000 / cols.length)); // stay under SQLite's limit on ? parameters
    for (let i = 0; i < items.length; i += per) {
      const chunk = items.slice(i, i + per), params = [];
      chunk.forEach((it, j) => {
        const obj = it && typeof it === 'object' && !Array.isArray(it);
        params.push(rev, i + j, obj ? null : JSON.stringify(it), ...fields.map((k) => (obj && k in it ? JSON.stringify(it[k]) : null)));
      });
      const one = `(${cols.map(() => '?').join(',')})`;
      await exec(`INSERT INTO ${quote(table)} (${cols.map(quote).join(',')}) VALUES ${chunk.map(() => one).join(',')}`, params);
    }
  }

  async function load(rev) {
    if (rev === undefined) {
      // Only "plugin off", "no database yet" and "no meta table yet" mean nothing was saved; a bad token or
      // URL must fail loudly.
      const m = await query("SELECT value FROM meta WHERE key = 'rev'").catch((e) => {
        if (/no database yet|no such table: meta|plugin is not enabled on this space/i.test(e.message)) return [];
        throw e;
      });
      if (!m.length) return null;
      rev = Number(m[0].value);
    }
    const out = {};
    for (const r of await all('page', rev, 'key')) out[r.key] = JSON.parse(r.value);
    const lists = out._lists ?? [];
    delete out._lists;
    for (const table of lists) {
      out[table] = (await all(table, rev, 'pos')).map((r) => {
        if (r._item !== null) return JSON.parse(r._item);
        const o = {};
        for (const [k, v] of Object.entries(r)) if (!RESERVED.has(k) && v !== null) o[k] = JSON.parse(v);
        return o;
      });
    }
    return out;
  }

  async function save(data, note = '') {
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('data must be an object');
    await call('configure_plugin', { plugin: 'sqlite', enabled: true }); // no-op when already on
    await exec(['CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)',
      'CREATE TABLE IF NOT EXISTS page (rev INTEGER NOT NULL, key TEXT NOT NULL, value TEXT, PRIMARY KEY (rev, key))']);
    const cur = await query("SELECT value FROM meta WHERE key = 'rev'");
    const rev = cur.length ? Number(cur[0].value) + 1 : 1;
    const lists = Object.keys(data).filter((k) => Array.isArray(data[k]));
    if (lists.some((k) => ['page', 'meta'].includes(lc(k)))) throw new Error('"page" and "meta" are reserved top-level keys');
    lists.forEach(quote);
    if (new Set(lists.map(lc)).size !== lists.length) throw new Error('Two top-level lists differ only in case; SQLite treats them as one table');
    const tables = ['page', ...lists];
    // Clear leftovers of a save that stopped half-way at this same revision.
    for (const t of tables) await exec(`DELETE FROM ${quote(t)} WHERE rev = ?`, [rev]).catch(() => {});
    const scalars = Object.entries(data).filter(([k]) => !lists.includes(k));
    if (scalars.some(([k]) => lc(k) === '_lists')) throw new Error('"_lists" is a reserved key');
    const pageRows = [...scalars, ['_lists', lists]];
    await exec(`INSERT INTO page (rev, key, value) VALUES ${pageRows.map(() => '(?,?,?)').join(',')}`,
      pageRows.flatMap(([k, v]) => [rev, k, JSON.stringify(v)]));
    for (const t of lists) await insertList(t, rev, data[t]);
    // Read it back before the page can see it.
    if (JSON.stringify(canon(await load(rev))) !== JSON.stringify(canon(data))) {
      throw new Error(`Revision ${rev} did not read back as saved; the page still shows the previous one`);
    }
    // Pages can read these tables (never write them). Merges per table, so other tables keep their access.
    await call('configure_plugin', { plugin: 'sqlite', settings: { tables: Object.fromEntries(['meta', ...tables].map((t) => [t, 'read'])) } });
    await exec("INSERT INTO meta (key, value) VALUES ('rev', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [String(rev)]);
    await exec("INSERT INTO meta (key, value) VALUES ('saved', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      [JSON.stringify({ rev, note, at: new Date().toISOString() })]);
    // Keep two revisions back. Prune every list table this space has ever had, so a list dropped from the
    // data doesn't linger; once it has no rows left, close it to pages.
    const known = await query("SELECT value FROM meta WHERE key = 'lists'");
    const ever = [...new Set([...(known.length ? JSON.parse(known[0].value) : []), ...lists])];
    for (const t of ['page', ...ever]) await exec(`DELETE FROM ${quote(t)} WHERE rev < ?`, [rev - 2]).catch(() => {});
    const gone = ever.filter((t) => !lists.includes(t));
    const empty = [];
    for (const t of gone) if (!(await query(`SELECT 1 FROM ${quote(t)} LIMIT 1`).catch(() => [])).length) empty.push(t);
    if (empty.length) await call('configure_plugin', { plugin: 'sqlite', settings: { tables: Object.fromEntries(empty.map((t) => [t, 'off'])) } });
    await exec("INSERT INTO meta (key, value) VALUES ('lists', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      [JSON.stringify(ever.filter((t) => !empty.includes(t)))]);
    return rev;
  }

  return { save, load, query, exec, call };
}

// Key order doesn't survive SQL; compare with keys sorted.
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]));
  return v;
}

// Run as a script (also when its path has spaces or goes through a symlink).
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const [cmd, slug, file, note] = process.argv.slice(2);
  const db = connect({ slug });
  if (cmd === 'save' && file) {
    const fs = await import('node:fs');
    console.log(`saved revision ${await db.save(JSON.parse(fs.readFileSync(file, 'utf8')), note)}`);
  } else if (cmd === 'load') {
    console.log(JSON.stringify(await db.load(), null, 2));
  } else {
    console.error('usage: node status-db.mjs save <slug> data.json [note] | load <slug>');
    process.exit(2);
  }
}
