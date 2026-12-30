// The sqlite plugin: one SQLite database per space (node:sqlite, no native deps) for the space's own
// pages, plus MCP tools and per-space snapshots tied to versions.
//   browser -> structured ops only (select/insert/update/delete + filters), gated by a per-table policy
//              and a per-document token (rule 7). The browser never sends SQL.
//   MCP     -> raw SQL, needs the `db` scope.
// The connection is opened per call and closed after it: no timers, nothing idle to hold memory.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pipeline } from 'node:stream/promises';
import { DatabaseSync } from 'node:sqlite';
import { definePlugin } from '../plugins.js';
import { httpErr } from '../auth.js';
import { injectDocToken } from '../security.js';
import { sha256hex, now } from '../util.js';
import { ZipWriter } from '../zip.js';

const MAX_BYTES = 100 * 1024 * 1024; // database size cap, so a runaway insert can't fill a small box
const MAX_SNAPSHOTS = 100; // the most `keep` allows
const MAX_ROWS = 1000;
// What pages may do with a table at each level. `insert` alone is write-only: a form can add rows but
// never read them back, so one respondent can't see another's answers.
const POLICY = ['off', 'insert', 'read', 'read+insert', 'read+write'];
const ALLOW = {
  off: [], insert: ['insert'], read: ['select'], 'read+insert': ['select', 'insert'], 'read+write': ['select', 'insert', 'update', 'delete'],
};
const allows = (level, op) => (ALLOW[level] ?? []).includes(op);
const OPS = { '=': '=', '!=': '!=', '<': '<', '<=': '<=', '>': '>', '>=': '>=', like: 'LIKE' };
const MAGIC = 'SQLite format 3\0';

const dbFile = (dir) => path.join(dir, 'app.sqlite');
const quote = (id) => `"${id.replace(/"/g, '""')}"`;
const lit = (s) => `'${s.replace(/'/g, "''")}'`;
const MAX_VALUE = 8 * 1024 * 1024; // SQLITE_LIMIT_LENGTH: no string or blob above this, so zeroblob(1e9) fails instead of filling RAM
const MAX_RESPONSE = 16 * 1024 * 1024; // JSON bytes per response; the rest is cut and `truncated` is set
// node:sqlite rows have a null prototype; BLOBs come back as Uint8Array, sent as { base64 }.
const plain = (row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, v instanceof Uint8Array ? { base64: Buffer.from(v).toString('base64') } : v]));
/** Rows from a statement, capped by count and by JSON size. */
function collect(stmt, args, max = MAX_ROWS) {
  const rows = [];
  let bytes = 0;
  for (const r of stmt.iterate(...args)) {
    const row = plain(r);
    bytes += JSON.stringify(row).length;
    if (bytes > MAX_RESPONSE) return { rows, truncated: true };
    rows.push(row);
    if (rows.length >= max) return { rows, truncated: true };
  }
  return { rows, truncated: false };
}

function open(dir, { readOnly = false, create = false } = {}) {
  if (!create && !fs.existsSync(dbFile(dir))) return null;
  const db = new DatabaseSync(dbFile(dir), { readOnly, limits: { length: MAX_VALUE } }); // `limits` needs Node 24.x; collect() still caps the response without it
  // max_page_count is in pages, and an imported file may use any page size (512 B to 64 KiB).
  if (!readOnly) db.exec(`PRAGMA max_page_count = ${Math.floor(MAX_BYTES / db.prepare('PRAGMA page_size').get().page_size)}; PRAGMA foreign_keys = ON`);
  return db;
}
function withDb(dir, opts, fn) {
  const db = open(dir, opts);
  if (!db) return fn(null);
  try { return fn(db); } finally { db.close(); }
}

// Views count as tables for access: a page can read a view (counts, the latest few rows, chosen columns)
// of a table it may only insert into, so it never sees the rows themselves. Views are never written.
const objects = (db) => db.prepare("SELECT name, type FROM sqlite_schema WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name").all();
const tables = (db) => objects(db).map((r) => r.name);
const isView = (db, t) => objects(db).some((r) => r.name === t && r.type === 'view');
const columns = (db, t) => db.prepare(`PRAGMA table_info(${quote(t)})`).all().map((c) => ({ name: c.name, type: c.type, pk: !!c.pk, notnull: !!c.notnull }));
const schemaHash = (db) => sha256hex(db.prepare('SELECT type, name, sql FROM sqlite_schema ORDER BY type, name').all().map((r) => `${r.type}|${r.name}|${r.sql}`).join('\n'));

// Raw SQL from MCP. Only the first statement of a string runs (that is how node:sqlite prepares), so the
// guard looks at the first keyword: no ATTACH (it would reach other files, including the core database),
// no VACUUM INTO (writes arbitrary paths), no PRAGMA. Several statements go in as an array.
function guard(sql, allowed) {
  if (typeof sql !== 'string' || !sql.trim()) throw httpErr(400, 'sql must be a non-empty string');
  const first = sql.replace(/^(\s|--[^\n]*\n|\/\*[\s\S]*?\*\/)+/, '').match(/^[a-z]+/i)?.[0].toUpperCase();
  if (!allowed.includes(first)) throw httpErr(400, `Only ${allowed.join(', ')} statements are allowed here`);
  // ponytail: prepare() would silently run only the first statement; refuse a second one instead (use the array form, and ? params for text holding ';').
  if (/;\s*[^\s;]/.test(sql)) throw httpErr(400, 'One statement per string; pass an array to run several');
  return sql;
}
const params = (a) => {
  const p = a ?? [];
  if (!Array.isArray(p) || p.some((v) => v !== null && !['string', 'number', 'boolean'].includes(typeof v))) throw httpErr(400, 'params must be an array of strings, numbers, booleans or null');
  return p.map((v) => (typeof v === 'boolean' ? Number(v) : v));
};
const wrap = (fn) => { try { return fn(); } catch (e) { throw e.status ? e : httpErr(400, `SQL error: ${e.message}`); } };

// ---- structured ops (the browser) ----
function filters(db, cols, where) {
  if (where === undefined) return { sql: '', args: [] };
  if (!Array.isArray(where) || where.length > 20) throw httpErr(400, 'where must be an array of up to 20 filters');
  const parts = [], args = [];
  for (const f of where) {
    if (!f || !cols.includes(f.col) || !OPS[f.op] || !['string', 'number', 'boolean'].includes(typeof f.value)) throw httpErr(400, 'Each filter needs a known column, an operator (= != < <= > >= like) and a value');
    parts.push(`${quote(f.col)} ${OPS[f.op]} ?`);
    args.push(typeof f.value === 'boolean' ? Number(f.value) : f.value);
  }
  return { sql: parts.length ? ` WHERE ${parts.join(' AND ')}` : '', args };
}
function values(cols, v, emptyOk) {
  const keys = v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v) : null;
  if (!keys || (!keys.length && !emptyOk) || keys.some((k) => !cols.includes(k))) throw httpErr(400, 'values must be an object of known columns');
  return { keys, args: params(keys.map((k) => v[k])) };
}
// Columns the server fills in on every page insert and update, from who the viewer is, so a page can't write
// someone else's name. Viewers without an account (share links, public spaces) are stamped NULL.
function stamps(stamp, table, cols, viewer, sent) {
  // Any case, for tables and columns: SQLite ignores it, and a mismatch must not quietly leave a column open to pages.
  const want = Object.entries(stamp ?? {}).filter(([t]) => t.toLowerCase() === table.toLowerCase()).flatMap(([, m]) => Object.entries(m))
    .map(([c, field]) => [cols.find((x) => x.toLowerCase() === c.toLowerCase()), field, c]);
  for (const [c, , named] of want) {
    if (!c) throw httpErr(409, `The stamp setting names the column "${named}", which the table "${table}" does not have`);
    if (sent.includes(c)) throw httpErr(400, `${c} is filled in by the server; leave it out`);
  }
  return { keys: want.map(([c]) => c), args: want.map(([, field]) => (viewer?.kind === 'team' ? viewer[field] : null)) };
}
function structured(dir, { tables: policy, stamp }, b, viewer) {
  if (!b || typeof b !== 'object') throw httpErr(400, 'Bad request');
  return withDb(dir, { readOnly: b.op === 'select' || b.op === 'tables' }, (db) => {
    if (!db) { if (b.op === 'tables') return { tables: [] }; throw httpErr(404, 'This space has no database yet'); }
    const visible = tables(db).filter((t) => (ALLOW[policy[t]] ?? []).length > 0);
    if (b.op === 'tables') return { tables: visible.map((t) => ({ name: t, ...(isView(db, t) && { view: true }), access: policy[t], columns: columns(db, t) })) };
    if (!['select', 'insert', 'update', 'delete'].includes(b.op)) throw httpErr(400, 'op must be select, insert, update, delete or tables');
    if (!visible.includes(b.table)) throw httpErr(404, 'No such table');
    if (b.op !== 'select' && isView(db, b.table)) throw httpErr(403, `${b.table} is a view; pages can only read it`);
    if (!allows(policy[b.table], b.op)) throw httpErr(403, `This table is ${policy[b.table]}; ${b.op} is not allowed`);
    const cols = columns(db, b.table).map((c) => c.name), t = quote(b.table);
    const stamped = () => {
      const s = stamps(stamp, b.table, cols, viewer, Object.keys(b.values ?? {}));
      const v = values(cols, b.values, s.keys.length > 0); // {} is enough when the server fills in the rest
      return { keys: [...v.keys, ...s.keys], args: [...v.args, ...s.args] };
    };
    return wrap(() => {
      if (b.op === 'select') {
        const w = filters(db, cols, b.where);
        if (b.order !== undefined && (!Array.isArray(b.order) || b.order.length > 10)) throw httpErr(400, 'order must be an array of up to 10 { col, dir }');
        const order = (b.order ?? []).map((o) => {
          if (!cols.includes(o?.col)) throw httpErr(400, 'Unknown order column');
          return `${quote(o.col)} ${o.dir === 'desc' ? 'DESC' : 'ASC'}`;
        });
        const limit = Math.min(Math.max(Math.trunc(Number(b.limit ?? 100)) || 0, 1), MAX_ROWS);
        const offset = Math.max(Math.trunc(Number(b.offset ?? 0)) || 0, 0);
        return collect(db.prepare(`SELECT * FROM ${t}${w.sql}${order.length ? ` ORDER BY ${order.join(', ')}` : ''} LIMIT ${limit} OFFSET ${offset}`), w.args, Infinity);
      }
      let r;
      // A page that can't read this table learns nothing about its rows from an insert: no row id (it
      // counts the rows) and no constraint text (a UNIQUE error would confirm someone else's value).
      const blind = !allows(policy[b.table], 'select');
      if (b.op === 'insert') {
        const v = stamped();
        try {
          r = db.prepare(`INSERT INTO ${t} (${v.keys.map(quote).join(', ')}) VALUES (${v.keys.map(() => '?').join(', ')})`).run(...v.args);
        } catch (e) {
          if (blind && !e.status) throw httpErr(400, 'The row was not accepted: a value is missing or not allowed');
          throw e;
        }
        if (blind) return { changes: Number(r.changes) };
      } else {
        const w = filters(db, cols, b.where);
        if (!w.args.length) throw httpErr(400, `${b.op} needs at least one filter`);
        if (b.op === 'update') {
          const v = stamped();
          r = db.prepare(`UPDATE ${t} SET ${v.keys.map((k) => `${quote(k)} = ?`).join(', ')}${w.sql}`).run(...v.args, ...w.args);
        } else r = db.prepare(`DELETE FROM ${t}${w.sql}`).run(...w.args);
      }
      return { changes: Number(r.changes), lastInsertRowid: Number(r.lastInsertRowid) };
    });
  });
}

// ---- CSV downloads (the dashboard; a person, never a page) ----
// RFC 4180. A cell that a spreadsheet would run as a formula (= + - @, tab, CR) gets a leading ' so opening
// a download can't execute something a page visitor typed into a form. BLOBs are base64.
function csvCell(v) {
  if (v === null || v === undefined) return '';
  let s = v instanceof Uint8Array ? Buffer.from(v).toString('base64') : String(v);
  if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]|^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
// Rows come back as arrays in the statement's column order: as objects, number-like column names
// ("2024") would jump ahead of the others and land under the wrong header. Lines are batched into
// Buffers so a large table streams instead of being built in memory.
function* csvChunks(db, t) {
  const st = db.prepare(`SELECT * FROM ${quote(t)}`);
  st.setReturnArrays(true);
  let buf = st.columns().map((c) => csvCell(c.name)).join(',') + '\r\n';
  for (const row of st.iterate()) {
    buf += row.map(csvCell).join(',') + '\r\n';
    if (buf.length > 1 << 16) { yield Buffer.from(buf); buf = ''; }
  }
  if (buf) yield Buffer.from(buf);
}
// A table name made safe as a file name: no path separators or leading dots (zip-slip), unique in the zip.
const fileName = (t, used) => {
  const base = t.replace(/[\\/\x00-\x1f]/g, '_').replace(/^\.+/, '_').slice(0, 100) || '_';
  let name = `${base}.csv`;
  for (let i = 2; used.has(name.toLowerCase()); i++) name = `${base}-${i}.csv`;
  used.add(name.toLowerCase());
  return name;
};

// ---- snapshots ----
const stateFile = (dir) => path.join(dir, 'snapshots.json');
const readState = (dir) => { try { return JSON.parse(fs.readFileSync(stateFile(dir), 'utf8')); } catch { return { schema: null, snapshots: [] }; } };
const writeState = (dir, s) => fs.writeFileSync(stateFile(dir), JSON.stringify(s, null, 2));

/** VACUUM INTO a temp file (a consistent copy, even mid-write), keep it in the CAS. Identical copies dedupe there. */
function copyOut(dir, tmpDir) {
  const tmp = path.join(tmpDir, `sqlite-${crypto.randomUUID()}`);
  withDb(dir, { readOnly: true }, (db) => db.exec(`VACUUM INTO ${lit(tmp)}`));
  return tmp;
}
async function snapshot(ctx, space, dir, version, trigger, keep) {
  if (!fs.existsSync(dbFile(dir))) return null;
  const tmp = copyOut(dir, ctx.tmpDir);
  try {
    const { sha256, size } = await ctx.cas.storeStream(fs.createReadStream(tmp));
    const st = readState(dir);
    st.snapshots = [{ id: crypto.randomUUID(), version, sha256, size, created_at: now(), trigger }, ...st.snapshots].slice(0, keep);
    st.schema = withDb(dir, { readOnly: true }, schemaHash);
    writeState(dir, st);
    return st.snapshots[0];
  } finally { fs.rmSync(tmp, { force: true }); }
}

export default definePlugin({
  name: 'sqlite',
  version: '1.0.0',
  description: 'A SQLite database for the space’s own pages, MCP tools and snapshots tied to versions.',
  // Agents with `db` may switch it on and set these. Whatever pages can do reaches anyone who can open
  // them, share-link viewers included. So `db` alone may only open a closed table for reading (off -> read)
  // or narrow access; any other widening (letting pages add or change rows, or read a table they could only
  // insert into) also takes `share`. Judged on the space's state before and after, so switching the plugin
  // back on over access a person had granted counts as granting it again. Any change to `stamp` takes `share`
  // too: adding one shows members' names to whoever reads the table, removing one lets pages forge them.
  // Opening an already stamped table for reading stays `db`, like any other table: names in it are data, and
  // `db` could copy them to a new table anyway.
  agent: {
    perm: 'db',
    needs: ({ before, after }) => {
      const ops = (st, t) => new Set(st.enabled ? ALLOW[st.settings.tables?.[t]] ?? [] : []);
      for (const t of Object.keys(after.settings.tables ?? {})) {
        const was = ops(before, t), gained = [...ops(after, t)].filter((op) => !was.has(op));
        if (gained.length && !(was.size === 0 && gained.length === 1 && gained[0] === 'select')) return ['share'];
      }
      return JSON.stringify(before.settings.stamp) === JSON.stringify(after.settings.stamp) ? [] : ['share'];
    },
  },
  spaceSettings: {
    tables: {
      type: 'map', values: POLICY, default: {}, label: 'What pages can do with each table',
      // Drawn as checkboxes per table. Ticked boxes become the smallest level that allows all of them.
      flags: { select: 'Read', insert: 'Add rows', update: 'Edit and delete' },
      valueFlags: Object.fromEntries(POLICY.map((p) => [p, ALLOW[p].filter((op) => op !== 'delete')])),
    },
    // { table: { column: 'name' | 'id' } }
    stamp: { type: 'map', nested: true, values: ['name', 'id'], default: {}, label: 'Columns filled in with the signed-in person when a page adds or changes a row (table.column: name or id, one per line). Anyone who can read the table sees them.' },
    snapshots: { type: 'enum', values: ['off', 'schema', 'publish', 'manual'], default: 'schema', label: 'Snapshots: off, on schema change, on every publish, manual' },
    keep: { type: 'number', min: 1, max: 100, default: 10, label: 'Snapshots to keep' },
  },
  // For the space page: list the tables and views so a person ticks boxes per table instead of typing
  // names, and offer each one as a CSV download (or all of them as a zip). Core calls these only for a
  // credential that may use the space's database, while the plugin is active.
  dashboard: {
    keys: {
      tables: ({ dir }) => withDb(dir, { readOnly: true }, (db) => (db ? objects(db).map(({ name, type }) => ({
        key: name, view: type === 'view', flags: type === 'view' ? ['select'] : undefined, note: type === 'view' ? 'view' : undefined,
      })) : [])),
    },
    downloads: ({ dir }) => withDb(dir, { readOnly: true }, (db) => {
      const names = db ? tables(db) : [];
      return names.length ? [...names.map((t) => ({ key: t, label: `${t}.csv` })), { all: true, label: 'All tables and views (.zip)' }] : [];
    }),
    // One table or view as CSV, or (all) every one of them as a zip. Written to a temp file core streams and
    // deletes, so nothing large sits in memory.
    async download({ dir, key, all, space, tmpDir }) {
      const db = open(dir, { readOnly: true });
      if (!db) throw httpErr(404, 'This space has no database yet');
      const file = path.join(tmpDir, `csv-${crypto.randomUUID()}.${all ? 'zip' : 'csv'}`);
      try {
        if (!all) {
          if (!tables(db).includes(key)) throw httpErr(404, 'No such table');
          let fd;
          try {
            fd = fs.openSync(file, 'w');
            for (const chunk of csvChunks(db, key)) fs.writeSync(fd, chunk);
          } catch (e) { throw e.status ? e : httpErr(409, `Could not read ${key}: ${e.message}`); } finally { if (fd !== undefined) fs.closeSync(fd); }
          return { filename: `${space.slug}-${key}.csv`, type: 'text/csv; charset=utf-8', file };
        }
        const zip = new ZipWriter(file), used = new Set(), broken = [];
        try {
          for (const t of tables(db)) {
            // A view over a dropped table can't be read; note it and keep going rather than fail the whole zip.
            try { db.prepare(`SELECT * FROM ${quote(t)} LIMIT 0`).all(); } catch (e) { broken.push(`${t}: ${e.message}`); continue; }
            await zip.add(fileName(t, used), csvChunks(db, t));
          }
          if (broken.length) await zip.add(fileName('_could_not_export', used).replace(/\.csv$/, '.txt'), Buffer.from(broken.join('\n') + '\n'));
          await zip.finish();
        } catch (e) { zip.abort(); throw e; }
        return { filename: `${space.slug}-tables.zip`, type: 'application/zip', file };
      } catch (e) {
        fs.rmSync(file, { force: true });
        throw e;
      } finally { db.close(); }
    },
  },
  register(ctx) {
    // Rule 7: documents of spaces with this plugin carry a token in a <meta>; /_gr/db needs it.
    ctx.transform(({ html, docToken }) => injectDocToken(html, docToken()));

    ctx.serve({
      path: '/_gr/db.js', auth: 'none',
      handler: () => ({ type: 'text/javascript; charset=utf-8', body: CLIENT }), // carries no secret
    });
    ctx.serve({
      path: '/_gr/db', methods: ['POST'], auth: 'token',
      handler: ({ body, settings, dir, viewer }) => ({ json: structured(dir, settings, body, viewer) }),
    });

    const slugArg = { slug: { type: 'string', description: 'Space slug' } };
    ctx.mcp.tool('db_schema', { description: 'Tables and columns of the space’s SQLite database, with each table’s browser access policy.', inputSchema: { type: 'object', properties: {}, required: [] }, perm: 'db' },
      ({ dir, settings }) => withDb(dir, { readOnly: true }, (db) => ({ tables: db ? objects(db).map(({ name: t, type }) => ({ name: t, ...(type === 'view' && { view: true }), access: settings.tables[t] ?? 'off', stamp: Object.entries(settings.stamp).find(([k]) => k.toLowerCase() === t.toLowerCase())?.[1], columns: columns(db, t) })) : [] })));
    ctx.mcp.tool('db_query', { description: `Run one read-only SQL statement (SELECT, WITH or EXPLAIN) with ? parameters. Up to ${MAX_ROWS} rows; BLOBs come back as { base64 }.`, inputSchema: { type: 'object', properties: { sql: { type: 'string' }, params: { type: 'array' } }, required: ['sql'] }, perm: 'db' },
      ({ args, dir }) => withDb(dir, { readOnly: true }, (db) => {
        if (!db) throw httpErr(404, 'This space has no database yet');
        guard(args.sql, ['SELECT', 'WITH', 'EXPLAIN']);
        // ponytail: rows and bytes are capped, time is not. node:sqlite has no progress handler, so a runaway
        // recursive CTE that yields no rows holds the event loop until it ends. Ceiling: one db-scoped token
        // can stall the box; upgrade path is running db_query in a worker_thread and terminate() on a deadline.
        return wrap(() => collect(db.prepare(args.sql), params(args.params)));
      }));
    ctx.mcp.tool('db_exec', { description: 'Run SQL that changes the database (INSERT, UPDATE, DELETE, REPLACE, CREATE, DROP, ALTER). One statement per string; pass an array to run several in one transaction. Creates the database on first use.', inputSchema: { type: 'object', properties: { sql: { oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] }, params: { type: 'array' } }, required: ['sql'] }, perm: 'db' },
      ({ args, dir }) => {
        const list = [].concat(args.sql);
        if (list.length > 100) throw httpErr(400, 'At most 100 statements per call');
        for (const s of list) guard(s, ['INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'CREATE', 'DROP', 'ALTER', 'WITH']);
        fs.mkdirSync(dir, { recursive: true });
        return withDb(dir, { create: true }, (db) => wrap(() => {
          let changes = 0;
          db.exec('BEGIN');
          try {
            for (const s of list) changes += Number(db.prepare(s).run(...(list.length === 1 ? params(args.params) : [])).changes);
            db.exec('COMMIT');
          } catch (e) { try { db.exec('ROLLBACK'); } catch {} throw e; } // SQLITE_FULL has already rolled back; keep its error
          return { changes };
        }));
      });
    ctx.mcp.tool('db_checkpoint', { description: 'Snapshots of the database. action: "create" now, "list", or "restore" a snapshot by its id from "list" (the current database is snapshotted first).', inputSchema: { type: 'object', properties: { action: { enum: ['create', 'list', 'restore'] }, id: { type: 'string' } }, required: ['action'] }, perm: 'db' },
      async ({ args, dir, settings, space }) => {
        const cur = ctx.currentVersion?.(space);
        if (args.action === 'list') return { snapshots: readState(dir).snapshots };
        if (args.action === 'create') return { snapshot: await snapshot(ctx, space, dir, cur ?? 0, 'manual', settings.keep) ?? null };
        if (args.action !== 'restore') throw httpErr(400, 'action must be create, list or restore');
        // By id: a manual and a before-restore snapshot can share a version number.
        const snap = readState(dir).snapshots.find((s) => s.id === args.id);
        if (!snap || !ctx.cas.has(snap.sha256)) throw httpErr(404, 'No such snapshot');
        await snapshot(ctx, space, dir, cur ?? 0, 'before-restore', settings.keep);
        await restore(ctx, dir, ctx.cas.stream(snap.sha256));
        return { restored: snap.id, version: snap.version };
      });

    // Snapshots follow versions: after a publish, per the space's mode.
    ctx.on('version.created', async ({ space, number, settings, dir }) => {
      const mode = settings.snapshots;
      if (mode === 'off' || mode === 'manual' || !fs.existsSync(dbFile(dir))) return;
      if (mode === 'schema' && readState(dir).schema === withDb(dir, { readOnly: true }, schemaHash)) return;
      await snapshot(ctx, space, dir, number, mode === 'schema' ? 'schema-change' : 'publish', settings.keep);
    });

    // The lazy GC must not reclaim snapshot blobs.
    ctx.blobs(() => ctx.allDirs().flatMap((d) => readState(d).snapshots.map((s) => s.sha256)));

    // Bundles: the live database in both zips, snapshots in the history zip.
    ctx.export(({ dir, history, add, addHistory, tmpDir }) => {
      if (fs.existsSync(dbFile(dir))) {
        const tmp = copyOut(dir, tmpDir);
        const fd = fs.openSync(tmp, 'r');
        fs.unlinkSync(tmp); // the open descriptor keeps it readable until the zip has consumed it
        add('app.sqlite', fs.createReadStream(null, { fd }));
      }
      if (history) {
        const snaps = readState(dir).snapshots.filter((s) => ctx.cas.has(s.sha256));
        addHistory('snapshots.json', JSON.stringify(snaps, null, 2));
        for (const sha of new Set(snaps.map((s) => s.sha256))) addHistory(`snapshots/${sha}.sqlite`, ctx.cas.stream(sha));
      }
    });
    ctx.import(async ({ dir, files, warn }) => {
      fs.mkdirSync(dir, { recursive: true });
      const keep = new Set();
      let records = [];
      for (const f of files) {
        if (f.rel === 'app.sqlite' && !f.history) await restore(ctx, dir, await f.open()).catch((e) => warn(`The sqlite database was not imported: ${e.message}`));
        else if (f.rel === 'snapshots.json' && f.history) {
          try { records = JSON.parse((await readBuf(await f.open(), 1 << 20)).toString('utf8')); } catch { warn('Snapshot list was not valid and was dropped.'); }
        } else if (/^snapshots\/[a-f0-9]{64}\.sqlite$/.test(f.rel) && f.history) {
          const sha = f.rel.slice(10, 74);
          if (keep.size >= MAX_SNAPSHOTS) { warn(`More than ${MAX_SNAPSHOTS} snapshots; the rest were skipped.`); continue; }
          // ponytail: a blob that fails its checksum is already in the CAS; nothing references it, so the lazy GC reclaims it (bytes still count against the import budget).
          const got = await ctx.cas.storeStream(await f.open(), MAX_BYTES).catch((e) => ({ error: e.message }));
          if (got.sha256 === sha) keep.add(sha);
          else warn(`Snapshot ${sha.slice(0, 8)} was skipped: ${got.error ?? 'checksum mismatch'}.`);
        }
      }
      const snaps = (Array.isArray(records) ? records : []).filter((s) => keep.has(s?.sha256) && Number.isInteger(s.version)).slice(0, MAX_SNAPSHOTS)
        .map((s) => ({ id: crypto.randomUUID(), version: s.version, sha256: s.sha256, size: Number(s.size) || 0, created_at: String(s.created_at ?? ''), trigger: String(s.trigger ?? 'imported').slice(0, 40) }));
      writeState(dir, { schema: null, snapshots: snaps });
    });
  },
});

/** Replace the space's database with a stream, after checking it is a SQLite file within the size cap. */
async function restore(ctx, dir, stream) {
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(ctx.tmpDir, `restore-${crypto.randomUUID()}`);
  let n = 0;
  stream.on('data', (c) => { n += c.length; if (n > MAX_BYTES) stream.destroy(new Error('database is too large')); });
  try {
    await pipeline(stream, fs.createWriteStream(tmp));
    const head = Buffer.alloc(16), fd = fs.openSync(tmp, 'r');
    fs.readSync(fd, head, 0, 16, 0);
    fs.closeSync(fd);
    if (head.toString('latin1') !== MAGIC) throw new Error('not a SQLite database');
    // An imported file is untrusted: it must open and pass SQLite's own structural check.
    let check;
    try { const db = new DatabaseSync(tmp); try { db.exec('PRAGMA journal_mode = DELETE'); check = db.prepare('PRAGMA quick_check').get().quick_check; } finally { db.close(); } }
    catch (e) { check = e.message; }
    if (check !== 'ok') throw new Error(`the database is damaged (${String(check).slice(0, 80)})`);
    fs.renameSync(tmp, dbFile(dir));
  } finally { fs.rmSync(tmp, { force: true }); }
}
async function readBuf(stream, cap) {
  const chunks = [];
  let n = 0;
  for await (const c of stream) { n += c.length; if (n > cap) throw new Error('too large'); chunks.push(c); }
  return Buffer.concat(chunks);
}

// What pages load as <script src="/s/{slug}/_gr/db.js">. It reads the token from the <meta> tag core
// injected into this very document; nothing secret is in this file.
const CLIENT = `(() => {
  const url = document.currentScript.src.replace(/db\\.js(\\?.*)?$/, 'db');
  const call = async (body) => {
    const meta = document.querySelector('meta[name="greenroom-doc-token"]');
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-gr-doc-token': meta?.content || '' }, body: JSON.stringify(body) });
    const fresh = r.headers.get('x-gr-doc-token');
    if (fresh && meta) meta.content = fresh;
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(j.error || 'Request failed (' + r.status + ')'), { status: r.status, code: j.code });
    return j;
  };
  window.greenroom = Object.assign(window.greenroom || {}, { db: {
    tables: () => call({ op: 'tables' }).then((j) => j.tables),
    select: (table, o = {}) => call({ op: 'select', table, ...o }).then((j) => j.rows),
    insert: (table, values) => call({ op: 'insert', table, values }),
    update: (table, values, where) => call({ op: 'update', table, values, where }),
    delete: (table, where) => call({ op: 'delete', table, where }),
  } });
})();
`;
