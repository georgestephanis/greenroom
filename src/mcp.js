// MCP over Streamable HTTP (JSON responses, no SSE).
// Every tool checks the credential's scope; a missing scope is HTTP 403 insufficient_scope naming
// what to ask for, so the client can step up through /oauth/authorize.
import { httpErr, can } from './auth.js';
import { SLUG_RE, now, randomToken, sha256hex } from './util.js';
import { signExport } from './bundle.js';
import { mcpInstructions } from './agents.js';

const PROTOCOL = '2025-06-18';
const slugArg = { slug: { type: 'string', description: 'Space slug' } };
const obj = (props, required = Object.keys(props)) => ({ type: 'object', properties: props, required });

export const TOOLS = [
  { name: 'list_spaces', description: 'List the spaces this credential can see.', inputSchema: obj({}) },
  { name: 'get_space', description: 'Get one space and its live version.', inputSchema: obj(slugArg) },
  { name: 'create_space', description: 'Create a space (needs spaces:create). It is added to this grant.', inputSchema: obj({ name: { type: 'string' }, slug: { type: 'string' } }, ['name']) },
  {
    name: 'publish',
    description: 'Publish a new version. Files carry content (utf-8), base64, or the sha256 of an existing blob. Without base the version holds exactly these files; with base ("live" or a version number) it starts from that version, then applies files and delete.',
    inputSchema: obj({
      ...slugArg,
      files: { type: 'array', items: obj({ path: { type: 'string' }, content: { type: 'string' }, base64: { type: 'string' }, sha256: { type: 'string' } }, ['path']) },
      delete: { type: 'array', items: { type: 'string' } },
      base: { type: ['string', 'integer'] },
      message: { type: 'string' },
    }, ['slug']),
  },
  { name: 'read_file', description: 'Read a file from the live version (or version N).', inputSchema: obj({ ...slugArg, path: { type: 'string' }, version: { type: 'integer' } }, ['slug', 'path']) },
  { name: 'list_versions', description: 'Version history, newest first.', inputSchema: obj(slugArg) },
  { name: 'diff_versions', description: 'Files added, removed and changed between two versions.', inputSchema: obj({ ...slugArg, from: { type: 'integer' }, to: { type: 'integer' } }) },
  { name: 'rollback', description: 'Make an earlier version live again (as a new version).', inputSchema: obj({ ...slugArg, version: { type: 'integer' } }) },
  {
    name: 'create_share_link',
    description: 'Create a share link for a client and return its URL (shown only this once). A team-only space switches to "Anyone with the link". Optional expiry (expires_at, an ISO-8601 date and time with a timezone, or expires_in like "30m", "12h", "7d"; not both; at most a year), password (8+ characters) and max uses. Returns the resolved expires_at in UTC.',
    inputSchema: obj({ ...slugArg, label: { type: 'string' }, expires_at: { type: 'string', description: 'e.g. 2026-12-01T17:00:00-05:00' }, expires_in: { type: 'string', description: 'e.g. 7d, 12h, 30m' }, password: { type: 'string' }, max_uses: { type: 'integer' } }, ['slug']),
  },
  { name: 'revoke_share_link', description: 'Revoke a share link; anyone holding it loses access at once.', inputSchema: obj({ ...slugArg, id: { type: 'string', description: 'Link id from create_share_link' } }) },
  {
    name: 'configure_plugin',
    description: 'Switch a plugin on or off for a space and/or change its settings, for plugins that allow agents to (sqlite: needs db, and share to let pages add or change rows (insert, read+insert, read+write) or to change "stamp", the columns filled in with who wrote a row). An admin must have enabled the plugin for the instance. Map settings such as sqlite "tables" are merged per key; "off" removes a key. Returns the plugin\'s state for the space.',
    inputSchema: obj({ ...slugArg, plugin: { type: 'string' }, enabled: { type: 'boolean' }, settings: { type: 'object' } }, ['slug', 'plugin']),
  },
  {
    name: 'export_space',
    description: 'Get a download link (valid 10 minutes) for the space as a portable zip. history=true includes every version, the activity log and a git fast-import stream. Share-link secrets are never included. Needs the export scope.',
    inputSchema: obj({ ...slugArg, history: { type: 'boolean' } }, ['slug']),
  },
  {
    name: 'create_upload_link',
    description: 'Publish from files on disk without passing their bytes through the model. Returns a URL (valid 10 minutes, dead once it publishes); send a zip of the site to it with HTTP PUT, e.g. `cd site && zip -qr - . | curl --fail-with-body -T - "$url"`. The reply is the new version, as from publish. base and delete work as in publish and are fixed now. Without base the version holds exactly the zip\'s files, and a zip whose files share one top folder has it dropped; with base, paths are kept as zipped. Needs the publish scope.',
    inputSchema: obj({ ...slugArg, message: { type: 'string' }, base: { type: ['string', 'integer'] }, delete: { type: 'array', items: { type: 'string' } } }, ['slug']),
  },
];

const UPLOAD_TTL_SEC = 600;

// The challenge asks for what the grant already has plus what is missing, so a client that steps up
// with exactly this scope widens the grant instead of replacing it with the one missing piece.
function insufficient(cred, need) {
  const sc = cred.scope;
  const have = [...(sc.spaces === '*' ? ['space:*'] : sc.spaces.map((s) => `space:${s}`)), ...(sc.create ? ['spaces:create'] : []), ...sc.perms];
  return Object.assign(httpErr(403, `This credential needs scope: ${need.join(' ')}`), { insufficientScope: [...new Set([...have, ...need])].join(' ') });
}

export function createMcp({ store, db, plugins }) {
  const inScope = (cred, slug) => cred.scope.spaces === '*' || cred.scope.spaces.includes(slug);
  // A scoped credential gets the same answer for a space outside its scope and one that doesn't exist,
  // so it can't probe which slugs are taken.
  function space(cred, slug, perm) {
    slug = String(slug || '');
    if (!SLUG_RE.test(slug)) throw httpErr(404, 'No such space');
    const need = [];
    if (!inScope(cred, slug)) need.push(`space:${slug}`);
    if (perm && !can({ scope: { ...cred.scope, spaces: '*' } }, perm)) need.push(perm);
    if (need.length) throw insufficient(cred, need);
    const s = store.space(slug);
    if (!s) throw httpErr(404, 'No such space');
    return s;
  }
  const pubSpace = (s) => ({ slug: s.slug, name: s.name, privacy: s.privacy, url: `/s/${s.slug}/`, live_version: s.live_number ?? null });
  const pubVersion = (v) => ({ number: v.number, message: v.message, author: v.author_name, source: v.source, files: v.total_files, bytes: v.total_bytes, created_at: v.created_at });

  const pubLink = (origin, s, g) => ({ id: g.id, label: g.name, url: g.key ? `${origin}/s/${s.slug}/?key=${g.key}` : undefined, password: !!g.secret_hash, expires_at: g.expires_at, max_uses: g.max_uses, revoked_at: g.revoked_at });

  const tools = {
    list_spaces: (cred) => ({ spaces: store.listSpaces(cred.scope.spaces).map(pubSpace) }),
    get_space: (cred, a) => {
      const s = space(cred, a.slug);
      return { space: pubSpace(store.listSpaces([s.slug])[0] || s) };
    },
    create_space: (cred, a) => {
      if (!can(cred, 'create')) throw insufficient(cred, ['spaces:create']);
      // The new space joins this grant's scope (same row for OAuth and pasted tokens). Re-read the row in
      // one transaction so a concurrent create, re-consent or revocation is never overwritten.
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = db.prepare('SELECT scope_json FROM api_keys WHERE id = ? AND revoked_at IS NULL').get(cred.id);
        if (!row) throw httpErr(401, 'This credential has been revoked');
        const s = store.createSpace(cred, { name: a.name, slug: a.slug });
        const sc = JSON.parse(row.scope_json);
        if (sc.spaces !== '*') db.prepare('UPDATE api_keys SET scope_json = ? WHERE id = ?').run(JSON.stringify({ ...sc, spaces: [...sc.spaces, s.slug] }), cred.id);
        db.exec('COMMIT');
        return { space: pubSpace(s) };
      } catch (e) { db.exec('ROLLBACK'); throw e; }
    },
    publish: async (cred, a) => {
      const s = space(cred, a.slug, 'publish');
      const v = await store.publish(cred, s, { files: a.files || [], remove: a.delete || [], base: a.base, message: a.message, source: 'mcp' });
      return { version: pubVersion(v), warnings: v.warnings };
    },
    read_file: async (cred, a) => {
      const s = space(cred, a.slug, 'read');
      const v = a.version ? store.versions(s.id).find((x) => x.number === Number(a.version)) : { id: s.live_version_id };
      const f = v?.id && store.file(v.id, String(a.path || '').replace(/^\/+/, ''));
      if (!f) throw httpErr(404, 'No such file');
      if (f.size > 5 * 1024 * 1024) throw httpErr(413, 'File too large to read here');
      const buf = await store.cas.read(f.sha256);
      const text = /^text\/|json|javascript|xml|svg/.test(f.content_type);
      return { path: f.path, content_type: f.content_type, size: f.size, sha256: f.sha256, ...(text ? { content: buf.toString('utf8') } : { base64: buf.toString('base64') }) };
    },
    list_versions: (cred, a) => ({ versions: store.versions(space(cred, a.slug, 'read').id).map(pubVersion) }),
    diff_versions: (cred, a) => store.diff(space(cred, a.slug, 'read'), a.from, a.to),
    rollback: async (cred, a) => ({ version: pubVersion(await store.rollback(cred, space(cred, a.slug, 'publish'), a.version, 'mcp')) }),
    // Share links need the share scope. There is deliberately no tool that makes a space Public.
    create_share_link: async (cred, a, origin) => {
      const s = space(cred, a.slug, 'share');
      const g = await store.createLink(cred, s, a);
      const paused = store.links(s).filter((l) => l.disabled_at && !l.revoked_at).length;
      const note = g.switched ? `The space was team-only and is now "Anyone with the link". Only this new link is live${paused ? `; ${paused} link(s) paused earlier stay paused until a person resumes them in the dashboard` : ''}.` : undefined;
      return { link: pubLink(origin, s, g), space_privacy: 'link', note };
    },
    export_space: (cred, a, origin) => {
      const s = space(cred, a.slug, 'export');
      const { path, expires_at } = signExport(store.config.secret, s.id, cred.id, a.history === true);
      store.log(cred, 'space.export_link', s.id, { history: a.history === true }, { type: 'space', id: s.id });
      return { url: `${origin}${path}`, expires_at };
    },
    // Mirror of export_space for writes: the agent's own HTTP client sends the zip (see server.js /upload/).
    create_upload_link: (cred, a, origin) => {
      const s = space(cred, a.slug, 'publish');
      let base = a.base ?? null;
      if (base !== null && base !== 'live') {
        if (!/^[1-9]\d*$/.test(String(base))) throw httpErr(400, 'base must be "live" or a version number');
        base = String(Number(base));
        store.resolveBase(s, base); // 404 now rather than after the upload
      }
      const del = a.delete ?? [];
      if (!Array.isArray(del) || del.length > 5000 || del.some((d) => typeof d !== 'string')) throw httpErr(400, 'delete must be a list of paths');
      if (del.length && base === null) throw httpErr(400, 'delete needs a base: without one the version holds exactly the uploaded files');
      const token = 'gru_' + randomToken(24), t = now(), exp = new Date(Date.now() + UPLOAD_TTL_SEC * 1000).toISOString();
      db.prepare('DELETE FROM upload_links WHERE expires_at < ?').run(t);
      db.prepare('INSERT INTO upload_links (token_hash, space_id, credential_id, base, delete_json, message, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)')
        .run(sha256hex(token), s.id, cred.id, base, JSON.stringify(del), a.message == null ? null : String(a.message).slice(0, 500), t, exp);
      store.log(cred, 'space.upload_link', s.id, { base }, { type: 'space', id: s.id });
      return { url: `${origin}/upload/${token}`, method: 'PUT', body: 'a zip of the site', expires_at: exp, single_use: true };
    },
    revoke_share_link: (cred, a, origin) => {
      const s = space(cred, a.slug, 'share');
      return { link: pubLink(origin, s, store.revokeLink(cred, s, a.id)) };
    },
    // Only plugins that declare `agent` can be configured here; the rest stay a person's call in the dashboard.
    configure_plugin: (cred, a) => {
      space(cred, a.slug); // scope first, so a credential can't probe which plugins are installed
      const name = String(a.plugin || '');
      const ag = plugins.agent(name);
      if (!ag) throw httpErr(403, plugins.installed(name) ? `Only a person can configure the ${name} plugin, from the space page` : 'No such plugin');
      const s = space(cred, a.slug, ag.perm);
      if (!plugins.instanceEnabled(name)) throw httpErr(409, 'An admin has to enable this plugin for the instance first');
      if (a.enabled !== undefined && typeof a.enabled !== 'boolean') throw httpErr(400, 'enabled must be true or false');
      const spec = plugins.spec(name), cur = plugins.settings(s, name);
      let settings;
      if (a.settings !== undefined) {
        if (!a.settings || typeof a.settings !== 'object' || Array.isArray(a.settings)) throw httpErr(400, 'settings must be an object');
        // Map settings merge per key, so changing one table's access leaves the others alone.
        settings = Object.fromEntries(Object.entries(a.settings).map(([k, v]) => {
          if (spec[k]?.type !== 'map' || !v || typeof v !== 'object' || Array.isArray(v)) return [k, v];
          const sent = new Set(Object.keys(v).map((key) => key.toLowerCase()));
          const kept = Object.entries(cur[k] ?? {}).filter(([key]) => !spec[k].nested || !sent.has(key.toLowerCase())); // nested keys match in any case
          const m = { ...Object.fromEntries(kept), ...v };
          for (const key of Object.keys(m)) if (m[key] === 'off') delete m[key];
          if (Object.keys(m).length > 100) throw httpErr(400, `At most 100 entries in "${k}"; set some to "off" first`);
          return [k, m];
        }));
      }
      // The plugin judges the change on the whole state before and after, not just the request.
      const wasOn = plugins.listed(s).includes(name);
      const before = { enabled: wasOn, settings: cur };
      const after = { enabled: a.enabled ?? wasOn, settings: { ...cur, ...settings } };
      const extra = (ag.needs?.({ before, after }) ?? []).filter((p) => !can(cred, p, s.slug));
      if (extra.length) throw insufficient(cred, extra);
      plugins.configure(s, name, { enabled: a.enabled, settings });
      store.log(cred, 'plugin.configured', s.id, { plugin: name, enabled: a.enabled, ...(a.settings && { settings: a.settings }) }, { type: 'space', id: s.id });
      const fresh = store.spaceById(s.id);
      return { plugin: name, enabled: plugins.listed(fresh).includes(name), active: plugins.active(fresh).includes(name), settings: plugins.settings(fresh, name) };
    },
  };

  // Plugin tools join the list when an admin has enabled the plugin; core adds `slug`, checks the scope and
  // whether the plugin is on for that space, and hands the plugin only the space and the arguments.
  const core = new Set(TOOLS.map((t) => t.name));
  const pluginTools = () => plugins.tools().filter((t) => !core.has(t.name) && plugins.instanceEnabled(t.plugin)).map((t) => ({
    name: t.name, description: t.description,
    inputSchema: obj({ ...slugArg, ...t.inputSchema.properties }, ['slug', ...(t.inputSchema.required ?? [])]),
  }));
  const pluginTool = (name) => {
    const t = !core.has(name) && plugins.tool(name);
    if (!t) return null;
    return (cred, a) => {
      const s = space(cred, a.slug, t.perm ?? 'read');
      if (!plugins.active(s).includes(t.plugin)) throw httpErr(404, `The ${t.plugin} plugin is not enabled on this space`);
      return plugins.callTool(s, t, a);
    };
  };

  /** One JSON-RPC message in, { status, body, headers } out. */
  return async function handle(cred, msg, origin) {
    const reply = (result) => ({ status: 200, body: { jsonrpc: '2.0', id: msg.id, result } });
    if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return { status: 400, body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } } };
    if (msg.id === undefined) return { status: 202 }; // notification
    switch (msg.method) {
      case 'initialize': // ponytail: one supported version; answer with it whatever the client asked for
        return reply({ protocolVersion: PROTOCOL, capabilities: { tools: {} }, serverInfo: { name: 'greenroom', version: '0.4.0' }, instructions: mcpInstructions(origin) });
      case 'ping': return reply({});
      case 'tools/list': return reply({ tools: [...TOOLS, ...pluginTools()] });
      case 'tools/call': {
        const fn = tools[msg.params?.name] ?? pluginTool(msg.params?.name);
        if (!fn) return { status: 200, body: { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Unknown tool' } } };
        try {
          const out = await fn(cred, msg.params.arguments || {}, origin);
          return reply({ content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out });
        } catch (e) {
          if (e.insufficientScope) return { status: 403, insufficientScope: e.insufficientScope, body: { jsonrpc: '2.0', id: msg.id, error: { code: -32001, message: e.message } } };
          if (!e.status) throw e;
          return reply({ content: [{ type: 'text', text: e.message }], isError: true });
        }
      }
      default:
        return { status: 200, body: { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } } };
    }
  };
}
