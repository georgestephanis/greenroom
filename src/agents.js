// Text for agents: the MCP `instructions` sent on initialize, and /llms.txt, a public page of setup
// directions a person can hand to an agent. Both are built from this instance's own origin, so the
// URLs in them are the ones that work here.

/** Sent in the MCP initialize result. Clients usually add it to the model's context. */
export function mcpInstructions(origin) {
  return `greenroom hosts static websites ("spaces") for a small team. Each space is served at ${origin}/s/{slug}/.

Publishing:
- Call list_spaces first. If no fitting space exists, create_space (needs the spaces:create permission); the new space joins this connection's access.
- publish without "base" makes a version holding exactly the files you send. With base: "live" it starts from the live version, then applies "files" and "delete", so you can change one file without resending the rest.
- Send text as "content" (utf-8) and binary files (images, fonts) as "base64". Put index.html at the root.
- If the site is already on disk, or is large or has images, don't paste it into publish: call create_upload_link (same base, delete and message), then send a zip yourself, e.g. cd site && zip -qr - . | curl --fail-with-body -T - "$url". The reply is the new version. The link lasts 10 minutes and is dead once it publishes.
- Every publish is a new version with a message; rollback makes an earlier version live again. Nothing is lost.
- After publishing, give the person the URL: ${origin}/s/{slug}/

How pages run (plan for this before writing them):
- Pages are sandboxed in an opaque origin: localStorage, sessionStorage, IndexedDB and cookies are unavailable.
- Open links to other sites (Gmail, ClickUp, Google Docs...) in a new tab with target="_blank" rel="noopener". If the page is framed, a plain link loads inside the frame, and most apps refuse to be framed.
- Use relative paths (app.css, img/x.png), not root paths (/app.css): the site lives under /s/{slug}/.
- A _redirects file and a _headers file are supported, but _headers can't set CSP, cookies, CORS or Cross-Origin-* headers.

Who can see a space:
- Team members can always view every space.
- For people outside the team, create_share_link (needs the share permission) returns a URL that is shown only once; links can expire, need a password or be limited to a number of uses. Creating one switches a team-only space to "Anyone with the link".
- Making a space Public needs a person in the dashboard; no tool does it.

Plugins (where an admin has enabled them):
- configure_plugin switches a plugin on for a space and changes its settings, for plugins that allow agents to. The sqlite plugin needs the db permission; letting pages add or change rows (insert, read+insert or read+write) also needs share, because anyone who can open the page can then do it. An insert-only table plus read-only views (counts, the latest few rows) suits forms whose answers stay private.
- Pages reach the sqlite database with <script src="_gr/db.js"></script>, then window.greenroom.db.select/insert/update/delete(table, …). Each table is off to pages until its access is set. To record who changed a row, set the plugin's stamp setting ({ table: { column: "name" or "id" } }): the server fills those columns in from the signed-in person.

If a tool says this connection needs a permission or space it doesn't have, ask the person to approve the wider access when your client prompts them to sign in again, or to change it on ${origin}/access.`;
}

/** Public setup directions at /llms.txt (plain Markdown, per llmstxt.org). */
export function llmsTxt(origin, { dcr = false } = {}) {
  const mcp = `${origin}/mcp`;
  return `# greenroom

> A small self-hosted place for a team to host what its agents make: reports, dashboards, prototypes and docs. Agents publish static sites over MCP; every publish is a version, and the team can roll back, diff and share from the dashboard at ${origin}/.

## Connect an agent

- MCP endpoint: ${mcp}
- Transport: Streamable HTTP, JSON responses (no SSE stream). Only POST.
- Claude Code: \`claude mcp add --transport http greenroom ${mcp}\`
- Claude Desktop and claude.ai: add a custom connector with the URL ${mcp}
- Clients configured with JSON (Cursor and others): \`{ "mcpServers": { "greenroom": { "url": "${mcp}" } } }\`

## Signing in

- The first MCP request without a token gets 401 with \`WWW-Authenticate: Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"\` (RFC 9728). Authorization server metadata is at ${origin}/.well-known/oauth-authorization-server (RFC 8414).
- OAuth 2.1, authorization code with PKCE (S256 only). The person signs in to greenroom and approves which spaces the agent can use and what it may do there.
- Clients identify themselves with a Client ID Metadata Document: \`client_id\` is an https URL serving JSON with the client's name and redirect URIs.
- Dynamic client registration (RFC 7591) is ${dcr ? `on: ${origin}/oauth/register` : 'off on this instance. A client that can only register dynamically should use a pasted token (below), or ask an admin to turn registration on from the Instance page.'}
- Pasted token: a team member creates one on ${origin}/access and the client sends it on every request as \`Authorization: Bearer gra_…\`. In Claude Code: \`claude mcp add --transport http greenroom ${mcp} --header "Authorization: Bearer gra_…"\`

## Permissions

- \`space:{slug}\`: one space the agent may use; \`spaces:create\`: may create spaces (each one joins its access).
- \`read\` (list and read files, history, diffs), \`publish\` (publish and roll back), \`share\` (create and revoke share links), \`export\` (download a space as a zip), \`db\` (the per-space SQLite plugin, where enabled).
- People, not agents, invite members, mint tokens, change instance settings (including which plugins are installed and enabled) and make spaces Public.
- Agents may switch a plugin on for a space and change its settings with \`configure_plugin\`, where the plugin allows it. For sqlite that needs \`db\`, plus \`share\` to let pages add or change rows.

## Making pages that work here

- Each space is served at ${origin}/s/{slug}/ in a sandbox with an opaque origin, so pages can't use localStorage, sessionStorage, IndexedDB or cookies.
- Open links to other sites (Gmail, ClickUp, Google Docs...) in a new tab with \`target="_blank" rel="noopener"\`. If the page is framed, a plain link loads inside the frame, and most apps refuse to be framed.
- Use relative paths (\`app.css\`), not root paths (\`/app.css\`). \`_redirects\` and \`_headers\` files are supported; \`_headers\` can't set CSP, cookies, CORS or Cross-Origin-* headers.
- Publish text files as \`content\` and binary files as \`base64\`. For files already on disk, \`create_upload_link\` returns a single-use URL (10 minutes) to PUT a zip to, so the bytes never pass through the model.

## Tools

list_spaces, get_space, create_space, publish, read_file, list_versions, diff_versions, rollback, create_share_link, revoke_share_link, export_space, create_upload_link, configure_plugin, plus tools from plugins an admin has turned on.
`;
}
