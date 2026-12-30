// Server-rendered dashboard: HTML plus a few lines of vanilla JS. No build step.
import { esc } from './util.js';
import { isFullScope, scopeString } from './auth.js';

// Rule 8: the preview iframe is sandboxed by attribute as well as by the response header, and never
// gets allow-same-origin, so the dashboard never renders space content same-origin. Popups escape the
// sandbox for the same reason as in SPACE_CSP: links that open a new tab should work there.
export const PREVIEW_SANDBOX = 'allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads';

const fmtBytes = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
// Stored times are UTC ISO; the UTC text is the no-JS fallback and app.js shows the viewer's local time.
export const fmtTime = (t) => (t ? `<time datetime="${esc(t)}">${esc(t.slice(0, 16).replace('T', ' '))} UTC</time>` : '');

export function layout(title, cred, body, { nav = true, head = '' } = {}) {
  const csrf = cred?.csrf ? `<meta name="csrf" content="${esc(cred.csrf)}">` : '';
  const admin = cred?.user?.role === 'admin';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · greenroom</title>${csrf}<link rel="stylesheet" href="/assets/app.css"><script src="/assets/app.js" defer></script>${head}</head>
<body>${nav && cred ? `<header><a class="brand" href="/">greenroom</a><nav><a href="/">Spaces</a><a href="/access">Access</a>${admin ? '<a href="/team">Team</a><a href="/instance">Instance</a>' : ''}<a href="/account">${esc(cred.user.display_name || cred.user.username)}</a>
<form method="post" action="/api/logout" class="inline">${hidden(cred)}<input type="hidden" name="_next" value="/login"><button class="link">Sign out</button></form></nav></header>` : ''}
<main>${body}</main></body></html>`;
}
/** Show a refused form's message (the ?error= a failed form post redirects back with) at the top of a page
 *  whose renderer has no error slot of its own. layout() emits one <main> start tag, before any body content;
 *  match it with any attributes or casing so a layout change can't silently drop the alert. */
export function withError(page, error) {
  return error ? page.replace(/<main\b[^>]*>/i, (tag) => `${tag}<p class="error" role="alert">${esc(error)}</p>`) : page;
}
const hidden = (cred) => (cred?.csrf ? `<input type="hidden" name="_csrf" value="${esc(cred.csrf)}">` : '');

export function authPage(title, cred, error, fields, action, button, extra = '') {
  return layout(title, cred, `<section class="card narrow"><a class="brand" href="/">greenroom</a><h1>${esc(title)}</h1>${error ? `<p class="error">${esc(error)}</p>` : ''}
<form method="post" action="${action}">${hidden(cred)}${extra}${fields}<button>${esc(button)}</button></form></section>`, { nav: false });
}
const field = (name, label, type = 'text', attrs = '') => `<label>${esc(label)}<input name="${name}" type="${type}" ${attrs} required></label>`;
export const loginFields = field('email', 'Email', 'email', 'autocomplete="username"') + field('password', 'Password', 'password', 'autocomplete="current-password"');
export const resetFields = field('password', 'New password (10+ characters)', 'password', 'minlength="10" autocomplete="new-password"');
export const setupFields = field('name', 'Your name', 'text', 'autocomplete="name"') + field('email', 'Email', 'email', 'autocomplete="username"') + field('password', 'Password (10+ characters)', 'password', 'minlength="10" autocomplete="new-password"');

export function spacesPage(cred, spaces) {
  const rows = spaces.map((s) => `<tr><td><a href="/spaces/${esc(s.slug)}">${esc(s.name)}</a><br><small>/s/${esc(s.slug)}/</small></td>
<td><span class="badge ${esc(s.privacy)}">${s.privacy === 'team' ? 'Team only' : s.privacy === 'public' ? 'Public' : 'Anyone with the link'}</span></td>
<td>${s.live_number ? `v${s.live_number} by ${esc(s.live_author)}<br><small>${fmtTime(s.live_at)}</small>` : '<small>nothing published</small>'}</td></tr>`).join('');
  return layout('Spaces', cred, `<h1>Spaces</h1>
<table><thead><tr><th>Space</th><th>Who can view</th><th>Last published</th></tr></thead><tbody>${rows || '<tr><td colspan="3">No spaces yet.</td></tr>'}</tbody></table>
<div class="grid"><section class="card"><h2>New space</h2><form method="post" action="/api/spaces">${hidden(cred)}<input type="hidden" name="_next" value="__space__">${field('name', 'Name')}<button>Create</button></form></section>
<section class="card"><h2>Import a space</h2><form data-upload="/api/import" data-goto="space"><input type="file" name="zip" accept=".zip,application/zip" required>
<label>Slug (optional) <input name="slug" placeholder="Defaults to the one in the bundle"></label><label class="check"><input type="checkbox" name="replace" value="1"> Replace the space if that slug exists (its versions are replaced; links and activity stay)</label>
<button>Import</button><span class="status"></span></form><small>Takes a .greenroom.zip or .greenroom-history.zip exported from greenroom.</small></section></div>`);
}

export function spacePage(cred, space, versions, warnings, links, plugins = []) {
  const live = versions.find((v) => v.id === space.live_version_id);
  const hist = versions.map((v, i) => {
    const prev = versions[i + 1];
    return `<li><strong>v${v.number}</strong> ${v.id === space.live_version_id ? '<span class="badge live">live</span>' : ''}
${esc(v.message || '(no message)')}<br><small>${esc(v.author_name)} · ${esc(v.source)} · ${v.total_files} files · ${fmtBytes(v.total_bytes)} · ${fmtTime(v.created_at)}</small><br>
${prev ? `<a href="/spaces/${esc(space.slug)}/diff?from=${prev.number}&to=${v.number}">Diff vs v${prev.number}</a>` : ''}
${v.id !== space.live_version_id ? `<form method="post" action="/api/spaces/${esc(space.slug)}/rollback" class="inline">${hidden(cred)}<input type="hidden" name="version" value="${v.number}"><input type="hidden" name="_next" value="/spaces/${esc(space.slug)}"><button class="link">Restore</button></form>` : ''}</li>`;
  }).join('');
  return layout(space.name, cred, `<h1>${esc(space.name)}</h1><p><a href="/s/${esc(space.slug)}/" target="_blank" rel="noopener">/s/${esc(space.slug)}/</a></p>
${live ? `<div class="preview-wrap"><iframe class="preview" sandbox="${PREVIEW_SANDBOX}" src="/s/${esc(space.slug)}/" title="Preview of ${esc(space.name)}" inert tabindex="-1"></iframe>
<a class="preview-open" href="/s/${esc(space.slug)}/" target="_blank" rel="noopener"><span>Open ${esc(space.name)} in a new tab <span aria-hidden="true">↗</span></span></a></div>` : '<p>Nothing published yet. Upload a zip below.</p>'}
${warnings.length ? `<section class="card warn"><h2>Warnings on the live version</h2><ul>${warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></section>` : ''}
<div class="grid"><section class="card"><h2>Upload</h2><form data-upload="/api/spaces/${esc(space.slug)}/upload"><input type="file" name="zip" accept=".zip,application/zip" required>
<label>Message <input name="message" placeholder="What changed?"></label><button>Publish zip</button><span class="status"></span></form></section>
<section class="card"><h2>Export</h2><p><a href="/spaces/${esc(space.slug)}/export">Download current site</a> · <a href="/spaces/${esc(space.slug)}/export?history=1">Download with full history</a></p>
<small>Share links and passwords are never included.</small></section></div>
<section class="card"><h2>Who can view</h2><form method="post" action="/api/spaces/${esc(space.slug)}">${hidden(cred)}<input type="hidden" name="_method" value="PATCH"><input type="hidden" name="_next" value="/spaces/${esc(space.slug)}">
<select name="privacy">${[['team', 'Team only'], ['link', 'Anyone with the link'], ['public', 'Public']].map(([v, l]) => `<option value="${v}"${space.privacy === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
<button>Save</button></form><small>Team members can always view. Switching away from “Anyone with the link” pauses its links; switching back restores them. A link created while the space is team-only switches it to “Anyone with the link”; links paused earlier stay paused until you resume them.</small></section>
${links ? sharing(cred, space, links) : ''}
${pluginsCard(cred, space, plugins)}
<section class="card"><h2>History</h2><ol class="history">${hist || '<li>No versions.</li>'}</ol></section>
<section class="card" id="settings"><h2>Settings</h2><form method="post" action="/api/spaces/${esc(space.slug)}">${hidden(cred)}<input type="hidden" name="_method" value="PATCH">
<label>Name <input name="name" value="${esc(space.name)}" required maxlength="200"></label><label>Slug <input name="slug" value="${esc(space.slug)}" required pattern="[a-z0-9]([a-z0-9\\-]{0,60}[a-z0-9])?" title="Lowercase letters, digits and dashes"></label>
<button>Save</button></form><small>Changing the slug changes the space's URL. Old links to <code>/s/${esc(space.slug)}/</code> stop working.</small>
<form method="post" action="/api/spaces/${esc(space.slug)}" data-confirm="Delete “${esc(space.name)}” and all its versions? This cannot be undone.">${hidden(cred)}<input type="hidden" name="_method" value="DELETE"><h3>Delete this space</h3>
<p><small>Removes every version and share link. Export it first if you might want it back.</small></p><button data-danger>Delete space</button></form></section>`);
}


export function diffPage(cred, space, d, texts) {
  const list = (title, items, f) => (items.length ? `<h3>${title}</h3><ul>${items.map(f).join('')}</ul>` : '');
  const td = texts.map(({ path, ops }) => `<h4>${esc(path)}</h4>${ops ? `<pre class="diff">${ops.filter(([o]) => o !== ' ').map(([o, l]) => `<span class="${o === '+' ? 'add' : 'del'}">${o} ${esc(l)}</span>`).join('\n')}</pre>` : '<p><small>Too large or not text.</small></p>'}`).join('');
  return layout(`Diff ${space.name}`, cred, `<h1>${esc(space.name)}: v${d.from} → v${d.to}</h1><p><a href="/spaces/${esc(space.slug)}">Back</a></p>
${list('Added', d.added, (f) => `<li>${esc(f.path)} <small>${fmtBytes(f.size)}</small></li>`)}${list('Removed', d.removed, (f) => `<li>${esc(f.path)}</li>`)}${list('Changed', d.changed, (f) => `<li>${esc(f.path)} <small>${fmtBytes(f.from)} → ${fmtBytes(f.to)}</small></li>`)}
${!d.added.length && !d.removed.length && !d.changed.length ? '<p>No differences.</p>' : ''}${td}`);
}

export const signupFields = field('name', 'Your name', 'text', 'autocomplete="name"') + field('password', 'Password (10+ characters)', 'password', 'minlength="10" autocomplete="new-password"');
// One page for every outcome: allowed, not allowed and already registered all read "check your inbox".
export const signupPage = (cred, sent, error) => (sent
  ? messagePage(null, 'Check your inbox', 'If that address can sign up here, we have sent it a link. It is valid for 30 minutes.')
  : authPage('Sign up', cred, error, field('email', 'Work email', 'email', 'autocomplete="email"'), '/api/signup', 'Send me a link'));

// ponytail: name and password only. Email is the sign-in and the signup allowlist's subject, so changing it
// needs a confirmation round trip; add it with people.js's mail flow when someone asks.
export function accountPage(cred, saved, error) {
  const u = cred.user;
  return layout('Account', cred, `<h1>Account</h1>${error ? `<p class="error">${esc(error)}</p>` : ''}
${saved === 'name' ? '<p class="ok">Name saved.</p>' : saved === 'password' ? '<p class="ok">Password changed. Your other sessions are signed out.</p>' : ''}
<div class="grid"><section class="card"><h2>Profile</h2><form method="post" action="/api/account">${hidden(cred)}
<label>Name<input name="name" value="${esc(u.display_name || '')}" maxlength="100" autocomplete="name" required></label>
<p><small>Signed in as ${esc(u.username)} (${esc(u.role)}). Changing your email isn't supported yet.</small></p><button>Save</button></form></section>
<section class="card"><h2>Password</h2><form method="post" action="/api/account/password">${hidden(cred)}
<input type="hidden" name="username" value="${esc(u.username)}" autocomplete="username">
${field('current', 'Current password', 'password', 'autocomplete="current-password"')}${field('password', 'New password (10+ characters)', 'password', 'minlength="10" autocomplete="new-password"')}
<button>Change password</button></form></section></div>`);
}

export function teamPage(cred, users, invites, created) {
  const post = (path, label, extra = '') => `<form method="post" action="${path}" class="inline">${hidden(cred)}<button class="link"${extra}>${label}</button></form>`;
  const role = (u) => `<form method="post" action="/api/users/${esc(u.id)}/role" class="inline">${hidden(cred)}<select name="role" data-autosubmit aria-label="Role for ${esc(u.display_name)}">${['member', 'admin'].map((r) => `<option${u.role === r ? ' selected' : ''}>${r}</option>`).join('')}</select><noscript><button class="link">Save</button></noscript></form>`;
  return layout('Team', cred, `<h1>Team</h1>
${created ? `<section class="card ok"><p>Invite link (shown once, valid 7 days):</p><input readonly class="wide" value="${esc(created)}"></section>` : ''}
<table><thead><tr><th>Person</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead><tbody>${users.map((u) => `<tr><td>${esc(u.display_name)}<br><small>${esc(u.username)}</small></td><td>${u.disabled_at ? esc(u.role) : role(u)}${u.disabled_at ? ' <strong>(deactivated)</strong>' : u.lapsed ? ' <strong>(lapsed)</strong>' : ''}</td><td>${fmtTime(u.last_login_at)}</td>
<td>${u.disabled_at ? '' : `${post(`/api/users/${esc(u.id)}/reset`, 'Reset password')} `}${post(`/api/users/${esc(u.id)}/${u.disabled_at ? 'reactivate' : 'deactivate'}`, u.disabled_at ? 'Reactivate' : 'Deactivate', u.disabled_at ? '' : ' data-danger')}</td></tr>`).join('')}</tbody></table>
<section class="card"><h2>Invite someone</h2><form method="post" action="/api/invites">${hidden(cred)}<input type="hidden" name="_next" value="__invite__">
<label>Role<select name="role"><option value="member">Member</option><option value="admin">Admin</option></select></label><button>Create invite link</button></form>
${invites.length ? `<h3>Open invites</h3><table><thead><tr><th>Role</th><th>Created by</th><th>Expires</th><th></th></tr></thead><tbody>${invites.map((i) => `<tr><td>${esc(i.role)}</td><td>${esc(i.creator)}<br><small>${fmtTime(i.created_at)}</small></td><td>${fmtTime(i.expires_at)}</td><td>${post(`/api/invites/${esc(i.id)}/revoke`, 'Revoke', ' data-danger')}</td></tr>`).join('')}</tbody></table>` : '<small>No open invites.</small>'}</section>`);
}

function sharing(cred, space, links) {
  const status = (l) => (l.revoked_at ? 'revoked' : l.disabled_at ? 'paused' : l.active ? 'active' : 'expired');
  const rows = links.map((l) => `<tr><td>${esc(l.label)}${l.password ? ' <span class="badge">password</span>' : ''}<br><small><code>…${esc(l.hint)}</code></small></td>
<td>${status(l)}<br><small>${l.expires_at ? `until ${fmtTime(l.expires_at)}` : 'no expiry'}</small></td><td>${l.uses}${l.max_uses != null ? ` / ${l.max_uses}` : ''}</td>
<td>${l.view_count}<br><small>${l.last_viewed_at ? `last ${fmtTime(l.last_viewed_at)}` : 'not opened yet'}</small></td>
<td>${l.disabled_at && !l.revoked_at && space.privacy === 'link' ? `<form method="post" action="/api/spaces/${esc(space.slug)}/links/${esc(l.id)}/resume" class="inline">${hidden(cred)}<button class="link">Resume</button></form> ` : ''}${l.revoked_at ? '' : `<form method="post" action="/api/spaces/${esc(space.slug)}/links/${esc(l.id)}/revoke" class="inline">${hidden(cred)}<button class="link" data-danger>Revoke</button></form>`}</td></tr>`).join('');
  return `<section class="card" id="sharing"><h2>Sharing</h2>
${links.length ? `<table><thead><tr><th>Link</th><th>Status</th><th>Uses</th><th>Views</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<p>No share links yet. Creating one switches a team-only space to “Anyone with the link”.</p>'}
<form method="post" action="/api/spaces/${esc(space.slug)}/links">${hidden(cred)}<h3>New link</h3>
<label>Label <input name="label" placeholder="Acme — CFO" maxlength="200"></label>
<label>Expires <select name="expires_in" data-expiry><option value="">Never</option><option value="1d">In 1 day</option><option value="7d">In 1 week</option><option value="30d">In 30 days</option><option value="" data-custom hidden>Custom…</option></select></label>
<label hidden>Expires at (your local time) <input type="datetime-local" data-expiry-local><input type="hidden" name="expires_at"></label>
<label>Password (optional, 8+ characters) <input type="password" name="password" autocomplete="new-password" minlength="8" maxlength="1024"></label>
<label>Max uses <input type="number" name="max_uses" min="1" step="1"></label>
<button>Create link</button></form><small>A use is spent each time a new browser opens the link. Views count page loads.</small></section>`;
}

export function instancePage(cred, stats, gc, dcr, brand, plugins = [], ppl = {}) {
  const m = ppl.smtp || {}, sel = (v) => (m.security === v ? ' selected' : '');
  return layout('Instance', cred, `<h1>Instance</h1><section class="card"><ul class="stats"><li><strong>${stats.spaces}</strong><small>spaces</small></li><li><strong>${stats.versions}</strong><small>versions</small></li><li><strong>${stats.users}</strong><small>people</small></li><li><strong>${fmtBytes(stats.bytesReferenced)}</strong><small>in blob storage</small></li></ul>
${gc ? `<p class="ok">GC removed ${gc.removed} file(s), freed ${fmtBytes(gc.freed)}.</p>` : ''}
<form method="post" action="/api/admin/gc">${hidden(cred)}<input type="hidden" name="_next" value="/instance?gc=1"><button>Run GC</button></form>
<p><small>Garbage collection also runs lazily after publishes and deletes (at most every few hours). There are no background timers.</small></p></section>
<section class="card"><h2>Dynamic client registration</h2><p>${dcr ? 'On' : 'Off'}. Clients normally identify themselves with a metadata URL; turn this on only for clients that need RFC 7591 registration.</p>
<form method="post" action="/api/admin/dcr">${hidden(cred)}<input type="hidden" name="_next" value="/instance"><input type="hidden" name="enabled" value="${dcr ? '0' : '1'}"><button>${dcr ? 'Turn off' : 'Turn on'}</button></form></section>
<section class="card" id="people"><h2>Email (SMTP)</h2>${ppl.mailed ? '<p class="ok">Test email sent.</p>' : ''}<p>Needed for self-signup and re-confirmation. ${ppl.smtp ? 'Configured.' : 'Not configured.'}</p>
<form method="post" action="/api/admin/smtp">${hidden(cred)}<label>Host <input name="host" value="${esc(m.host)}" required></label><label>Port <input type="number" name="port" value="${esc(m.port || 465)}" min="1" max="65535" required></label>
<label>Security <select name="security"><option value="tls"${sel('tls')}>Implicit TLS (465)</option><option value="starttls"${sel('starttls')}>STARTTLS (587)</option><option value="none"${sel('none')}>None (relay on this machine only)</option></select></label>
<label>Username <input name="user" value="${esc(m.user)}" autocomplete="off"></label><label>Password <input type="password" name="pass" autocomplete="new-password" placeholder="${m.hasPass ? 'Saved; leave blank to keep' : ''}"></label>
<label>From address <input type="email" name="from" value="${esc(m.from)}" required></label><button>Save SMTP</button></form>
${ppl.smtp ? `<form method="post" action="/api/admin/smtp/test" class="inline">${hidden(cred)}<button>Send test email to me</button></form> <form method="post" action="/api/admin/smtp" class="inline">${hidden(cred)}<input type="hidden" name="clear" value="1"><button class="link" data-danger>Remove SMTP settings</button></form>` : ''}</section>
<section class="card"><h2>Self-signup</h2><p>${ppl.signupOpen ? 'On: <a href="/signup">/signup</a>' : 'Off'}. People with an address at a listed domain can create a <em>member</em> account. Subdomains must be listed separately. Removing a domain does not deactivate anyone.</p>
<form method="post" action="/api/admin/signup">${hidden(cred)}<label>Domains (one per line) <textarea name="domains" rows="3">${esc((ppl.domains || []).join('\n'))}</textarea></label>
<label>Enabled <select name="enabled"><option value="1"${ppl.signup ? ' selected' : ''}>On</option><option value="0"${ppl.signup ? '' : ' selected'}>Off</option></select></label><button>Save</button></form></section>
<section class="card"><h2>Email re-confirmation</h2><p>Every N days each person must confirm their address by email; until they do, their sessions, tokens and app connections stop working. 0 turns it off.</p>
<form method="post" action="/api/admin/reconfirm">${hidden(cred)}<label>Days <input type="number" name="days" min="0" max="3650" value="${esc(ppl.reconfirmDays || 0)}"></label><button>Save</button></form></section>
<section class="card"><h2>Branding</h2><p>Shown to clients on the password, not-found and expired-link pages.</p>
<form method="post" action="/api/admin/branding">${hidden(cred)}<label>Agency name <input name="name" value="${esc(brand.name)}" maxlength="100"></label>
<label>Logo URL <input type="url" name="logo" value="${esc(brand.logo)}" placeholder="https://…"></label>
<label>Accent colour <input type="color" name="accent" value="${esc(brand.accent || '#1a73e8')}"></label><button>Save branding</button></form></section>
<section class="card"><h2>Move to Spacefast</h2><p>Done self-hosting? Copy your spaces, with their history if you like, to Spacefast. Nothing here changes.</p><p><a href="/instance/migrate">Move spaces…</a></p></section>
<section class="card" id="plugins"><h2>Plugins</h2><p>Installed plugins are off until you turn them on here. Each space then opts in from its own page.</p>
${plugins.length ? `<table><thead><tr><th>Plugin</th><th>Status</th><th>Spaces</th><th></th></tr></thead><tbody>${plugins.map((p) => `<tr><td><strong>${esc(p.name)}</strong> <small>${esc(p.version)}</small><br><small>${esc(p.description)}</small></td>
<td><span class="badge${p.on ? ' live' : ''}">${p.on ? 'On' : 'Off'}</span></td><td>${p.spaces ? `${p.spaces} using it` : '<small>none</small>'}</td>
<td><form method="post" action="/api/admin/plugins/${esc(p.name)}" class="inline">${hidden(cred)}<input type="hidden" name="enabled" value="${p.on ? '0' : '1'}"><button${p.on ? ` class="link" data-danger${p.spaces ? ` title="Pauses it in ${p.spaces} space(s); their data and settings are kept"` : ''}` : ''}>${p.on ? 'Turn off' : 'Turn on'}</button></form></td></tr>`).join('')}</tbody></table>` : '<p><small>No plugins installed.</small></p>'}</section>`);
}

export function migratePage(cred, spaces, job, error) {
  const running = job && !job.done;
  const rows = job ? `<table><thead><tr><th>Space</th><th>Status</th><th>Versions</th><th>Notes</th></tr></thead><tbody>${job.spaces.map((s) => `<tr><td>${esc(s.name)} <small>${esc(s.slug)}</small></td><td>${esc(s.status)}</td><td>${s.versions}</td><td>${esc(s.note)}${s.url ? ` <a href="${esc(s.url)}" rel="noreferrer">Open</a>` : ''}</td></tr>`).join('')}</tbody></table>` : '';
  const report = job ? `<section class="card"><h2>${running ? 'Moving…' : 'Report'}</h2><p>To ${esc(job.target)}, ${job.history ? 'with history' : 'live versions only'}. Started ${fmtTime(job.startedAt)}${job.finishedAt ? `, finished ${fmtTime(job.finishedAt)}` : ''}.</p>${rows}
${running ? '<p><small>This page refreshes every few seconds. You can leave it; the move keeps going.</small></p>' : `<p>Not carried over: ${job.notCarried.map(esc).join('; ')}. Your spaces still run here until you delete them.</p>`}</section>` : '';
  const form = running ? '' : `<section class="card"><h2>Move spaces</h2><p>Mint an API key on the target that can create spaces and publish (on Spacefast: <em>Settings → API keys</em>), and paste it here. It is used for this move only and never saved.</p>
${error ? `<p class="error">${esc(error)}</p>` : ''}<form method="post" action="/api/admin/migrate">${hidden(cred)}<input type="hidden" name="_next" value="/instance/migrate">
<label>API address <input type="url" name="url" value="https://api.spacefast.com" required></label>
<label>API key <input type="password" name="token" autocomplete="off" required></label>
<fieldset><legend>Spaces</legend>${spaces.map((s) => `<label class="check"><input type="checkbox" name="spaces" value="${esc(s.slug)}" checked> ${esc(s.name)} <small>${esc(s.privacy)}</small></label>`).join('') || '<small>No spaces yet.</small>'}</fieldset>
<label class="check"><input type="checkbox" name="history" value="1"> Include every earlier version (oldest first; only the version live here goes live there)</label>
<p><small>Team and link-only spaces become private; public spaces stay public. A slug already taken on the target is skipped and reported.</small></p><button>Start the move</button></form></section>`;
  return layout('Move to Spacefast', cred, `<h1>Move to Spacefast</h1>${report}${form}`, { head: running ? '<meta http-equiv="refresh" content="3">' : '' });
}

// A generic form per plugin, drawn from its spaceSettings spec. A plugin on the space but not installed
// here keeps its data; this just says so.
function pluginsCard(cred, space, rows) {
  const shown = rows.filter((p) => p.enabled || p.instance_enabled);
  if (!shown.length) return '';
  const input = (p, k, sp) => {
    const v = p.settings[k], n = `s_${k}`;
    if (sp.type === 'enum') return `<select name="${n}">${sp.values.map((o) => `<option${o === v ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    if (sp.type === 'bool') return `<select name="${n}"><option value="1"${v ? ' selected' : ''}>Yes</option><option value="0"${v ? '' : ' selected'}>No</option></select>`;
    if (sp.type === 'number') return `<input type="number" name="${n}" value="${esc(v)}" min="${sp.min ?? ''}" max="${sp.max ?? ''}">`;
    if (sp.type === 'map' && sp.nested) {
      const text = esc(Object.entries(v ?? {}).flatMap(([a, m]) => Object.entries(m).map(([b, c]) => `${a}.${b}: ${c}`)).join('\n'));
      return `<input type="hidden" name="${n}.was" value="${text}"><textarea name="${n}" rows="4" placeholder="table.column: ${esc(sp.values[0])}">${text}</textarea>`;
    }
    if (sp.type === 'map') return `<textarea name="${n}" rows="4" placeholder="table: read">${esc(Object.entries(v ?? {}).map(([a, b]) => `${a}: ${b}`).join('\n'))}</textarea>`;
    return `<input name="${n}" value="${esc(v)}" maxlength="${sp.max ?? 200}">`;
  };
  return `<section class="card" id="plugins"><h2>Plugins</h2>${shown.map((p) => !p.installed
    ? `<p class="warn"><strong>${esc(p.name)}</strong> is on for this space but not installed on this instance. Its data is kept; it works again once an admin installs and enables it.</p>`
    : `<form method="post" action="/api/spaces/${esc(space.slug)}/plugins/${esc(p.name)}">${hidden(cred)}<input type="hidden" name="_method" value="PUT"><input type="hidden" name="_next" value="/spaces/${esc(space.slug)}#plugins">
<h3>${esc(p.name)}</h3><small>${esc(p.description)}</small>
<input type="hidden" name="enabled" value="0"><label class="check"><input type="checkbox" name="enabled" value="1"${p.enabled ? ' checked' : ''}> On for this space</label>
${Object.entries(p.spec).map(([k, sp]) => (sp.type === 'map' && sp.flags && Array.isArray(p.keys?.[k]) ? flagTable(p, k, sp) : `<label>${esc(sp.label || k)} ${input(p, k, sp)}</label>`)).join('')}<button>Save</button></form>
${p.downloads?.length ? `<p class="downloads"><strong>Download</strong> ${p.downloads.map((d) => `<a href="/spaces/${esc(space.slug)}/plugins/${esc(p.name)}/download?${d.all ? 'all=1' : `key=${encodeURIComponent(d.key)}`}" download>${esc(d.label)}</a>`).join(' · ')}</p>` : ''}`).join('')}</section>`;
}

// A map setting the plugin can list keys for (sqlite: its tables and views), drawn as one row per key with
// a checkbox per flag. The server turns the ticked boxes into the smallest value that allows them all.
function flagTable(p, k, sp) {
  const current = p.settings[k] ?? {};
  const rows = [...p.keys[k], ...Object.keys(current).filter((key) => !p.keys[k].some((r) => r.key === key)).map((key) => ({ key, note: 'not in the database' }))];
  if (!rows.length) return `<fieldset><legend>${esc(sp.label || k)}</legend><p><small>Nothing to set yet: there are no tables.</small></p></fieldset>`;
  const flags = Object.entries(sp.flags);
  return `<fieldset class="flags"><legend>${esc(sp.label || k)}</legend><table><thead><tr><th>Name</th>${flags.map(([, l]) => `<th>${esc(l)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => {
    const on = sp.valueFlags[current[r.key] ?? 'off'] ?? [];
    return `<tr><td><input type="hidden" name="s_${esc(k)}.rows" value="${esc(r.key)}"><code>${esc(r.key)}</code>${r.note ? ` <small>${esc(r.note)}</small>` : ''}</td>${flags.map(([f, l]) => {
      const allowed = !r.flags || r.flags.includes(f);
      return `<td><input type="checkbox" name="s_${esc(k)}.row.${esc(r.key)}" value="${esc(f)}" aria-label="${esc(l)}: ${esc(r.key)}"${on.includes(f) ? ' checked' : ''}${allowed ? '' : ' disabled'}></td>`;
    }).join('')}</tr>`;
  }).join('')}</tbody></table><small>Pages see only what is ticked. Edit and delete includes Read and Add rows. Views can only be read. Anyone who can open the pages, share-link viewers included, gets this access.</small></fieldset>`;
}

export const messagePage = (cred, title, msg) => layout(title, cred, `<section class="card narrow"><a class="brand" href="/">greenroom</a><h1>${esc(title)}</h1><p>${esc(msg)}</p></section>`, { nav: false });

const PERM_LABELS = { read: 'Read files and history', publish: 'Publish and roll back', db: 'Use space databases', share: 'Manage share links', export: 'Export spaces' };
// Access picker shared by OAuth consent, the token form and the edit form. "Full access" means everything
// the person can do; "All spaces" covers spaces created later too. app.js hides what a broader box makes moot.
function scopeFields(spaces, pick = { spaces: [], create: false, perms: ['read'] }) {
  const full = isFullScope(pick), all = pick.spaces === '*';
  const has = (slug) => !all && pick.spaces.includes(slug);
  return `<label class="check"><input type="checkbox" name="full" value="1" data-full${full ? ' checked' : ''}> <span><strong>Full access</strong>: everything you can do in every space, including spaces created later. It still can't manage people, tokens or settings, or make a space public.</span></label>
<div data-scoped${full ? ' hidden' : ''}><fieldset><legend>Spaces</legend>
<label class="check"><input type="checkbox" name="spaces" value="*" data-all-spaces${all ? ' checked' : ''}> <span><strong>All spaces</strong>, including ones created later</span></label>
<div data-some-spaces${all ? ' hidden' : ''}>${spaces.map((s) => `<label class="check"><input type="checkbox" name="spaces" value="${esc(s.slug)}"${has(s.slug) ? ' checked' : ''}> ${esc(s.name)} <small>/s/${esc(s.slug)}/</small></label>`).join('') || '<small>No spaces yet.</small>'}</div>
<label class="check"><input type="checkbox" name="create" value="1"${pick.create ? ' checked' : ''}> Can create new spaces (they join this access)</label></fieldset>
<fieldset><legend>Permissions</legend>${Object.entries(PERM_LABELS).map(([k, l]) => `<label class="check"><input type="checkbox" name="perms" value="${k}"${pick.perms.includes(k) ? ' checked' : ''}> ${esc(l)}</label>`).join('')}</fieldset></div>`;
}
const scopeLabel = (sc) => (isFullScope(sc) ? '<strong>Full access</strong>' : `<code>${esc(scopeString(sc))}</code>`);

export function consentPage(cred, client, q, requested, spaces) {
  const keep = ['client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'response_type', 'scope']
    .filter((k) => q[k] !== undefined).map((k) => `<input type="hidden" name="${k}" value="${esc(q[k])}">`).join('');
  const pick = requested.perms.length || requested.spaces.length || requested.create ? requested : undefined;
  return layout('Connect an app', cred, `<section class="card narrow"><h1>Connect ${esc(client.client_name)}?</h1>
<p><strong>${esc(client.client_name)}</strong> (<code>${esc(client.client_id)}</code>) wants to act as you, ${esc(cred.user.display_name || cred.user.username)}. It will send you back to <code>${esc(new URL(q.redirect_uri).origin)}</code>.</p>
<p><small>It can never manage people, tokens or settings, or make a space public. You can revoke it any time under Access.</small></p>
<form method="post" action="/oauth/authorize">${hidden(cred)}${keep}${scopeFields(spaces, pick)}
<button name="decision" value="approve">Allow</button> <button name="decision" value="deny" class="link">Deny</button></form></section>`, { nav: false });
}

export function accessPage(cred, rows, spaces, minted, origin = '') {
  if (minted) return layout('Access', cred, `<h1>New agent token</h1><section class="card ok"><p>Copy it now; it is shown once.</p><input readonly class="wide" value="${esc(minted)}"></section><p><a href="/access">Back to Access</a></p>`);
  const groups = new Map();
  for (const r of rows) {
    const key = r.kind === 'oauth' ? `${r.client_name} — ${r.client_id}` : 'Pasted agent tokens';
    groups.set(key, [...(groups.get(key) || []), r]);
  }
  const admin = cred.user.role === 'admin';
  const list = [...groups].map(([g, rs]) => `<h2>${esc(g)}</h2><table><thead><tr><th>Name</th><th>Scope</th>${admin ? '<th>Granted by</th>' : ''}<th>Last used</th><th></th></tr></thead><tbody>${rs.map((r) => `<tr><td>${esc(r.name)}<br><small>${fmtTime(r.created_at)}</small></td><td>${scopeLabel(r.scope)}</td>${admin ? `<td>${esc(r.granter)}</td>` : ''}<td>${fmtTime(r.last_used_at) || '<small>never</small>'}</td>
<td>${r.user_id === cred.userId ? `<a href="/access/${esc(r.id)}">Edit</a> ` : ''}<form method="post" action="/api/tokens/${esc(r.id)}/revoke" class="inline">${hidden(cred)}<input type="hidden" name="_next" value="/access"><button class="link" data-danger>Revoke</button></form></td></tr>`).join('')}</tbody></table>`).join('');
  return layout('Access', cred, `<h1>Access</h1><p>Apps and agents that act for ${admin ? 'members of this team' : 'you'}. Revoking ends them immediately.</p>
${list || '<p>Nothing connected yet.</p>'}
${origin ? `<section class="card"><h2>Connect an agent</h2><p>MCP URL: <code>${esc(origin)}/mcp</code></p><p><small>Add it to your agent as an MCP server; it signs in through this site and asks you to approve its access. Setup steps an agent can follow: <a href="/llms.txt">${esc(origin)}/llms.txt</a></small></p></section>` : ''}
<section class="card"><h2>New agent token</h2><p><small>For agents that take a pasted <code>Authorization: Bearer</code> token instead of signing in.</small></p>
<form method="post" action="/api/tokens">${hidden(cred)}<input type="hidden" name="_next" value="/access"><label>Label (shown in history)<input name="name" required></label>${scopeFields(spaces)}<button>Create token</button></form></section>`);
}

export function editAccessPage(cred, row, spaces) {
  const what = row.kind === 'oauth' ? `${row.client_name} (${row.client_id})` : row.name;
  return layout('Edit access', cred, `<h1>Edit access</h1><p><a href="/access">Back to Access</a></p>
<section class="card"><h2>${esc(what)}</h2><p><small>Changes apply immediately: the agent's next request uses the new access, no new token or sign-in needed.</small></p>
<form method="post" action="/api/tokens/${esc(row.id)}">${hidden(cred)}<input type="hidden" name="_next" value="/access">${row.kind === 'agent_token' ? `<label>Label (shown in history)<input name="name" value="${esc(row.name)}" required></label>` : ''}${scopeFields(spaces, row.scope)}<button>Save access</button></form></section>`);
}

export const shownOnce = (cred, { title, value, back, note }) => layout(title, cred, `<h1>${esc(title)}</h1><section class="card ok"><p>Copy it now; it is shown once.${note ? ` ${esc(note)}` : ''}</p><input readonly class="wide" value="${esc(value)}"></section><p><a href="${esc(back)}">Back</a></p>`);

export const notFoundPage = (cred) => layout('Not found', cred, '<h1>Not found</h1><p><a href="/">Back to spaces</a></p>');

export const APP_JS = `
(() => {
  for (const f of document.querySelectorAll('form[data-upload]')) {
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const file = f.elements.zip.files[0];
      if (!file) return;
      const status = f.querySelector('.status');
      status.textContent = 'Uploading…';
      const p = new URLSearchParams();
      for (const el of f.elements) if (el.name && el.name !== 'zip' && el.value && (el.type !== 'checkbox' || el.checked)) p.set(el.name, el.value);
      const q = p.size ? '?' + p : '';
      const r = await fetch(f.dataset.upload + q, {
        method: 'POST', body: file,
        headers: { 'Content-Type': 'application/zip', 'X-CSRF-Token': document.querySelector('meta[name=csrf]').content },
      });
      if (r.ok && f.dataset.goto) {
        const j = await r.json(), to = '/spaces/' + j.space.slug;
        if (!j.warnings.length) return (location.href = to);
        status.textContent = '';
        const a = document.createElement('a'); a.href = to; a.textContent = 'Open the imported space';
        status.append(j.warnings.join(' '), ' ', a);
      } else if (r.ok) location.reload();
      else status.textContent = (await r.json().catch(() => ({}))).error || 'Upload failed';
    });
  }
  const here = document.querySelector('header nav a[href="' + location.pathname + '"]') || (location.pathname.startsWith('/spaces/') && document.querySelector('header nav a[href="/"]'));
  if (here) here.setAttribute('aria-current', 'page');
  for (const el of document.querySelectorAll('time[datetime]')) {
    const d = new Date(el.dateTime);
    if (isNaN(d)) continue;
    el.title = el.textContent;
    el.textContent = d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
  // Access picker: a broader box hides the choices it makes moot (the server ignores them anyway).
  for (const [box, sel] of [['[data-full]', '[data-scoped]'], ['[data-all-spaces]', '[data-some-spaces]']]) {
    for (const el of document.querySelectorAll(box)) {
      const target = el.form.querySelector(sel), sync = () => { target.hidden = el.checked; };
      el.addEventListener('change', sync); sync();
    }
  }
  // The dashboard CSP (script-src 'self') blocks inline on* handlers, so behaviour is wired up here.
  for (const el of document.querySelectorAll('[data-autosubmit]')) el.addEventListener('change', () => el.form.requestSubmit());
  for (const f of document.querySelectorAll('form[data-confirm]')) f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  for (const input of document.querySelectorAll('input[readonly].wide')) {
    const b = document.createElement('button'); b.type = 'button'; b.textContent = 'Copy';
    b.addEventListener('click', async () => { await navigator.clipboard.writeText(input.value); b.textContent = 'Copied'; });
    input.after(b);
  }
  // Expiry: the Custom option needs JS, since datetime-local has no timezone; it is sent as UTC ISO.
  for (const sel of document.querySelectorAll('select[data-expiry]')) {
    const f = sel.form, local = f.querySelector('[data-expiry-local]'), out = f.elements.expires_at;
    const custom = () => !!sel.selectedOptions[0].dataset.custom;
    sel.querySelector('[data-custom]').hidden = false;
    sel.addEventListener('change', () => { local.parentElement.hidden = !custom(); local.required = custom(); });
    f.addEventListener('submit', () => { out.value = custom() && local.value ? new Date(local.value).toISOString() : ''; });
  }
})();
`;

export const APP_CSS = `
:root{color-scheme:light dark;--bg:#f6f7f5;--fg:#17201b;--mut:#5f6b64;--line:#dfe3df;--card:#fff;--field:#fff;--accent:#1f7a4d;--accent-fg:#fff;--soft:#e6f2ea;--bad:#b3261e;--warn:#9a6700;--good:#1f7a4d;--ring:color-mix(in srgb,var(--accent) 35%,transparent);--shadow:0 1px 2px rgb(0 0 0/.04),0 1px 3px rgb(0 0 0/.06)}
@media(prefers-color-scheme:dark){:root{--bg:#111513;--fg:#e6ebe8;--mut:#93a09a;--line:#2a312d;--card:#181d1a;--field:#0f1311;--accent:#4cc38a;--accent-fg:#06200f;--soft:#173326;--bad:#ff8a80;--warn:#e3b341;--good:#4cc38a;--shadow:none}}
*{box-sizing:border-box}[hidden]{display:none!important}[id]{scroll-margin-top:4.5rem}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg);-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-underline-offset:2px}
h1{font-size:1.6rem;line-height:1.2;margin:1.5rem 0 1rem;letter-spacing:-.01em}h2{font-size:1.1rem;margin:0 0 .75rem}h3{font-size:1rem;margin:1.25rem 0 .5rem}h4{margin:1rem 0 .25rem;font-family:ui-monospace,monospace;font-size:.85rem}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em}
header{position:sticky;top:0;z-index:1;display:flex;gap:1rem;align-items:center;justify-content:space-between;padding:.6rem 1.25rem;background:color-mix(in srgb,var(--card) 88%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);flex-wrap:wrap}
.brand{font-weight:700;text-decoration:none;color:var(--fg);display:inline-flex;align-items:center;gap:.5rem;letter-spacing:-.01em}.brand::before{content:"";width:.8rem;height:.8rem;border-radius:3px;background:var(--accent)}
header nav{display:flex;gap:.25rem;align-items:center;flex-wrap:wrap}
header nav a,header nav button.link{color:var(--mut);text-decoration:none;padding:.35rem .65rem;border-radius:6px;font-size:.9rem}
header nav a:hover,header nav button.link:hover{color:var(--fg);background:var(--bg)}header nav a[aria-current]{color:var(--fg);background:var(--soft);font-weight:600}
main{max-width:60rem;margin:0 auto;padding:.5rem 1.25rem 4rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.25rem;margin:1rem 0;box-shadow:var(--shadow)}.card>:last-child{margin-bottom:0}
.narrow{max-width:24rem;margin:12vh auto 2rem}.narrow h1{margin-top:1rem}
.grid{display:grid;gap:0 1rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr))}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:.92rem}
th,td{text-align:left;padding:.65rem .8rem;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
th{font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);font-weight:600;background:var(--bg)}td:has(>form){text-align:right;white-space:nowrap}
.card table{border:0;border-radius:0;margin:0 -1.25rem;width:calc(100% + 2.5rem)}.card th{background:none}
.card fieldset.flags table{margin:0 0 .5rem;width:100%}fieldset.flags td,fieldset.flags th{text-align:center}fieldset.flags td:first-child,fieldset.flags th:first-child{text-align:left}.downloads a{white-space:nowrap}
form{margin:0}label{display:block;margin:.85rem 0;font-size:.88rem;font-weight:500}
input,select,textarea,button{font:inherit;color:inherit}
input:not([type=checkbox]):not([type=file]):not([type=color]),select,textarea{display:block;width:100%;max-width:30rem;margin-top:.3rem;padding:.5rem .7rem;font-size:.95rem;font-weight:400;background:var(--field);border:1px solid var(--line);border-radius:7px;transition:border-color .15s,box-shadow .15s}
input:hover,select:hover,textarea:hover{border-color:color-mix(in srgb,var(--mut) 50%,var(--line))}
:focus-visible{outline:none;box-shadow:0 0 0 3px var(--ring)}input:focus,select:focus,textarea:focus{border-color:var(--accent)}
input::placeholder,textarea::placeholder{color:var(--mut);opacity:.8}input[readonly]{background:var(--bg);font-family:ui-monospace,monospace;font-size:.85rem}
input[type=file]{display:block;margin:.5rem 0;font-size:.9rem}input[type=file]::file-selector-button{font:inherit;margin-right:.75rem;padding:.4rem .8rem;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--fg);cursor:pointer}
input[type=color]{display:block;margin-top:.3rem;width:3rem;height:2.2rem;padding:2px;border:1px solid var(--line);border-radius:7px;background:var(--field)}
input[type=checkbox]{accent-color:var(--accent);width:1rem;height:1rem;margin:0;flex:none;transform:translateY(2px)}
label.check{display:flex;gap:.6rem;align-items:flex-start;font-weight:400;margin:.5rem 0}
fieldset{border:1px solid var(--line);border-radius:8px;margin:1rem 0;padding:.25rem 1rem .5rem;max-width:30rem}legend{font-size:.88rem;font-weight:600;padding:0 .35rem}
button{cursor:pointer;display:inline-flex;align-items:center;gap:.4rem;margin-top:.5rem;padding:.5rem 1rem;font-size:.92rem;font-weight:600;border-radius:7px;border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);transition:filter .15s}
button:hover{filter:brightness(1.08)}button:active{filter:brightness(.95)}
button.link{background:none;border:0;color:var(--accent);padding:0;margin:0;font-weight:500;text-decoration:underline;text-underline-offset:2px}
td button.link,.history button.link{font-size:.88rem}
button.link[data-danger]{color:var(--bad)}button[data-danger]:not(.link){background:var(--bad);border-color:var(--bad);color:#fff}
.inline{display:inline}.inline+.inline,a+.inline{margin-left:.5rem}
.preview{display:block;width:100%;height:28rem;border:1px solid var(--line);border-radius:10px;background:#fff;box-shadow:var(--shadow)}
.preview-wrap{position:relative}.preview-wrap .preview{pointer-events:none}
.preview-open{position:absolute;inset:0;border-radius:10px;display:flex;align-items:flex-end;justify-content:flex-end;padding:.75rem;text-decoration:none}
.preview-open>span{font-size:.85rem;font-weight:600;padding:.35rem .7rem;border-radius:7px;background:var(--accent);color:var(--accent-fg);box-shadow:var(--shadow);opacity:0;transition:opacity .15s}
.preview-open:hover span,.preview-open:focus-visible span{opacity:1}
.badge{display:inline-block;font-size:.72rem;font-weight:600;line-height:1.5;border-radius:99px;padding:.05rem .55rem;background:var(--bg);border:1px solid var(--line);color:var(--mut);vertical-align:1px;white-space:nowrap}
.badge.live,.badge.public{background:var(--soft);border-color:transparent;color:var(--good)}.badge.link{background:color-mix(in srgb,var(--warn) 14%,transparent);border-color:transparent;color:var(--warn)}
p.error,p.ok,p.warn{padding:.65rem .9rem;border-radius:8px;border:1px solid}
.error{color:var(--bad)}p.error{background:color-mix(in srgb,var(--bad) 8%,transparent);border-color:color-mix(in srgb,var(--bad) 30%,transparent)}
.ok{color:var(--good)}p.ok{background:var(--soft);border-color:color-mix(in srgb,var(--good) 30%,transparent)}
p.warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 10%,transparent);border-color:color-mix(in srgb,var(--warn) 30%,transparent)}
.card.ok{border-color:color-mix(in srgb,var(--good) 40%,var(--line));color:inherit}.card.warn{border-color:color-mix(in srgb,var(--warn) 50%,var(--line))}.card.warn h2{color:var(--warn)}
small,.mut{color:var(--mut);font-size:.82rem}td small{display:inline-block;margin-top:.1rem}
.status{margin-left:.75rem;font-size:.88rem;color:var(--mut)}
.history{list-style:none;padding:0;margin:0}.history li{padding:.75rem 0;border-top:1px solid var(--line)}.history li:first-child{border-top:0;padding-top:0}
.diff{background:var(--field);border:1px solid var(--line);border-radius:8px;padding:.75rem;overflow:auto;line-height:1.45}.add{color:var(--good)}.del{color:var(--bad)}
.wide{max-width:100%!important}.stats{display:flex;gap:2rem;flex-wrap:wrap;list-style:none;padding:0;margin:0 0 .5rem}.stats strong{display:block;font-size:1.4rem;line-height:1.2}
@media(max-width:40rem){header{position:static}main{padding:.25rem 1rem 3rem}header{padding:.5rem 1rem}h1{font-size:1.35rem}.card{padding:1rem}.card table{margin:0 -1rem;width:calc(100% + 2rem)}
table{display:block;overflow-x:auto;white-space:nowrap}td small{white-space:normal}}
`;
