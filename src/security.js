// Path-mode security. Everything here is pure and unit-tested; the server
// calls into it so no response under /s/ can bypass it.
import { hmac, safeEqual } from './util.js';
import { FORBIDDEN_HEADER_NAMES } from './routing.js';

/** A refused dashboard form redirects back with ?error=<message>&esig=<sig>. Pages show only messages the
 *  server signed, so a crafted link can't put its own text in a trusted alert on a dashboard page. */
export const signFormError = (secret, message) => hmac(secret, `form-error:${message}`);
export function formError(secret, params) {
  const msg = params.get('error'), sig = params.get('esig');
  return msg && sig && safeEqual(sig, signFormError(secret, msg)) ? msg : null;
}

// Rule 1: every response under /s/ is sandboxed => each document gets an opaque origin.
// allow-same-origin and allow-top-navigation are never granted.
// allow-popups-to-escape-sandbox is: a new tab opened from a space (target="_blank", window.open) gets the
// destination's own origin, so links out to Gmail, ClickUp etc. work instead of loading cookieless and
// breaking. It confers nothing on the space itself, and a tab opened onto /s/ is re-sandboxed by this
// header. The opener stays opaque, so it can't script what it opened, and SameSite=Strict keeps the
// dashboard session off navigations it starts.
export const SPACE_CSP = 'sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads';

export function applySpaceHeaders(res, { noindex = true } = {}) {
  res.setHeader('Content-Security-Policy', SPACE_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (noindex) res.setHeader('X-Robots-Tag', 'noindex');
}

export const DASHBOARD_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
  "frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

export function applyDashboardHeaders(res) {
  res.setHeader('Content-Security-Policy', DASHBOARD_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
}

// Rule 2: tenant-controlled headers (_headers, plugin responses) can never touch these.
export function isReservedHeader(name) {
  const n = String(name).toLowerCase();
  return FORBIDDEN_HEADER_NAMES.has(n) || n.startsWith('cross-origin-') || n.startsWith('access-control-');
}
export function filterTenantHeaders(headers) {
  const kept = {}, dropped = [];
  for (const [k, v] of Object.entries(headers)) {
    if (isReservedHeader(k)) dropped.push(k);
    else kept[k] = v;
  }
  return { kept, dropped };
}

// Rule 5: plugin cookies are pinned to one space and prefixed so they cannot collide with ours.
const RESERVED_COOKIE = /^(__host-|__secure-|gr_|grv_|grp_)/i;
export function rewriteSetCookie(values, space) {
  const out = [];
  for (const raw of [].concat(values ?? [])) {
    const parts = String(raw).split(';').map((s) => s.trim());
    const eq = parts[0].indexOf('=');
    if (eq < 1) continue;
    const name = parts[0].slice(0, eq), value = parts[0].slice(eq + 1);
    if (RESERVED_COOKIE.test(name)) continue;
    const keep = parts.slice(1).filter((a) => /^(max-age|expires|httponly)\b/i.test(a));
    out.push([`grp_${space.id.slice(4, 12)}_${name}=${value}`, `Path=/s/${space.slug}/`, 'Secure', 'SameSite=None', ...keep].join('; '));
  }
  return out;
}

// Rule 6: viewer cookies are bound to ONE space id by HMAC. Path is a convenience, not the boundary.
// Members and links have a cookie each: a member's is short-lived and a link's is not, so neither may replace the other.
export const viewerCookieName = (space, kind) => `grv_${space.id.slice(4, 12)}${kind === 'team' ? '_t' : ''}`;

export function signViewer(secret, space, subject, ttlMs, kind = 'team') {
  const exp = Date.now() + ttlMs;
  const body = `${space.id}.${kind}.${subject}.${exp}`;
  return { value: `${body}.${hmac(secret, `viewer:${body}`)}`, exp, kind };
}
/** Returns { kind, subject } when the cookie is valid for exactly this space, else null. */
export function verifyViewer(secret, space, value) {
  const i = (value || '').lastIndexOf('.');
  if (i < 1) return null;
  const body = value.slice(0, i);
  if (!safeEqual(value.slice(i + 1), hmac(secret, `viewer:${body}`))) return null;
  const [spaceId, kind, subject, exp] = body.split('.');
  if (spaceId !== space.id || Number(exp) < Date.now()) return null;
  return { kind, subject };
}
export function viewerSetCookie(space, signed) {
  const maxAge = Math.max(0, Math.floor((signed.exp - Date.now()) / 1000));
  return `${viewerCookieName(space, signed.kind)}=${signed.value}; Path=/s/${space.slug}/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;
}

// Rule 7: per-document token for data-API writes. Bound to one space and to the viewer the document was
// served to (kind + link id or session id), so core re-checks that viewer on every call: losing access ends
// the token at once, whatever its expiry. The expiry bounds a leaked token: DOC_TOKEN_TTL_MS after its last
// use (core hands back a renewed one on each call that works, x-gr-doc-token), and never more than
// DOC_TOKEN_MAX_MS after the document was served, when the page must be reloaded.
// Only readable by the document it was injected into (a <meta> tag). Used by the sqlite plugin (M5).
export const DOC_TOKEN_TTL_MS = 4 * 60 * 60e3;
export const DOC_TOKEN_MAX_MS = 24 * 60 * 60e3;
export function signDocToken(secret, space, viewer = { kind: 'public' }, ttlMs = DOC_TOKEN_TTL_MS, issuedAt = Date.now()) {
  const exp = Math.min(Date.now() + ttlMs, issuedAt + DOC_TOKEN_MAX_MS);
  const body = `${space.id}.${viewer.kind}.${viewer.subject || '-'}.${exp}.${issuedAt}`;
  return `${body}.${hmac(secret, `doc:${body}`)}`;
}
/** Returns { kind, subject, iat } for a valid token, else null. Callers still check the viewer is live. */
export function verifyDocToken(secret, space, token) {
  const i = (token || '').lastIndexOf('.');
  if (i < 1) return null;
  const body = token.slice(0, i);
  if (!safeEqual(token.slice(i + 1), hmac(secret, `doc:${body}`))) return null;
  const [spaceId, kind, subject, exp, iat] = body.split('.');
  return spaceId === space.id && Number(exp) >= Date.now() ? { kind, subject, iat: Number(iat) || Number(exp) - DOC_TOKEN_TTL_MS } : null;
}
/** Why a token verifyDocToken refused can't be used: 'expired' if it is genuine and for this space but past
 *  its expiry, else 'invalid'. Only for choosing what to tell the person; it grants nothing. */
export function docTokenProblem(secret, space, token) {
  const i = (token || '').lastIndexOf('.');
  if (i < 1) return 'invalid';
  const body = token.slice(0, i);
  if (!safeEqual(token.slice(i + 1), hmac(secret, `doc:${body}`))) return 'invalid';
  return body.split('.')[0] === space.id ? 'expired' : 'invalid';
}
// What a page's data call says when its token is refused. db.js puts `error` in the Error it throws, so a
// page that shows err.message tells people what to do. No closing full stop: pages wrap it in their own text.
export const DOC_TOKEN_ERRORS = {
  token_expired: 'This page has been open too long. Copy anything you typed, then reload the page',
  access_ended: 'Your access to this page has ended (signed out, or the share link was revoked or expired). Copy anything you typed, sign in or open the link again, then reload the page',
  token_invalid: 'This page needs reloading before it can save or load data. Copy anything you typed, then reload the page',
};
/** The same token with a new expiry, keeping when the document was served; null once that is past the cap. */
export function renewDocToken(secret, space, v) {
  return Date.now() < v.iat + DOC_TOKEN_MAX_MS ? signDocToken(secret, space, v, DOC_TOKEN_TTL_MS, v.iat) : null;
}
export function injectDocToken(html, token) {
  const tag = `<meta name="greenroom-doc-token" content="${token}">`;
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, (m) => m + tag) : tag + html;
}
export const isDocumentRequest = (req) => ['document', 'iframe'].includes(req.headers['sec-fetch-dest']);

// Rule 4: writes need Sec-Fetch-Site: same-origin and a CSRF token; Origin: null is rejected outright.
// Bearer-authenticated requests are exempt (they carry no ambient cookie).
export function checkWrite(req, cred, body, publicUrl = '') {
  if (req.headers.origin === 'null') return 'Origin: null is not allowed';
  // resolve() uses only the Bearer header when present, so no ambient cookie is in play.
  if (cred?.via === 'bearer' || /^Bearer /.test(req.headers.authorization || '')) return null;
  const site = req.headers['sec-fetch-site'];
  if (cred) {
    if (site !== 'same-origin') return 'Cross-site request refused';
    const token = req.headers['x-csrf-token'] ?? body?._csrf;
    if (!token || !safeEqual(token, cred.csrf)) return 'Missing or invalid CSRF token';
  } else if (site) {
    if (site !== 'same-origin') return 'Cross-site request refused';
  } else {
    // No Fetch Metadata (older browser or non-browser): require a same-host Origin, so a cross-site
    // form can't log the victim into the attacker's account (login CSRF) or hit setup/invite accept.
    const o = req.headers.origin;
    let host = null;
    try { host = new URL(o).host; } catch {}
    if (!host || (host !== req.headers.host && o !== (publicUrl && new URL(publicUrl).origin))) return 'Cross-site request refused';
  }
  return null;
}
