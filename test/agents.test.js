// Directions for agents: /llms.txt and the MCP initialize instructions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, setupAdmin } from './helpers.js';

test('/llms.txt is public plain text with this instance\'s URLs, and says whether DCR is on', async () => {
  const t = await boot({ publicUrl: 'https://spaces.example.com' });
  try {
    const anon = client(t.base);
    const r = await anon.fetch('/llms.txt');
    assert.equal(r.status, 200, 'no sign-in needed, even before setup');
    assert.match(r.headers.get('content-type'), /^text\/plain/);
    const body = await r.text();
    assert.match(body, /MCP endpoint: https:\/\/spaces\.example\.com\/mcp/);
    assert.match(body, /claude mcp add --transport http greenroom https:\/\/spaces\.example\.com\/mcp/);
    assert.match(body, /registration \(RFC 7591\) is off/);
    assert.doesNotMatch(body, /gra_[A-Za-z0-9]{8}/, 'never contains a real token');

    const ada = await setupAdmin(t);
    assert.equal((await ada.post('/api/admin/dcr', { enabled: true })).status, 200);
    assert.match(await (await anon.fetch('/llms.txt')).text(), /is on: https:\/\/spaces\.example\.com\/oauth\/register/);

    assert.equal((await anon.fetch('/llms.txt', { method: 'HEAD' })).status, 200);
  } finally { t.close(); }
});

test('MCP initialize carries instructions naming this instance\'s space URLs', async () => {
  const t = await boot({ publicUrl: 'https://spaces.example.com' });
  try {
    const ada = await setupAdmin(t);
    const { token } = await (await ada.post('/api/tokens', { name: 'agent', perms: ['read'] })).json();
    assert.ok(token, 'token minted');
    const r = await fetch(t.base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
    const { result } = await r.json();
    assert.match(result.instructions, /https:\/\/spaces\.example\.com\/s\/\{slug\}\//);
    assert.match(result.instructions, /relative paths/);
  } finally { t.close(); }
});

test('the Access page shows the MCP URL and links to /llms.txt', async () => {
  const t = await boot({ publicUrl: 'https://spaces.example.com' });
  try {
    const ada = await setupAdmin(t);
    const page = await (await ada.fetch('/access')).text();
    assert.match(page, /<code>https:\/\/spaces\.example\.com\/mcp<\/code>/);
    assert.match(page, /href="\/llms\.txt"/);
  } finally { t.close(); }
});
