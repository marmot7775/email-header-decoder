'use strict';
// The command line tool and the MCP server: the page's analysis without
// the page. Neither looks anything up unless asked to.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const cli = require('../bin/header-decoder.js');
const mcp = require('../bin/header-decoder-mcp.js');
const { HA, fixture } = require('./load.js');

const BIN = path.join(__dirname, '..', 'bin', 'header-decoder.js');
const fx = (f) => path.join(__dirname, 'fixtures', f);
const run = async (argv) => { const o = [], e = []; const code = await cli.main(argv, { log: s => o.push(s), err: s => e.push(s) }); return { code, out: o.join('\n'), err: e.join('\n') }; };

test('cli: a file prints the finding in the plain voice, and --technical in the protocol\'s terms', async () => {
  const p = await run([fx('esp-unaligned.txt')]);
  assert.equal(p.code, 0);
  assert.match(p.out, /^Subject: .*\nFrom: orders@shop\.example/);
  assert.match(p.out, /\nFailed: This message failed the sender check \(DMARC\)/);
  assert.match(p.out, /\nWhat to do:\n- /);
  assert.match(p.out, /Does this message meet the bulk sender rules\? No\./);
  const t = await run(['--technical', fx('esp-unaligned.txt')]);
  assert.match(t.out, /\nFailed: DMARC at mx\.google\.com failed because DKIM d=mailer\.example/);
  assert.match(t.out, /\nEvidence:\n- /);
});

test('cli: standard input is read when no file is named', () => {
  const r = spawnSync(process.execPath, [BIN], { input: fixture('dmarc-none.txt'), encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /No DMARC setting: /);
});

test('cli: --json is the whole analysis, an array for several files', async () => {
  const one = JSON.parse((await run(['--json', fx('dmarc-none.txt')])).out);
  assert.equal(one.finding.status, 'none');
  assert.deepEqual(one.finding.headline, JSON.parse(JSON.stringify(HA.analyze(fixture('dmarc-none.txt')).finding.headline)));
  const two = JSON.parse((await run(['--json', fx('dmarc-none.txt'), fx('forwarded.txt')])).out);
  assert.equal(two.length, 2);
  assert.equal(path.basename(two[1].file), 'forwarded.txt');
});

test('cli: --table is one line per message under a header line', async () => {
  const r = await run(['--table', fx('esp-unaligned.txt'), fx('dmarc-none.txt'), fx('two-from.txt')]);
  const lines = r.out.split('\n');
  assert.equal(lines.length, 4);
  assert.match(lines[0], /^File\s+Result\s+From domain\s+SPF\s+DKIM\s+DMARC\s+Sent through\s+Bulk sender rules$/);
  assert.match(lines[1], /^esp-unaligned\.txt\s+Failed\s+shop\.example\s+pass\s+pass\s+fail\s+.*From address matches$/);
  assert.match(lines[3], /^two-from\.txt\s+Cannot judge/);
});

test('cli: text that is not headers exits 1, and a bad option or a missing file exits 2', async () => {
  const r = spawnSync(process.execPath, [BIN], { input: 'hello there', encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /No header block found/);
  assert.equal((await run(['--nope'])).code, 2);
  assert.equal((await run([fx('no-such-file.txt')])).code, 2);
  assert.match((await run(['--help'])).out, /^Usage: header-decoder/);
});

test('cli: nothing is fetched without --lookup', () => {
  const out = execFileSync(process.execPath, ['-e', 'globalThis.fetch = () => { console.log("FETCHED"); return Promise.reject(new Error("no")); }; require(' + JSON.stringify(BIN) + ').main([' + JSON.stringify(fx('esp-unaligned.txt')) + '], { log() {}, err() {} }).then(c => console.log("code", c));'], { encoding: 'utf8' });
  assert.equal(out.trim(), 'code 0');
});

test('cli: --lookup runs both lookups through fetch and adds what they found', async () => {
  const real = globalThis.fetch;
  const asked = [];
  globalThis.fetch = (u) => { asked.push(String(u)); return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ Status: 3, Answer: [] }) }); };
  try {
    const r = await run(['--lookup', fx('esp-unaligned.txt')]);
    assert.equal(r.code, 0);
    assert.ok(asked.length > 0 && asked.every(u => u.startsWith('https://cloudflare-dns.com/dns-query?')), 'only the page\'s resolver is asked');
    assert.match(r.out, /\nThe DNS settings today: /);
  } finally { globalThis.fetch = real; }
});

test('mcp: initialize, list, and call answer in JSON-RPC, and a notification gets no reply', async () => {
  const init = await mcp.handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  assert.equal(init.result.protocolVersion, '2025-06-18');
  assert.deepEqual(init.result.capabilities, { tools: {} });
  assert.equal(await mcp.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  const list = await mcp.handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.deepEqual(list.result.tools.map(t => t.name), ['decode_headers']);
  const call = await mcp.handle({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'decode_headers', arguments: { text: fixture('esp-unaligned.txt') } } });
  assert.match(call.result.content[0].text, /Failed: DMARC at mx\.google\.com failed/);
  const plain = await mcp.handle({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'decode_headers', arguments: { text: fixture('esp-unaligned.txt'), voice: 'plain' } } });
  assert.match(plain.result.content[0].text, /Failed: This message failed the sender check/);
  const json = await mcp.handle({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'decode_headers', arguments: { text: fixture('dmarc-none.txt'), format: 'json' } } });
  assert.equal(JSON.parse(json.result.content[0].text).finding.status, 'none');
});

test('mcp: a bad call is an error, not a crash', async () => {
  assert.equal((await mcp.handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'other', arguments: {} } })).error.code, -32602);
  assert.equal((await mcp.handle({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'decode_headers', arguments: {} } })).error.code, -32602);
  assert.equal((await mcp.handle({ jsonrpc: '2.0', id: 3, method: 'resources/list' })).error.code, -32601);
});

test('mcp: over standard input and output, one JSON line in and one out', () => {
  const lines = [{ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, { jsonrpc: '2.0', method: 'notifications/initialized' }, { jsonrpc: '2.0', id: 2, method: 'tools/list' }].map(x => JSON.stringify(x)).join('\n') + '\nnot json\n';
  const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'bin', 'header-decoder-mcp.js')], { input: lines, encoding: 'utf8' });
  const out = r.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(out.length, 3);
  assert.equal(out[0].id, 1);
  assert.equal(out[2].error.code, -32700);
});
