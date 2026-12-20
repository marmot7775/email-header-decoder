#!/usr/bin/env node
// header-decoder-mcp: the same analysis as a Model Context Protocol
// server over standard input and output, so an assistant reads headers
// with this page's rules instead of its own. One tool, decode_headers.
// Zero dependencies: the protocol is newline delimited JSON-RPC 2.0.
// Nothing is looked up unless the call sets lookup, which sends the
// page's two lookups to cloudflare-dns.com.
'use strict';
const path = require('path');
const { SRC } = require('../build.js');
for (const f of SRC) require(path.join(__dirname, '..', 'src', f));
const HA = globalThis.HA;
const { report } = require('./header-decoder.js');

const TOOL = {
  name: 'decode_headers',
  description: 'Read raw email headers, a whole message (.eml text), or a bounce notice, and return the finding: whether DMARC passed, why, what to fix, the sender and spam signals, and the bulk sender rules row by row. Reads only the text given. With lookup true it also queries DNS over HTTPS at cloudflare-dns.com for the DKIM keys, the DMARC and SPF records, BIMI, and the sending server\'s reverse DNS as they stand today.',
  inputSchema: {
    type: 'object',
    properties: {
      text: { type: 'string', description: 'The raw headers or the whole message source.' },
      voice: { type: 'string', enum: ['plain', 'technical'], description: 'plain for a business owner, technical for a deliverability practitioner. Default technical.' },
      format: { type: 'string', enum: ['text', 'json'], description: 'text for the report, json for the whole analysis. Default text.' },
      lookup: { type: 'boolean', description: 'Also look up today\'s DNS records. Default false.' },
    },
    required: ['text'],
  },
};

async function decode(args) {
  const text = String(args.text || '');
  let R = HA.analyze(text);
  if (args.lookup && R.finding) {
    const f = (u, o) => fetch(u, o);
    const subtle = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto.subtle : null;
    // Text that came through a tool call is pasted text, not a file's bytes.
    const keyCheck = await HA.dkimkey.checkAll(text, f, { source: 'paste', encoding: 'utf8', subtle }).catch(() => null);
    const recordCheck = await HA.dnsrecords.checkAll(R, f, {}).catch(() => null);
    R = HA.analyze(text, { keyCheck, recordCheck });
  }
  return args.format === 'json' ? JSON.stringify(R) : report(R, '', args.voice !== 'plain');
}

async function handle(msg) {
  const ok = (result) => ({ jsonrpc: '2.0', id: msg.id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id: msg.id, error: { code, message } });
  if (msg.method === 'initialize') return ok({ protocolVersion: (msg.params && msg.params.protocolVersion) || '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'email-header-decoder', version: '0.4' } });
  if (msg.method === 'ping') return ok({});
  if (msg.method === 'tools/list') return ok({ tools: [TOOL] });
  if (msg.method === 'tools/call') {
    const p = msg.params || {};
    if (p.name !== TOOL.name) return fail(-32602, 'unknown tool ' + p.name);
    if (!p.arguments || typeof p.arguments.text !== 'string') return fail(-32602, 'text is required');
    try { return ok({ content: [{ type: 'text', text: await decode(p.arguments) }] }); }
    catch (e) { return ok({ content: [{ type: 'text', text: 'The headers could not be read: ' + e.message }], isError: true }); }
  }
  // A notification carries no id and gets no reply.
  if (msg.id === undefined || msg.id === null) return null;
  return fail(-32601, 'method not found: ' + msg.method);
}

function serve(input, output) {
  let buf = '';
  let chain = Promise.resolve();
  input.setEncoding('utf8');
  input.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      // Replies go out in the order the lines came in.
      try { msg = JSON.parse(line); } catch (e) { chain = chain.then(() => output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n')); continue; }
      chain = chain.then(() => handle(msg)).then((r) => { if (r) output.write(JSON.stringify(r) + '\n'); });
    }
  });
}

if (require.main === module) serve(process.stdin, process.stdout);
module.exports = { handle, TOOL };
