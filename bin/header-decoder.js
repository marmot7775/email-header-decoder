#!/usr/bin/env node
// header-decoder: the page's analysis from a terminal. Reads message
// files, or standard input, and prints the finding as text or the whole
// result as JSON. Nothing is looked up unless --lookup is given, which
// runs the page's two lookups (the DKIM keys and the DNS settings) at
// cloudflare-dns.com, the same queries the page's buttons send.
'use strict';
const fs = require('fs');
const path = require('path');
const { SRC } = require('../build.js');
for (const f of SRC) require(path.join(__dirname, '..', 'src', f));
const HA = globalThis.HA;

const USAGE = `Usage: header-decoder [options] [file ...]

Reads raw headers or a whole message (.eml) from each file, or from
standard input when no file is named, and prints the finding.

  --json        print the whole analysis as JSON (an array for several files)
  --technical   use the protocol's terms instead of the plain wording
  --lookup      look up the DKIM keys and the DNS settings as they stand today
  --table       one line per message: result, From domain, SPF, DKIM, DMARC, service
  -h, --help    show this help

Exit status: 0 when every message was read, 1 when one could not be
read as headers, 2 for a usage error.`;

function parseArgs(argv) {
  const o = { files: [], json: false, technical: false, lookup: false, table: false, help: false };
  for (const a of argv) {
    if (a === '--json') o.json = true;
    else if (a === '--technical') o.technical = true;
    else if (a === '--lookup') o.lookup = true;
    else if (a === '--table') o.table = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-') o.files.push('-');
    else if (a.startsWith('-')) throw new Error('unknown option ' + a);
    else o.files.push(a);
  }
  return o;
}

// A message file is read as bytes: latin1 keeps each one, which the
// signature check needs, and the page reads a dropped file the same way.
async function read(file, lookup) {
  const buf = fs.readFileSync(file === '-' ? 0 : file);
  // An Outlook .msg: its headers stream is the input, as pasted text.
  let msg = null;
  if (HA.msg.isMsg(buf)) { msg = HA.msg.read(new Uint8Array(buf)); if (!msg.ok) throw new Error(HA.msg.UI[msg.why]); }
  const exact = msg ? msg.headers : buf.toString('latin1');
  const text = msg ? msg.headers : buf.toString('utf8');
  let R = HA.analyze(text);
  if (lookup && R.finding) {
    const f = (u, o) => fetch(u, o);
    const subtle = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto.subtle : null;
    const keyCheck = await HA.dkimkey.checkAll(exact, f, msg ? { source: 'paste', encoding: 'utf8', subtle } : { source: 'file', encoding: 'latin1', subtle }).catch(() => null);
    const recordCheck = await HA.dnsrecords.checkAll(R, f, {}).catch(() => null);
    R = HA.analyze(text, { keyCheck, recordCheck });
  }
  return R;
}

function report(R, name, technical) {
  const v = (s) => technical ? s.technical : s.plain;
  const f = R.finding, m = R.message, L = [];
  if (name) L.push(name);
  if (R.bounce) HA.bounce.lines(R.bounce).forEach(l => L.push(l));
  if (!f) { if (!R.bounce) L.push('No header block found in this input.'); return L.join('\n'); }
  if (m.subject) L.push('Subject: ' + (m.subject.value || '(empty)'));
  if (m.from) L.push('From: ' + m.from.address);
  if (m.date) L.push('Date: ' + m.date.text);
  L.push('', HA.finding.STATUS_WORD[f.status] + ': ' + v(f.headline));
  const SQ = HA.finding.SIGNAL_UI;
  if (f.signals) for (const [q, x] of [[SQ.sender, f.signals.sender], [SQ.spam, f.signals.spam]]) {
    L.push('', q + ' ' + v(x.answer));
    x.items.filter(i => technical || !i.technicalOnly).forEach(i => L.push('- ' + v(i)));
  }
  if (f.fixes.length) { L.push('', 'What to do:'); f.fixes.forEach(x => L.push('- ' + v(x))); }
  if (f.cause) L.push('', 'Why: ' + v(f.cause));
  if (f.consequence) L.push('', 'What the DMARC setting did: ' + v(f.consequence));
  if (f.delivery) L.push('', 'What this means from here on: ' + v(f.delivery));
  if (f.rules) {
    L.push('', HA.finding.RULES_UI.question + ' ' + v(f.rules.answer));
    f.rules.rows.forEach(r => L.push('- ' + r.label + ': ' + r.word + '. ' + v(r.line)));
  }
  if (f.keyCheck) {
    L.push('', 'The signature, checked today: ' + v(f.keyCheck.intro));
    f.keyCheck.results.forEach(x => L.push('- ' + x.d + ': ' + v(x.line)));
    if (f.keyCheck.arc) L.push('- ' + v(f.keyCheck.arc.line));
  }
  if (f.recordCheck) {
    L.push('', 'The DNS settings today: ' + v(f.recordCheck.intro));
    f.recordCheck.results.forEach(x => L.push('- ' + x.title + ': ' + v(x.line)));
  }
  if (technical && f.details.length) { L.push('', 'Evidence:'); f.details.forEach(x => L.push('- ' + x.technical)); }
  if (f.limits.length) { L.push('', 'What these headers cannot show:'); f.limits.forEach(x => L.push('- ' + v(x))); }
  return L.join('\n');
}

// One row per message, for a folder of samples.
const COLS = ['File', 'Result', 'From domain', 'SPF', 'DKIM', 'DMARC', 'Service', 'Rules short'];
function tableRow(R, name) {
  const f = R.finding;
  if (!f) return [name, 'not read', '', '', '', '', '', ''];
  const a = R.auth, dk = a.dkim.map(k => k.result).filter(Boolean);
  const short = f.rules ? f.rules.rows.filter(r => r.state === 'fail' || r.state === 'caveat').map(r => r.key).join(' ') || 'none' : 'n/a';
  return [name, HA.finding.STATUS_WORD[f.status], R.alignment.from.domain || '', a.spf.result || 'none', dk.length ? Array.from(new Set(dk)).join(' ') : 'none', a.dmarc.reported ? a.dmarc.result : 'not recorded', R.decoded.platform.name || '', short];
}
function table(rows) {
  const all = [COLS].concat(rows);
  const w = COLS.map((_, i) => Math.max.apply(null, all.map(r => String(r[i]).length)));
  return all.map(r => r.map((c, i) => String(c).padEnd(w[i])).join('  ').trimEnd()).join('\n');
}

async function main(argv, out) {
  let o;
  try { o = parseArgs(argv); } catch (e) { out.err(e.message + '\n\n' + USAGE); return 2; }
  if (o.help) { out.log(USAGE); return 0; }
  const files = o.files.length ? o.files : ['-'];
  const results = [];
  for (const file of files) {
    try { results.push([file, await read(file, o.lookup)]); }
    catch (e) { out.err(file + ': ' + e.message); return 2; }
  }
  const many = files.length > 1;
  if (o.json) out.log(JSON.stringify(many ? results.map(([file, R]) => Object.assign({ file }, R)) : results[0][1], null, 2));
  else if (o.table) out.log(table(results.map(([file, R]) => tableRow(R, file === '-' ? 'stdin' : path.basename(file)))));
  else out.log(results.map(([file, R]) => report(R, many ? '== ' + file + ' ==' : '', o.technical)).join('\n\n'));
  return results.every(([, R]) => R.finding || R.bounce) ? 0 : 1;
}

if (require.main === module) main(process.argv.slice(2), { log: (s) => console.log(s), err: (s) => console.error(s) }).then((c) => { process.exitCode = c; });
module.exports = { main, report, tableRow, table, parseArgs };
