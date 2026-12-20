'use strict';
// Several messages side by side (src/batch.js): one row each, a count of
// how they ended, and the table as text for a spreadsheet.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { HA, fixture } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const B = HA.batch;
const row = (f) => B.row(HA.analyze(fixture(f)), f);

test('batch: a row holds the result, the domain, the three checks, the service, and the rules that fell short', () => {
  const r = row('platform-sendgrid.txt');
  assert.deepEqual([r.read, r.status, r.result, r.from, r.spf, r.dkim, r.dmarc, r.service], [true, 'fail', 'Failed', 'club.example', 'pass', 'pass', 'fail', 'SendGrid']);
  assert.equal(r.rules, 'From address matches');
  assert.equal(r.rulesState, 'fail');
  const ok = row('gmail-show-original.txt');
  assert.equal(ok.status, 'pass');
  assert.ok(ok.rules === B.UI.meets || ok.rulesState !== 'pass');
});

test('batch: a message with no card, and text that is not headers, still make a row', () => {
  const two = row('two-from.txt');
  assert.equal(two.rules, B.UI.notWritten);
  assert.equal(two.from, '');
  const un = B.row(HA.analyze('hello there'), 'note.txt');
  assert.deepEqual([un.read, un.status, un.result], [false, 'unread', B.UI.unread]);
  assert.equal(B.row(null, 'sent.msg').result, B.UI.unread);
  assert.equal(B.row(HA.analyze(fixture('bounce-pasted-reply.txt')), 'b.txt').result, HA.bounce.UI.head);
});

test('batch: no row holds an address', () => {
  for (const f of fs.readdirSync(path.join(__dirname, 'fixtures')).filter(x => x.endsWith('.txt'))) {
    const r = row(f);
    for (const c of B.COLS.slice(1)) assert.ok(!/@/.test(String(r[c[0]])), f + ' ' + c[0] + ': ' + r[c[0]]);
  }
});

test('batch: the summary counts how the messages ended, most common first', () => {
  const rows = ['esp-unaligned.txt', 'platform-sendgrid.txt', 'dmarc-none.txt', 'gmail-show-original.txt'].map(row).concat([B.row(null, 'x.msg')]);
  const s = B.summary(rows);
  assert.match(s.plain, /^Five messages: two failed, one with no DMARC setting, one passed, and one not read as headers\./);
  assert.match(s.plain, /fall short of a bulk sender rule\.$/);
  assert.equal(s.state, 'fail');
  assert.ok(!SIMPLE_BANNED.test(s.plain) && !/[;–—]/.test(s.plain));
  assert.equal(B.summary([row('gmail-show-original.txt')]).plain.split(':')[0], 'One message');
});

test('batch: the table as text has a header line and one line per message, with no stray tabs', () => {
  const rows = [row('esp-unaligned.txt'), B.row(null, 'odd\tname\n.eml')];
  const lines = B.tsv(rows).split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[0], 'File\tResult\tFrom domain\tSPF\tDKIM\tDMARC\tSent through\tBulk sender rules');
  for (const l of lines) assert.equal(l.split('\t').length, B.COLS.length);
});

test('batch: the page takes several files, caps them, and opens a row through the single file reader', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'ui', 'page.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  assert.match(page, /id="eml-file" type="file" multiple/);
  assert.match(page, /id="batch-wrap" class="wrap" hidden/);
  assert.match(app, /all\.slice\(0, BT\.MAX\)/);
  assert.match(app, /loadFile\(batch\.files\[i\], scroll\)/);
  assert.equal(B.MAX, 50);
  for (const [k, v] of Object.entries(B.UI)) assert.ok(!SIMPLE_BANNED.test(v) && !/[;–—]/.test(v), k);
});
