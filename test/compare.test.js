'use strict';
// Comparing two messages (src/compare.js): what differs, fact by fact,
// and never which difference caused a different result.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HA, fixture } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
// A message from shop.example. o.rp is the Return-Path domain, o.d the DKIM
// d= domain, o.dmarc the recorded DMARC result.
function msg(o) {
  const rp = o.rp || 'shop.example', d = o.d || 'shop.example', relay = o.relay || 'mail.shop.example';
  return ['Return-Path: <b-1@' + rp + '>',
    'Received: from ' + relay + ' (' + relay + ' [' + (o.ip || '203.0.113.90') + ']) by mx.receiver.example with ESMTPS id c1; ' + DATE,
    'Authentication-Results: mx.receiver.example; dkim=pass header.d=' + d + ' header.s=s1; spf=pass smtp.mailfrom=b-1@' + rp + '; dmarc=' + (o.dmarc || 'pass') + ' (p=REJECT) header.from=shop.example',
    'From: Shop <orders@shop.example>', 'Date: ' + DATE].join('\n') + '\n';
}
const cmp = (a, b) => HA.compare.of(HA.analyze(a), HA.analyze(b));
const differing = (c) => c.rows.filter(r => r.differs).map(r => r.key);

test('a message compared with itself differs in nothing', () => {
  const c = cmp(msg({}), msg({}));
  assert.deepEqual(differing(c), []);
  assert.equal(c.summary.state, 'pass');
  assert.match(c.summary.plain, /^Both messages got the same result: Passed\. They match on everything compared here\.$/);
  assert.deepEqual(c.rows.map(r => r.key), ['result', 'from', 'spf', 'dkim', 'rp', 'platform', 'origin', 'receiver', 'forwarded']);
});

test('one passed and one failed: the rows that differ are named, and no cause is picked', () => {
  const c = cmp(msg({}), msg({ rp: 'bounce.emsd1.com', d: 'emsd1.com', relay: 'mta4.emsd1.com', ip: '198.51.100.7', dmarc: 'fail' }));
  assert.deepEqual(differing(c), ['result', 'spf', 'dkim', 'rp', 'platform', 'origin']);
  assert.match(c.summary.plain, /^The two messages got different results\. This message: Passed\. The other message: Failed\. They also differ in the approved servers check \(SPF\), the signatures \(DKIM\), the hidden return address \(Return-Path\), the sending service, and the server that handed the message over\. This page can't tell which difference decided the result\.$/);
  assert.match(c.summary.technical, /They also differ in SPF, DKIM signatures, Return-Path domain, sending platform, and first relay\. The headers do not say which difference decided the result\.$/);
  const row = (k) => c.rows.find(r => r.key === k);
  assert.equal(row('dkim').a.plain, 'shop.example passed and matches the sender\'s domain');
  assert.equal(row('dkim').b.plain, 'emsd1.com passed but isn\'t the sender\'s domain');
  assert.equal(row('spf').b.technical, 'pass for bounce.emsd1.com, not aligned');
  assert.equal(row('platform').b.plain, 'ActiveCampaign');
  assert.equal(row('from').differs, false);
});

test('the order of the two messages does not change which rows differ', () => {
  const a = msg({}), b = msg({ rp: 'bounce.emsd1.com', d: 'emsd1.com', dmarc: 'fail' });
  assert.deepEqual(differing(cmp(a, b)), differing(cmp(b, a)));
});

test('a different host or address under the same domain is not a difference', () => {
  const c = cmp(msg({ rp: 'em11.shop.example', relay: 'o1.shop.example', ip: '203.0.113.90' }), msg({ rp: 'em42.shop.example', relay: 'o7.shop.example', ip: '203.0.113.97' }));
  assert.deepEqual(differing(c), []);
  // Each side still shows its own value
  assert.deepEqual([c.rows[4].a.plain, c.rows[4].b.plain], ['em11.shop.example', 'em42.shop.example']);
});

test('different senders: each was judged against its own settings', () => {
  const c = cmp(msg({}), msg({}).replace(/shop\.example/g, 'club.example'));
  assert.ok(c.rows[1].differs);
  assert.match(c.summary.plain, /The two messages come from different senders, so each was checked against its own sender's settings\.$/);
});

test('a second paste with no header block says so and compares nothing', () => {
  const c = HA.compare.of(HA.analyze(msg({})), HA.analyze('hello there'));
  assert.equal(c.rows, undefined);
  assert.match(c.unread.plain, /nothing this page can read as a message/);
});

test('wording: every pair of fixtures compares without a word Simple avoids', () => {
  const all = fs.readdirSync(path.join(__dirname, 'fixtures')).map(f => HA.analyze(fixture(f))).filter(r => r.input.blockFound && r.finding);
  const clean = (where, s) => {
    assert.ok(s && !/ {2}|;|—|–|undefined|null|NaN/.test(s), where + ': ' + s);
    assert.ok(!SIMPLE_BANNED.test(s.replace(/\([^)]*\)/g, '')), where + ' uses a word Simple avoids: ' + s);
  };
  for (const [, , plain] of HA.compare.LABELS) clean('label', plain);
  for (const v of Object.values(HA.compare.UI)) clean('ui', v);
  for (const a of all) for (const b of all) {
    const c = HA.compare.of(a, b);
    clean('summary', c.summary.plain);
    assert.ok(!/ {2}|undefined|NaN/.test(c.summary.technical), c.summary.technical);
    for (const r of c.rows) { clean(r.key, r.a.plain); assert.ok(r.a.technical && !/undefined|NaN| $/.test(r.a.technical), r.key + ': ' + r.a.technical); }
  }
});

test('page: comparing looks nothing up, and the second message is never sent anywhere', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'compare.js'), 'utf8');
  // HA.psl.lookup reads the built-in suffix list; it asks no server.
  assert.ok(!/fetch\(|dkimkey|dnsrecords|XMLHttpRequest|sendBeacon/.test(src));
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  const fn = app.slice(app.indexOf('function runCompare()'), app.indexOf('function referrerHost()'));
  assert.ok(!/lookup|checkAll|fetch\(/.test(fn));
  // The one note it sends holds the same four facts as any read
  assert.match(fn, /send\(\{ tool: 'header-decoder', status: B\.finding\.status \|\| 'unknown', sample: false, ref: referrerHost\(\) \}\)/);
});
