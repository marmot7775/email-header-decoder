'use strict';
// BIMI and reverse DNS on the record check: the names asked, what each
// answer reads as, and that neither moves the finding.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');
const D = HA.dnsrecords;

const TYPE = { TXT: 16, A: 1, AAAA: 28, MX: 15, PTR: 12 };
function dns(table, seen) {
  return (url) => {
    const u = new URL(url);
    const name = u.searchParams.get('name'), type = u.searchParams.get('type');
    if (seen) seen.push(type + ' ' + name);
    const a = table[type + ' ' + name];
    if (a === 'servfail') return Promise.resolve({ ok: true, status: 200, json: async () => ({ Status: 2 }) });
    const json = a === undefined ? { Status: 3 } : { Status: 0, Answer: [].concat(a).map(x => ({ name, type: TYPE[type], data: type === 'TXT' ? '"' + x + '"' : x })) };
    return Promise.resolve({ ok: true, status: 200, json: async () => json });
  };
}
const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
function msg(o) {
  o = Object.assign({ ip: '203.0.113.90', from: 'orders@shop.example' }, o);
  return [
    'Received: from o1.sender.example (o1.sender.example [' + o.ip + ']) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; ' + DATE,
    'Authentication-Results: mx.receiver.example; dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=b-1@shop.example; dmarc=pass (p=REJECT) header.from=shop.example',
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; h=from:to:subject:date; bh=SyntheticBh=; b=SyntheticValue',
  ].concat(o.extra || [], ['From: Shop <' + o.from + '>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + DATE]).join('\n') + '\n';
}
const BASE = { 'TXT _dmarc.shop.example': 'v=DMARC1; p=reject; rua=mailto:r@shop.example', 'TXT shop.example': 'v=spf1 ip4:203.0.113.90 -all' };
const run = async (text, table, seen) => {
  const R = HA.analyze(text);
  const check = await D.checkAll(R, dns(Object.assign({}, BASE, table), seen), { now: Date.UTC(2026, 11, 16), timeoutMs: 50 });
  const f = HA.analyze(text, { recordCheck: check }).finding;
  return { check, f, before: R.finding, part: (k) => f.recordCheck.results.find(x => x.key === k) };
};
const clean = (x) => {
  for (const s of [x.line, x.recorded].concat(x.who ? [x.who] : [], x.notes)) {
    assert.ok(!/ {2}|—|–|undefined|null|NaN/.test(s.plain + s.technical), s.technical);
    assert.ok(!SIMPLE_BANNED.test(s.plain.replace(/\([^)]*\)/g, '')), s.plain);
  }
};

test('reverse names for IPv4 and IPv6', () => {
  assert.equal(D.reverseName(D.ipParse('203.0.113.90')), '90.113.0.203.in-addr.arpa');
  assert.equal(D.reverseName(D.ipParse('2001:db8::1')), '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
  assert.equal(D.reverseName(null), '');
});

test('reverse DNS: a PTR name that leads back is a match', async () => {
  const r = await run(msg(), { 'PTR 90.113.0.203.in-addr.arpa': 'o1.sender.example.', 'A o1.sender.example': '203.0.113.90' });
  const p = r.part('ptr');
  assert.deepEqual([p.state, p.word, p.domain], ['pass', 'Matches', '203.0.113.90']);
  assert.match(p.line.technical, /forward confirmed reverse DNS/);
  clean(p);
  assert.equal(r.f.status, r.before.status);
  assert.equal(r.f.headline.plain, r.before.headline.plain);
});

test('reverse DNS: a name that does not lead back, and no name at all, are caveats with who fixes it', async () => {
  const a = (await run(msg(), { 'PTR 90.113.0.203.in-addr.arpa': 'host-90.isp.example', 'A host-90.isp.example': '198.51.100.1' })).part('ptr');
  assert.deepEqual([a.state, a.kind], ['caveat', 'unconfirmed']);
  assert.ok(a.who);
  clean(a);
  const b = (await run(msg(), {})).part('ptr');
  assert.deepEqual([b.state, b.word], ['caveat', 'No name']);
  clean(b);
  const c = (await run(msg(), { 'PTR 90.113.0.203.in-addr.arpa': 'servfail' })).part('ptr');
  assert.deepEqual([c.state, c.known], ['unknown', false]);
});

test('reverse DNS: IPv6 asks AAAA, and a private origin is never asked', async () => {
  const seen = [];
  const r = await run(msg({ ip: '2001:db8::25' }), { ['PTR ' + D.reverseName(D.ipParse('2001:db8::25'))]: 'mx6.sender.example', 'AAAA mx6.sender.example': '2001:db8:0:0::25' }, seen);
  assert.equal(r.part('ptr').state, 'pass');
  assert.ok(seen.includes('AAAA mx6.sender.example'));
  const seen2 = [];
  const p = await run(msg({ ip: '10.1.2.3' }), {}, seen2);
  assert.equal(p.check.ptr, null);
  assert.ok(!seen2.some(x => x.startsWith('PTR ')));
});

test('reverse DNS: at most three names are followed', async () => {
  const seen = [];
  await run(msg(), { 'PTR 90.113.0.203.in-addr.arpa': ['a.example', 'b.example', 'c.example', 'd.example', 'e.example'] }, seen);
  assert.equal(seen.filter(x => /^A [a-e]\.example$/.test(x)).length, 3);
});

test('BIMI: a record with a logo and a certificate under DMARC reject is set up; nothing is fetched', async () => {
  const seen = [];
  const r = await run(msg(), { 'TXT default._bimi.shop.example': 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem' }, seen);
  const b = r.part('bimi');
  assert.deepEqual([b.state, b.word, b.who, b.notes.length], ['pass', 'Set up', null, 0]);
  assert.ok(b.facts.some(([k, v]) => k === 'Logo' && v === 'https://shop.example/logo.svg'));
  assert.ok(!seen.some(x => /logo|vmc|https/.test(x)), 'the logo and the certificate are never asked for');
  clean(b);
});

test('BIMI: no certificate and DMARC at none are two caveats', async () => {
  const b = (await run(msg(), { 'TXT _dmarc.shop.example': 'v=DMARC1; p=none', 'TXT default._bimi.shop.example': 'v=BIMI1; l=https://shop.example/logo.svg' })).part('bimi');
  assert.deepEqual([b.state, b.word], ['caveat', 'Set up, not in force']);
  assert.equal(b.notes.length, 2);
  assert.ok(b.who);
  clean(b);
});

test('BIMI: none is unknown, not a failure; empty tags decline; two records are a fault', async () => {
  const none = (await run(msg(), {})).part('bimi');
  assert.deepEqual([none.state, none.word], ['unknown', 'Not set up']);
  clean(none);
  const off = (await run(msg(), { 'TXT default._bimi.shop.example': 'v=BIMI1; l=; a=' })).part('bimi');
  assert.equal(off.word, 'Turned off');
  const two = (await run(msg(), { 'TXT default._bimi.shop.example': ['v=BIMI1; l=https://a.example/1.svg', 'v=BIMI1; l=https://a.example/2.svg'] })).part('bimi');
  assert.deepEqual([two.state, two.word], ['fail', 'Written wrong']);
  clean(two);
});

test('BIMI: the selector comes from BIMI-Selector, and a subdomain falls back to its organizational domain', async () => {
  const seen = [];
  const r = await run(msg({ from: 'news@mail.shop.example', extra: ['BIMI-Selector: v=BIMI1; s=brand2'] }), { 'TXT brand2._bimi.shop.example': 'v=BIMI1; l=https://shop.example/2.svg; a=https://shop.example/2.pem' }, seen);
  assert.ok(seen.includes('TXT brand2._bimi.mail.shop.example'));
  const b = r.part('bimi');
  assert.equal(b.domain, 'shop.example');
  assert.match(b.line.technical, /Nothing is published at brand2\._bimi\.mail\.shop\.example/);
  assert.match(b.line.technical, /names the selector brand2/);
  assert.deepEqual(D.bimiSelector(HA.analyze('BIMI-Selector: v=BIMI1; s=../x\nFrom: a@b.example\n').fields).selector, 'default');
});
