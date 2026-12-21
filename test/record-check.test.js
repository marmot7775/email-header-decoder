'use strict';
// The record check: the DMARC tree walk and the SPF evaluation
// (src/dnsrecords.js), and what the finding says about them. Every name
// and message is synthetic, and fetch is a stand-in, so no test touches
// the network.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HA } = require('./load.js');
const D = HA.dnsrecords;

const TYPE = { TXT: 16, A: 1, AAAA: 28, MX: 15 };
// A stand-in for fetch over a table of 'TYPE name': answer. A bare name
// is a TXT answer.
function dns(table, seen) {
  return (url) => {
    const u = new URL(url);
    // The registration date lookup goes to dns-audit.com, not DNS; its
    // answer is table['AGE domain'], else a 404. Kept out of seen.
    if (u.host === 'dns-audit.com') {
      const a = table['AGE ' + u.searchParams.get('domain')];
      return Promise.resolve(a ? { ok: true, status: 200, json: async () => a } : { ok: false, status: 404 });
    }
    const name = u.searchParams.get('name'), type = u.searchParams.get('type');
    if (seen) seen.push(type + ' ' + name);
    const a = table[type + ' ' + name] !== undefined ? table[type + ' ' + name] : type === 'TXT' ? table[name] : undefined;
    if (a === 'hang') return new Promise(() => {});
    if (a === 'servfail') return Promise.resolve({ ok: true, status: 200, json: async () => ({ Status: 2 }) });
    if (a === 'nodata') return Promise.resolve({ ok: true, status: 200, json: async () => ({ Status: 0 }) });
    const json = a === undefined ? { Status: 3 } : { Status: 0, Answer: [].concat(a).map(x => ({ name, type: TYPE[type], data: type === 'TXT' ? '"' + x + '"' : x })) };
    return Promise.resolve({ ok: true, status: 200, json: async () => json });
  };
}
const OPTS = { now: Date.UTC(2026, 11, 14, 12), day: 'December 14, 2026', timeoutMs: 50 };
const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
// A message from shop.example, received from ip, with the results given.
function msg(o) {
  o = Object.assign({ from: 'orders@shop.example', mailfrom: 'b-1@shop.example', ip: '203.0.113.90', spf: 'pass', dkim: 'pass', d: 'shop.example', dmarc: 'pass', policy: '(p=REJECT sp=REJECT dis=NONE) ' }, o);
  return [
    'Received: from o1.sender.example (o1.sender.example [' + o.ip + ']) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; ' + DATE,
    'Authentication-Results: mx.receiver.example; dkim=' + o.dkim + ' header.d=' + o.d + ' header.s=s1; spf=' + o.spf + ' smtp.mailfrom=' + o.mailfrom + ' smtp.remote-ip=' + o.ip + '; dmarc=' + o.dmarc + ' ' + o.policy + 'header.from=' + o.from.split('@')[1],
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=' + o.d + '; s=s1; h=from:to:subject:date; bh=SyntheticBh=; b=SyntheticValue',
    'From: Shop <' + o.from + '>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + DATE, 'Message-ID: <r1@shop.example>',
  ].join('\n') + '\n';
}
const run = async (text, table, seen) => {
  const R = HA.analyze(text);
  const check = await D.checkAll(R, dns(table, seen), OPTS);
  return { check, f: HA.analyze(text, { recordCheck: check }).finding, before: R.finding };
};
const part = (f, key) => f.recordCheck.results.find(x => x.key === key);

test('addresses: IPv4, IPv6 with ::, a mapped address, and networks', () => {
  assert.deepEqual(D.ipParse('203.0.113.90'), { v: 4, n: 3405803866n });
  assert.equal(D.ipParse('2001:db8::1').v, 6);
  assert.equal(D.ipParse('2001:db8::1').n, D.ipParse('2001:0db8:0:0:0:0:0:1').n);
  assert.deepEqual(D.ipParse('::ffff:203.0.113.90'), { v: 4, n: 3405803866n });
  for (const bad of ['', '300.1.1.1', '1.2.3', '2001:db8::1::2', '1:2:3:4:5:6:7', 'example.com', '2001:db8:::1']) assert.equal(D.ipParse(bad), null, bad);
  assert.ok(D.inNet(D.ipParse('203.0.113.90'), D.ipParse('203.0.113.0'), 24));
  assert.ok(!D.inNet(D.ipParse('203.0.114.90'), D.ipParse('203.0.113.0'), 24));
  assert.ok(D.inNet(D.ipParse('2001:db8:1::5'), D.ipParse('2001:db8::'), 32));
  assert.ok(!D.inNet(D.ipParse('203.0.113.90'), D.ipParse('2001:db8::'), 0), 'families never match each other');
  assert.ok(D.inNet(D.ipParse('198.51.100.7'), D.ipParse('0.0.0.0'), 0));
});

test('SPF terms: qualifiers, networks, dual lengths, and what does not parse', () => {
  const p = D.spfParse('v=spf1 ip4:203.0.113.0/24 ~ip6:2001:db8::/32 a:mail.example.com/28//64 MX ?include:_spf.example.net exp=why.example.com -all');
  assert.equal(p.error, '');
  assert.deepEqual(p.terms.map(t => [t.kind, t.result]), [['ip4', 'pass'], ['ip6', 'softfail'], ['a', 'pass'], ['mx', 'pass'], ['include', 'neutral'], ['all', 'fail']]);
  assert.deepEqual([p.terms[2].arg, p.terms[2].len4, p.terms[2].len6], ['mail.example.com', 28, 64]);
  for (const bad of ['v=spf1 ip4:203.0.113.0/33 -all', 'v=spf1 ip4:2001:db8::1 -all', 'v=spf1 include -all', 'v=spf1 foo:bar -all', 'v=spf1 ip4:203.0.113 -all', 'v=spf1 redirect=a.example redirect=b.example', 'v=spf1 all:x'])
    assert.ok(D.spfParse(bad).error, bad);
});

const ev = async (table, ip, domain) => {
  const st = { lookups: 0, voids: 0, visited: [] };
  const q = (name, type) => HA.dkimkey.lookup(name, dns(table), { type, timeoutMs: 50 });
  return Object.assign(await D.spfEval(domain || 'shop.example', D.ipParse(ip || '203.0.113.90'), q, st, []), { st });
};

test('SPF: ip4, ip6, a, mx, exists, include, redirect, and the default', async () => {
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip4:203.0.113.0/24 -all' })).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip4:198.51.100.0/24 -all' })).result, 'fail');
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip4:198.51.100.0/24 ~all' })).result, 'softfail');
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip4:198.51.100.0/24' })).result, 'neutral');
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip6:2001:db8::/32 -all' }, '2001:db8:5::1')).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 a -all', 'A shop.example': ['203.0.113.90'] })).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 a:out.shop.example/24 -all', 'A out.shop.example': ['203.0.113.1'] })).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 a -all', 'AAAA shop.example': ['2001:db8::9'] }, '2001:db8::9')).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 mx -all', 'MX shop.example': ['10 mx1.shop.example.', '20 mx2.shop.example.'], 'A mx2.shop.example': ['203.0.113.90'] })).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 exists:ok.shop.example -all', 'A ok.shop.example': ['127.0.0.2'] })).result, 'pass');
  const inc = await ev({ 'shop.example': 'v=spf1 include:_spf.mailer.example -all', '_spf.mailer.example': 'v=spf1 include:_n1.mailer.example ~all', '_n1.mailer.example': 'v=spf1 ip4:203.0.113.0/24 -all' });
  assert.deepEqual([inc.result, inc.term, inc.at, inc.path, inc.st.lookups], ['pass', 'ip4:203.0.113.0/24', '_n1.mailer.example', ['shop.example', '_spf.mailer.example'], 2]);
  // An include that fails is no match (RFC 7208 5.2), and the walk goes on
  assert.equal((await ev({ 'shop.example': 'v=spf1 include:other.example ip4:203.0.113.90 -all', 'other.example': 'v=spf1 -all' })).result, 'pass');
  assert.equal((await ev({ 'shop.example': 'v=spf1 redirect=_spf.shop.example', '_spf.shop.example': 'v=spf1 ip4:203.0.113.90 -all' })).result, 'pass');
  // A record that is not SPF beside the one that is
  assert.equal((await ev({ 'shop.example': ['google-site-verification=abc', 'v=spf1 ip4:203.0.113.90 -all', 'v=spf10 nonsense'] })).result, 'pass');
});

test('SPF: none, the errors, the limits, and the terms this page leaves alone', async () => {
  assert.deepEqual([(await ev({})).result, (await ev({})).why], ['none', 'nxdomain']);
  assert.equal((await ev({ 'shop.example': 'not spf' })).why, 'no-record');
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': ['v=spf1 -all', 'v=spf1 ~all'] })), ['permerror', 'multiple']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 ipv4:203.0.113.90 -all' })), ['permerror', 'syntax']);
  assert.deepEqual(((r) => [r.result, r.why, r.name])(await ev({ 'shop.example': 'v=spf1 include:gone.example -all' })), ['permerror', 'include-none', 'gone.example']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 redirect=gone.example' })), ['permerror', 'include-none']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'servfail' })), ['temperror', 'dns']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'hang' })), ['temperror', 'dns']);
  // Eleven includes: the eleventh lookup is over the limit
  const many = { 'shop.example': 'v=spf1 ' + Array.from({ length: 11 }, (x, i) => 'include:i' + i + '.example').join(' ') + ' -all' };
  for (let i = 0; i < 11; i++) many['i' + i + '.example'] = 'v=spf1 ip4:198.51.100.' + i + ' -all';
  assert.deepEqual(((r) => [r.result, r.why])(await ev(many)), ['permerror', 'lookups']);
  // A match before the limit still counts, as it does at a receiver
  many['i3.example'] = 'v=spf1 ip4:203.0.113.90 -all';
  assert.equal((await ev(many)).result, 'pass');
  // A record that includes itself ends at the limit
  assert.equal((await ev({ 'shop.example': 'v=spf1 include:shop.example -all' })).why, 'lookups');
  // Three void lookups
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 a:x1.example a:x2.example a:x3.example -all' })), ['permerror', 'voids']);
  assert.equal((await ev({ 'shop.example': 'v=spf1 a:x1.example a:x2.example -all' })).result, 'fail');
  const mx = { 'shop.example': 'v=spf1 mx -all', 'MX shop.example': Array.from({ length: 11 }, (x, i) => '10 m' + i + '.shop.example.') };
  assert.equal((await ev(mx)).why, 'mx-count');
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 exists:%{i}._spf.shop.example -all' })), ['unknown', 'macro']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 include:%{l}.shop.example -all' })), ['unknown', 'macro']);
  assert.deepEqual(((r) => [r.result, r.why])(await ev({ 'shop.example': 'v=spf1 ptr -all' })), ['unknown', 'ptr']);
  // A term before the macro that matches still decides it
  assert.equal((await ev({ 'shop.example': 'v=spf1 ip4:203.0.113.90 exists:%{i}.x.example -all' })).result, 'pass');
});

test('a macro never reaches a query: no name is built from one', async () => {
  const seen = [];
  await run(msg({ mailfrom: 'pat.secret@shop.example' }), { 'shop.example': 'v=spf1 exists:%{l}.%{i}._spf.shop.example include:%{d}.x.example -all', '_dmarc.shop.example': 'v=DMARC1; p=reject' }, seen);
  assert.ok(seen.length);
  // The one query that carries an address is the PTR lookup of the
  // sending server's own address, by design (reverse DNS). No other.
  for (const s of seen.filter(x => !/^PTR [0-9.]+\.in-addr\.arpa$|^PTR [0-9a-f.]+\.ip6\.arpa$/.test(x))) assert.ok(!/%|secret|pat|203/.test(s), s);
  assert.ok(seen.filter(x => /^PTR /.test(x)).length <= 1);
});

test('tree walk: the names asked, and at most eight of them', () => {
  assert.deepEqual(D.walkNames('a.b.shop.example'), ['a.b.shop.example', 'b.shop.example', 'shop.example', 'example']);
  assert.deepEqual(D.walkNames('example'), ['example']);
  // Eight labels or more: the second name has seven (RFC 9989 4.10)
  assert.deepEqual(D.walkNames('a.b.c.d.e.f.g.h.i.example'), ['a.b.c.d.e.f.g.h.i.example', 'd.e.f.g.h.i.example', 'e.f.g.h.i.example', 'f.g.h.i.example', 'g.h.i.example', 'h.i.example', 'i.example', 'example']);
  assert.ok(D.walkNames('a.b.c.d.e.f.g.h.i.j.k.l.example').length <= 8);
});

const q = (table) => (name, type) => HA.dkimkey.lookup(name, dns(table), { type, timeoutMs: 50 });
test('tree walk: the organizational domain by psd=n, psd=y, and the fewest labels', async () => {
  const w = (d, table) => D.walk(d, q(table));
  assert.deepEqual(((x) => [x.org, x.how])(await w('a.b.shop.example', { '_dmarc.shop.example': 'v=DMARC1; p=none' })), ['shop.example', 'fewest-labels']);
  assert.deepEqual(((x) => [x.org, x.how])(await w('a.b.shop.example', { '_dmarc.b.shop.example': 'v=DMARC1; p=none', '_dmarc.shop.example': 'v=DMARC1; p=none' })), ['shop.example', 'fewest-labels']);
  assert.deepEqual(((x) => [x.org, x.how])(await w('a.b.shop.example', { '_dmarc.b.shop.example': 'v=DMARC1; p=none; psd=n', '_dmarc.shop.example': 'v=DMARC1; p=none' })), ['b.shop.example', 'psd-n']);
  assert.deepEqual(((x) => [x.org, x.how])(await w('a.shop.co.example', { '_dmarc.co.example': 'v=DMARC1; p=reject; psd=y' })), ['shop.co.example', 'psd-y']);
  assert.deepEqual(((x) => [x.org, x.how])(await w('shop.example', {})), ['shop.example', 'no-record']);
  // Two records at one name are both discarded
  const two = await w('shop.example', { '_dmarc.shop.example': ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] });
  assert.equal(two.steps[0].status, 'multiple');
  // A name that got no answer leaves the organizational domain unknown
  const down = await w('a.shop.example', { '_dmarc.shop.example': 'servfail' });
  assert.deepEqual([down.org, down.incomplete], [null, true]);
  // v=DMARC1 with spaces round the equals is a record; DMARC2 is not
  assert.equal((await w('shop.example', { '_dmarc.shop.example': 'v = DMARC1 ; p=none' })).steps[0].status, 'record');
  assert.equal((await w('shop.example', { '_dmarc.shop.example': 'v=DMARC2; p=none' })).steps[0].status, 'none');
});

test('DMARC record: the modes default to relaxed, and a bad p= reads as none only with rua', () => {
  const a = D.parseDmarc('v=DMARC1; p=Reject; adkim=s; rua=mailto:r@shop.example; pct=50; t=y');
  assert.deepEqual([a.p, a.adkim, a.aspf, a.adkimSet, a.aspfSet, a.pct, a.t, a.psd, a.pBad], ['reject', 's', 'r', true, false, '50', 'y', 'u', false]);
  assert.deepEqual(((x) => [x.p, x.pBad])(D.parseDmarc('v=DMARC1; p=block; rua=mailto:r@shop.example')), ['none', true]);
  assert.deepEqual(((x) => [x.p, x.pBad])(D.parseDmarc('v=DMARC1; p=block')), ['', true]);
});

const REC = 'v=DMARC1; p=reject; rua=mailto:r@shop.example';
const SPF_OK = 'v=spf1 ip4:203.0.113.0/24 -all';

test('finding: a pass that still matches, in both voices, with two limits gone', async () => {
  const { f, before, check } = await run(msg(), { '_dmarc.shop.example': REC, 'shop.example': SPF_OK });
  const d = part(f, 'dmarc'), s = part(f, 'spf');
  assert.deepEqual([d.kind, d.state, d.word, s.kind, s.state, s.word], ['match', 'pass', 'Matches', 'pass', 'pass', 'Listed']);
  assert.match(d.line.technical, /at _dmarc\.shop\.example, and p=reject applies, with adkim=r and aspf=r\. Under those modes DMARC computes to pass through DKIM d=shop\.example and SPF shop\.example\./);
  assert.match(d.line.plain, /Today the DMARC setting for shop\.example is refuse failures \(reject\)\. It allows a close domain match, and this message matches\./);
  assert.match(d.recorded.technical, /recorded dmarc=pass with p=reject and sp=reject/);
  assert.match(s.line.technical, /203\.0\.113\.90 passes SPF for shop\.example: it matches ip4:203\.0\.113\.0\/24\. The evaluation used none of the 10/);
  assert.equal(d.notes.length, 0);
  assert.equal(check.day, 'December 14, 2026');
  // adkim, aspf and the organizational domain are known now
  const lim = (x) => x.limits.map(l => l.technical).join(' ');
  assert.match(lim(before), /adkim and aspf are set in the DMARC record, which is not in the headers/);
  assert.doesNotMatch(lim(f), /adkim and aspf are set in the DMARC record/);
});

test('finding: adkim=s turns a relaxed pass into a failure today', async () => {
  const text = msg({ d: 'mail.shop.example', mailfrom: 'b@bounce.mailer.example' });
  const { f, before } = await run(text, { '_dmarc.shop.example': 'v=DMARC1; p=reject; adkim=s; rua=mailto:r@shop.example', 'bounce.mailer.example': 'v=spf1 ip4:203.0.113.90 -all' });
  assert.equal(before.status, 'pass');
  const d = part(f, 'dmarc');
  assert.deepEqual([d.kind, d.state, d.word], ['strict', 'fail', 'Fails today']);
  assert.match(d.line.technical, /DKIM d=mail\.shop\.example passed and shares an organizational domain with shop\.example, but adkim=s requires the same name/);
  assert.match(d.line.plain, /asks for an exact domain match\. This message was vouched for by mail\.shop\.example, which is close but not exact/);
  assert.ok(d.who);
  assert.ok(d.facts.some(([k, v]) => k === 'Modes' && v === 'adkim=s, aspf=r (default)'));
});

test('finding: the policy from the organizational domain, sp= first', async () => {
  const text = msg({ from: 'news@mail.shop.example', d: 'mail.shop.example', mailfrom: 'b@mail.shop.example', policy: '(p=QUARANTINE sp=NONE dis=NONE) ' });
  const { f } = await run(text, { '_dmarc.shop.example': 'v=DMARC1; p=quarantine; sp=none; rua=mailto:r@shop.example', 'mail.shop.example': SPF_OK });
  const d = part(f, 'dmarc');
  assert.match(d.line.technical, /at _dmarc\.shop\.example, its organizational domain by the tree walk \(RFC 9989 4\.10\), and sp=none applies/);
  assert.match(d.line.plain, /is watch only \(none\)\. It comes from shop\.example, the main domain\./);
  assert.equal(d.notes.length, 0, 'sp=none then and sp=none now is no change');
});

test('finding: a policy that differs from the one the receiver quoted, and the record notes', async () => {
  const { f } = await run(msg({ policy: '(p=NONE sp=NONE dis=NONE) ' }), { '_dmarc.shop.example': 'v=DMARC1; p=quarantine; pct=20; t=y', 'shop.example': SPF_OK });
  const d = part(f, 'dmarc');
  assert.deepEqual([d.state, d.word], ['caveat', 'Changed']);
  const notes = d.notes.map(n => n.technical).join(' ');
  assert.match(notes, /quoted p=none at delivery, and p=quarantine applies today\. This page does not say what changed in between\./);
  assert.match(notes, /t=y, the test mode of RFC 9989 4\.7/);
  assert.match(notes, /pct=20\. RFC 9989 removed the pct tag/);
  assert.match(notes, /no rua=/);
  // The advice to move off p=none is dropped once the record shows it moved
  assert.ok(HA.analyze(msg({ policy: '(p=NONE sp=NONE dis=NONE) ' })).finding.fixes.some(x => /move to p=quarantine/.test(x.technical)));
  assert.ok(!f.fixes.some(x => /move to p=quarantine/.test(x.technical)));
});

test('finding: no record, two records, and no answer', async () => {
  let d = part((await run(msg({ dmarc: 'none', policy: '' }), { 'shop.example': SPF_OK })).f, 'dmarc');
  assert.deepEqual([d.kind, d.state], ['none', 'unknown']);
  assert.match(d.line.technical, /asked two names, from _dmarc\.shop\.example up, and found no usable record/);
  d = part((await run(msg(), { 'shop.example': SPF_OK })).f, 'dmarc');
  assert.deepEqual([d.kind, d.state], ['none', 'caveat']);
  assert.match(d.line.plain, /read one when the message arrived\. This page can't show what changed\./);
  d = part((await run(msg(), { '_dmarc.shop.example': [REC, 'v=DMARC1; p=none'], 'shop.example': SPF_OK })).f, 'dmarc');
  assert.deepEqual([d.kind, d.state], ['multiple', 'fail']);
  assert.ok(d.who);
  const down = await run(msg(), { '_dmarc.shop.example': 'servfail', 'shop.example': 'servfail' });
  assert.deepEqual([part(down.f, 'dmarc').kind, part(down.f, 'spf').kind], ['no-answer', 'no-answer']);
  // With no answer the limits stay
  assert.match(down.f.limits.map(l => l.technical).join(' '), /adkim and aspf are set in the DMARC record/);
});

test('finding: SPF not listed today, with who fixes it, and not for a forward', async () => {
  const table = { '_dmarc.shop.example': REC, 'shop.example': 'v=spf1 include:_spf.mailer.example ip4:198.51.100.0/24 -all', '_spf.mailer.example': 'v=spf1 ip4:192.0.2.0/24 -all' };
  const s = part((await run(msg({ spf: 'fail' }), table)).f, 'spf');
  assert.deepEqual([s.kind, s.state, s.word], ['fail', 'fail', 'Not listed']);
  assert.match(s.line.technical, /SPF for shop\.example returns fail for 203\.0\.113\.90: the first term that matches is -all\. The evaluation used one of the 10 DNS lookups RFC 7208 4\.6\.4 allows\. The record authorizes include:_spf\.mailer\.example and ip4:198\.51\.100\.0\/24\./);
  assert.match(s.line.plain, /isn't on the list of approved servers for shop\.example today/);
  assert.ok(s.who);
  // Recorded pass, not listed today: two facts and no reason
  const t = part((await run(msg(), table)).f, 'spf');
  assert.deepEqual([t.state, t.word, t.who], ['caveat', 'Not listed today', null]);
  assert.match(t.line.technical, /recorded spf=pass at delivery, and this page does not say what changed/);
});

test('finding: SPF set up wrong, each way', async () => {
  const cases = {
    multiple: [{ 'shop.example': ['v=spf1 -all', 'v=spf1 ~all'] }, /publishes two SPF records today\. RFC 7208 4\.5/, /more than one list of approved servers/],
    syntax: [{ 'shop.example': 'v=spf1 ipv4:203.0.113.90 -all' }, /does not parse: ipv4:203\.0\.113\.90 is not an SPF term/, /is written wrong/],
    'include-none': [{ 'shop.example': 'v=spf1 include:gone.example -all' }, /include:gone\.example in the SPF record at shop\.example names gone\.example, which publishes no SPF record\. RFC 7208 5\.2/, /points to another list, at gone\.example, that doesn't exist/],
    voids: [{ 'shop.example': 'v=spf1 a:x1.example a:x2.example a:x3.example -all' }, /More than two lookups/, /names that no longer exist/],
  };
  for (const [why, [table, tech, plain]] of Object.entries(cases)) {
    const s = part((await run(msg({ spf: 'permerror' }), Object.assign({ '_dmarc.shop.example': REC }, table))).f, 'spf');
    assert.deepEqual([s.kind, s.state, s.word], ['permerror-' + why, 'fail', 'Set up wrong'], why);
    assert.match(s.line.technical, tech, why);
    assert.match(s.line.plain, plain, why);
  }
});

test('finding: a macro is not evaluated, and headers with no address get the record only', async () => {
  let s = part((await run(msg(), { '_dmarc.shop.example': REC, 'shop.example': 'v=spf1 exists:%{i}._spf.shop.example -all' })).f, 'spf');
  assert.deepEqual([s.kind, s.state, s.word], ['unknown', 'unknown', 'Not checked']);
  const text = ['Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=b@shop.example; dmarc=pass header.from=shop.example', 'Received: by mx.receiver.example with ESMTPS id c1; ' + DATE, 'From: orders@shop.example', 'Date: ' + DATE].join('\n') + '\n';
  const R = HA.analyze(text);
  assert.equal(R.auth.spf.ip || R.chain.originIp, '');
  s = part(HA.analyze(text, { recordCheck: await D.checkAll(R, dns({ 'shop.example': SPF_OK }), OPTS) }).finding, 'spf');
  assert.deepEqual([s.kind, s.word], ['not-evaluated', 'Found']);
});

test('the organizational domain of each identifier is walked, and the queries are DNS names only', async () => {
  const seen = [];
  const { check } = await run(msg({ d: 'esp.mailer.example', mailfrom: 'b@bounce.mailer.example' }), { '_dmarc.shop.example': REC, '_dmarc.mailer.example': 'v=DMARC1; p=none', 'bounce.mailer.example': 'v=spf1 ip4:203.0.113.90 -all' }, seen);
  assert.deepEqual(check.orgs, { 'shop.example': 'shop.example', 'esp.mailer.example': 'mailer.example', 'bounce.mailer.example': 'mailer.example' });
  assert.equal(new Set(seen).size, seen.length, 'no name is asked twice');
  for (const x of seen) assert.match(x, /^(TXT|A|AAAA|MX|PTR) [a-z0-9_.-]+$/);
  assert.equal(check.queries, seen.length);
});

test('no From domain and no SPF domain: nothing is looked up', async () => {
  const seen = [];
  const R = HA.analyze('Subject: hello\nDate: ' + DATE + '\n');
  const check = await D.checkAll(R, dns({}, seen), OPTS);
  assert.deepEqual([seen.length, check.dmarc, check.spf], [0, null, null]);
  assert.equal(HA.analyze('Subject: hello\nDate: ' + DATE + '\n', { recordCheck: check }).finding.recordCheck, null);
});

test('page: the record lookup runs only from its button, never for a sample, and adds nothing to the usage note', () => {
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  assert.equal(app.split('HA.dnsrecords.').length - 1, 1, 'one call site');
  const fn = app.slice(app.indexOf('function runRecordCheck()'), app.indexOf('// A plain text report'));
  assert.match(fn, /if \(!R \|\| recBusy \|\| sample\) return;/);
  assert.match(fn, /HA\.dnsrecords\.checkAll\(/);
  assert.equal(app.split('runRecordCheck()').length - 1, 2, 'defined once, called once');
  assert.match(app, /if \(e\.target\.closest\('#rec-check'\)\) \{ runRecordCheck\(\); return; \}/);
  assert.match(app, /if \(!hasRecordCheck\(\) \|\| sample\) return '';/);
  assert.match(app, /send\(\{ tool: 'header-decoder', status: \(R\.finding && R\.finding\.status\) \|\| 'unknown', sample: !!sample, ref: referrerHost\(\) \}\);/);
  // Analysis alone never looks anything up
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = () => { calls++; return Promise.reject(new Error('no network in tests')); };
  try { HA.analyze(msg()); } finally { globalThis.fetch = real; }
  assert.equal(calls, 0);
});
