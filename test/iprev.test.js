'use strict';
// The receiver's iprev result (RFC 8601 2.7.3): read from its own
// Authentication-Results, shown as a fact from delivery, beside the
// reverse DNS the record check finds today. It never moves the finding.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');
const D = HA.dnsrecords;

const TYPE = { TXT: 16, A: 1, AAAA: 28, MX: 15, PTR: 12 };
function dns(table) {
  return (url) => {
    const u = new URL(url);
    const a = table[u.searchParams.get('type') + ' ' + u.searchParams.get('name')];
    const name = u.searchParams.get('name'), type = u.searchParams.get('type');
    const json = a === undefined ? { Status: 3 } : { Status: 0, Answer: [].concat(a).map(x => ({ name, type: TYPE[type], data: type === 'TXT' ? '"' + x + '"' : x })) };
    return Promise.resolve({ ok: true, status: 200, json: async () => json });
  };
}
const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
function msg(iprev, extra) {
  return [
    'Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; ' + DATE,
    'Authentication-Results: mx.receiver.example; ' + (iprev ? iprev + '; ' : '') + 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=b-1@shop.example; dmarc=pass (p=REJECT) header.from=shop.example',
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; h=from:to:subject:date; bh=SyntheticBh=; b=SyntheticValue',
  ].concat(extra || [], ['From: Shop <orders@shop.example>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + DATE]).join('\n') + '\n';
}
const BASE = { 'TXT _dmarc.shop.example': 'v=DMARC1; p=reject', 'TXT shop.example': 'v=spf1 ip4:203.0.113.90 -all' };
const row = (R) => R.finding.details.find(s => /iprev=/.test(s.technical));
const clean = (s) => {
  assert.ok(!/ {2}|—|–|undefined|null|NaN|\.\./.test(s.plain + s.technical), s.technical);
  assert.ok(!SIMPLE_BANNED.test(s.plain.replace(/\([^)]*\)/g, '')), s.plain);
};

test('iprev is read from the receiver\'s Authentication-Results with its address and name', () => {
  const a = HA.analyze(msg('iprev=pass policy.iprev=203.0.113.90 (o1.sender.example.)')).auth.iprev;
  assert.deepEqual([a.result, a.ip, a.name], ['pass', '203.0.113.90', 'o1.sender.example']);
  const b = HA.analyze(msg('iprev=fail smtp.remote-ip=203.0.113.90')).auth.iprev;
  assert.deepEqual([b.result, b.ip, b.name], ['fail', '203.0.113.90', '']);
  assert.equal(HA.analyze(msg('')).auth.iprev, null);
});

test('an iprev a sender wrote above the receiver is not read', () => {
  const t = msg('', ['Authentication-Results: o1.sender.example; iprev=pass policy.iprev=203.0.113.90']);
  const R = HA.analyze(t);
  assert.equal(R.auth.iprev, null);
  assert.equal(row(R), undefined);
});

test('a pass, a fail, and an error each read as a detail, and none moves the status or headline', () => {
  const plain = HA.analyze(msg('')).finding;
  for (const [r, state] of [['pass', 'pass'], ['fail', 'caveat'], ['temperror', 'unknown'], ['permerror', 'unknown']]) {
    const R = HA.analyze(msg('iprev=' + r + ' policy.iprev=203.0.113.90'));
    const s = row(R);
    assert.equal(s.state, state, r);
    assert.match(s.technical, new RegExp('recorded iprev=' + r + ' for 203\\.0\\.113\\.90 at delivery'));
    assert.match(s.technical, /RFC 8601 2\.7\.3/);
    assert.match(s.plain, /reverse DNS/);
    clean(s);
    assert.equal(R.finding.status, plain.status);
    assert.equal(R.finding.headline.plain, plain.headline.plain);
  }
  assert.match(row(HA.analyze(msg('iprev=fail policy.iprev=203.0.113.90'))).technical, /Google's sender guidelines/);
});

test('the record check shows iprev as what the receiver recorded, and says when today differs', async () => {
  const t = msg('iprev=pass policy.iprev=203.0.113.90 (o1.sender.example)');
  const R = HA.analyze(t);
  const check = await D.checkAll(R, dns(Object.assign({}, BASE)), { now: Date.UTC(2026, 11, 16), timeoutMs: 50 });
  const p = HA.analyze(t, { recordCheck: check }).finding.recordCheck.results.find(x => x.key === 'ptr');
  assert.equal(p.recorded.state, 'pass');
  assert.match(p.recorded.technical, /recorded iprev=pass/);
  assert.equal(p.word, 'No name');
  assert.match(p.line.technical, /recorded iprev=pass at delivery, and this page does not say what changed/);
  clean(p.recorded); clean(p.line);

  const ok = await D.checkAll(R, dns(Object.assign({ 'PTR 90.113.0.203.in-addr.arpa': 'o1.sender.example.', 'A o1.sender.example': '203.0.113.90' }, BASE)), { now: Date.UTC(2026, 11, 16), timeoutMs: 50 });
  const q = HA.analyze(t, { recordCheck: ok }).finding.recordCheck.results.find(x => x.key === 'ptr');
  assert.equal(q.state, 'pass');
  assert.doesNotMatch(q.line.technical, /what changed/);
});
