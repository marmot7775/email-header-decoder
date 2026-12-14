'use strict';
// The ARC part of the signature check (RFC 8617 5.2): every ARC-Seal and
// the newest ARC-Message-Signature, verified against keys made here. The
// sealer below is written apart from the code under test, every message is
// synthetic, and fetch is a stand-in.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { HA } = require('./load.js');
const K = HA.dkimkey;

const KEYS = { 'list.example': crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }), 'forward.example': crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }) };
const OTHER = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rec = (k) => 'v=DKIM1; k=rsa; p=' + k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const relax = (f) => { const i = f.indexOf(':'); return f.slice(0, i).trim().toLowerCase() + ':' + f.slice(i + 1).replace(/\r\n/g, '').replace(/[ \t]+/g, ' ').trim(); };
const bodyHash = (body) => crypto.createHash('sha256').update(Buffer.from(body.split('\r\n').map(l => l.replace(/[ \t]+/g, ' ').replace(/ $/, '')).join('\r\n').replace(/(\r\n)+$/, '') + '\r\n', 'latin1')).digest('base64');
const fold = (b64) => b64.slice(0, 64) + '\r\n ' + b64.slice(64);

// Adds one ARC set on top of fields (newest first), as a sealer does.
function seal(fields, body, i, d, aar, cv) {
  const key = KEYS[d];
  const h = ['from', 'to', 'subject', 'date'];
  const AAR = 'ARC-Authentication-Results: i=' + i + '; mx.' + d + '; ' + aar;
  const stub = 'ARC-Message-Signature: i=' + i + '; a=rsa-sha256; c=relaxed/relaxed; d=' + d + '; s=arc' + i + ';\r\n h=' + h.join(':') + '; bh=' + bodyHash(body) + ';\r\n b=';
  const picked = h.map(n => fields.slice().reverse().find(f => f.toLowerCase().startsWith(n + ':')));
  const AMS = stub + fold(crypto.sign('sha256', Buffer.from(picked.map(f => relax(f) + '\r\n').join('') + relax(stub), 'latin1'), key.privateKey).toString('base64'));
  // Earlier sets, oldest first, each as AAR, AMS, AS
  const sets = [];
  for (let j = 1; j < i; j++) for (const name of ['arc-authentication-results', 'arc-message-signature', 'arc-seal']) sets.push(fields.find(f => f.toLowerCase().startsWith(name + ': i=' + j + ';')));
  const asStub = 'ARC-Seal: i=' + i + '; a=rsa-sha256; t=1797239640; cv=' + cv + '; d=' + d + '; s=arc' + i + ';\r\n b=';
  const AS = asStub + fold(crypto.sign('sha256', Buffer.from(sets.concat([AAR, AMS]).map(f => relax(f) + '\r\n').join('') + relax(asStub), 'latin1'), key.privateKey).toString('base64'));
  return [AS, AMS, AAR].concat(fields);
}
const BASE = ['From: Author <a@author.example>', 'To: club@list.example', 'Subject: Hello', 'Date: Mon, 14 Dec 2026 09:14:00 +0000', 'Message-ID: <m1@author.example>'];
const BODY = 'Hello all.\r\n\r\nSee you there.\r\n';
// Two hops: the list seals what it saw, then a forwarder seals again.
function chain(o) {
  o = o || {};
  let f = seal(BASE, BODY, 1, 'list.example', 'spf=pass smtp.mailfrom=a@author.example; dkim=pass header.d=author.example; dmarc=pass header.from=author.example', 'none');
  f = ['Received: from mx.list.example (mx.list.example [198.51.100.7]) by mx.forward.example with ESMTPS id f1; Mon, 14 Dec 2026 09:14:20 +0000'].concat(f);
  if (o.hops !== 1) f = seal(f, BODY, 2, 'forward.example', 'spf=pass smtp.mailfrom=bounce@list.example; dmarc=fail header.from=author.example; arc=pass', 'pass');
  f = ['Received: from mx.forward.example (mx.forward.example [203.0.113.9]) by mx.receiver.example with ESMTPS id r1; Mon, 14 Dec 2026 09:14:40 +0000',
    'Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=fwd@forward.example; dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=author.example; arc=' + (o.recorded || 'pass') + ' (i=2)'].concat(f);
  return f.join('\r\n') + '\r\n\r\n' + (o.body === undefined ? BODY : o.body);
}
const TABLE = { 'arc1._domainkey.list.example': rec(KEYS['list.example']), 'arc2._domainkey.forward.example': rec(KEYS['forward.example']) };
function dns(table, seen) {
  return (url) => {
    const name = new URL(url).searchParams.get('name');
    if (seen) seen.push(name);
    const a = table[name];
    const json = a === undefined ? { Status: 3 } : a === 'servfail' ? { Status: 2 } : { Status: 0, Answer: [{ name, type: 16, data: '"' + a + '"' }] };
    return Promise.resolve({ ok: true, status: 200, json: async () => json });
  };
}
const OPTS = { source: 'file', subtle: crypto.webcrypto.subtle, now: Date.UTC(2026, 11, 14, 12), day: 'December 14, 2026' };
const check = (text, table, o, seen) => K.checkAll(text, dns(table || TABLE, seen), Object.assign({}, OPTS, o));
const arcOf = async (text, table, o) => { const c = await check(text, table, o); return { c, x: HA.analyze(text, { keyCheck: c }).finding.keyCheck.arc, f: HA.analyze(text, { keyCheck: c }).finding }; };
const outcomes = (c) => c.arc.sets.map(s => [s.i, s.seal.outcome, s.ams.outcome]);

test('a two set chain verifies: both seals and both message signatures', async () => {
  const seen = [];
  const c = await check(chain(), TABLE, {}, seen);
  assert.deepEqual(outcomes(c), [[1, 'pass', 'pass'], [2, 'pass', 'pass']]);
  assert.deepEqual(seen.sort(), ['arc1._domainkey.list.example', 'arc2._domainkey.forward.example'], 'one lookup per key name');
  const { x } = await arcOf(chain());
  assert.deepEqual([x.kind, x.state, x.word], ['intact', 'pass', 'Checks out']);
  assert.match(x.line.technical, /All two ARC-Seals and the ARC-Message-Signature of the newest set \(i=2\) verify against the keys published by list\.example and forward\.example \(RFC 8617 5\.2\)\. That shows which sealers wrote the chain\. Whether a sealer's record is believed is the receiver's choice\./);
  assert.match(x.line.plain, /The forwarding record checks out.*not whether a mail system trusts them/);
  assert.match(x.recorded.technical, /recorded arc=pass at delivery/);
  assert.equal(x.facts.length, 2);
});

test('a one set chain verifies, and the wording counts one seal', async () => {
  const { c, x } = await arcOf(chain({ hops: 1 }));
  assert.deepEqual(outcomes(c), [[1, 'pass', 'pass']]);
  assert.match(x.line.technical, /^The ARC-Seal and the ARC-Message-Signature of the newest set \(i=1\) verify/);
});

test('a body changed after the last sealer breaks the newest message signature, not the seals', async () => {
  const { c, x } = await arcOf(chain({ body: BODY + 'A footer.\r\n', recorded: 'fail' }));
  assert.deepEqual(outcomes(c), [[1, 'pass', 'body-mismatch'], [2, 'pass', 'body-mismatch']]);
  assert.deepEqual([x.kind, x.state], ['broken', 'fail']);
  assert.match(x.line.technical, /ARC-Message-Signature i=2 \(d=forward\.example s=arc2\) does not verify today\. The body hash differs from bh=/);
});

test('an ARC-Authentication-Results edited after sealing breaks that seal and every later one', async () => {
  const text = chain({ recorded: 'fail' }).replace('ARC-Authentication-Results: i=1; mx.list.example; spf=pass', 'ARC-Authentication-Results: i=1; mx.list.example; spf=fail');
  const { c, x } = await arcOf(text);
  assert.deepEqual(outcomes(c), [[1, 'header-changed', 'pass'], [2, 'header-changed', 'pass']]);
  assert.deepEqual([x.kind, x.state, x.word], ['broken', 'fail', 'Doesn\'t check out']);
  assert.match(x.line.technical, /ARC-Seal i=1 \(d=list\.example s=arc1\) does not verify today\. The data it covers, the ARC sets up to i=1, is not what list\.example sealed/);
  assert.match(x.line.plain, /The part signed by list\.example no longer matches/);
});

test('an older message signature that no longer verifies is a note, not a failure', async () => {
  // The forwarder retags the subject before sealing: set 1's message signature breaks, the chain holds
  let f = seal(BASE, BODY, 1, 'list.example', 'dmarc=pass header.from=author.example', 'none').map(x => x.startsWith('Subject:') ? 'Subject: [club] Hello' : x);
  f = seal(f, BODY, 2, 'forward.example', 'dmarc=fail header.from=author.example; arc=pass', 'pass');
  const text = ['Received: from mx.forward.example (mx.forward.example [203.0.113.9]) by mx.receiver.example with ESMTPS id r1; Mon, 14 Dec 2026 09:14:40 +0000', 'Authentication-Results: mx.receiver.example; dmarc=fail header.from=author.example; arc=pass (i=2)'].concat(f).join('\r\n') + '\r\n\r\n' + BODY;
  const { c, x } = await arcOf(text);
  assert.deepEqual(outcomes(c), [[1, 'pass', 'header-changed'], [2, 'pass', 'pass']]);
  assert.equal(x.kind, 'intact');
  assert.match(x.notes[0].technical, /ARC-Message-Signature i=1 \(d=list\.example s=arc1\) no longer verifies\. RFC 8617 5\.2 requires only the newest/);
});

test('a recorded pass that fails today is unknown, and pasted text is could not confirm', async () => {
  const broken = chain().replace('ARC-Authentication-Results: i=1; mx.list.example; spf=pass', 'ARC-Authentication-Results: i=1; mx.list.example; spf=fail');
  let x = (await arcOf(broken)).x;
  assert.deepEqual([x.kind, x.state, x.word], ['passed-then', 'unknown', 'Doesn\'t check out today']);
  x = (await arcOf(broken, TABLE, { source: 'paste' })).x;
  assert.deepEqual([x.kind, x.state, x.word], ['pasted', 'unknown', 'Could not confirm']);
});

test('a sealer key that is gone, a wrong key, and no answer', async () => {
  let r = await arcOf(chain(), { 'arc2._domainkey.forward.example': TABLE['arc2._domainkey.forward.example'] }, { source: 'paste' });
  assert.deepEqual([r.x.kind, r.x.word], ['key', 'Key missing']);
  assert.match(r.x.line.technical, /ARC-Seal i=1 \(d=list\.example s=arc1\) cannot be verified today: no key in DNS at arc1\._domainkey\.list\.example/);
  r = await arcOf(chain({ recorded: 'fail' }), Object.assign({}, TABLE, { 'arc1._domainkey.list.example': rec(OTHER) }));
  assert.deepEqual([r.c.arc.sets[0].seal.outcome, r.x.kind], ['key-mismatch', 'broken']);
  r = await arcOf(chain(), Object.assign({}, TABLE, { 'arc1._domainkey.list.example': 'servfail' }));
  assert.equal(r.x.kind, 'no-answer');
});

test('headers alone: the seals verify and the body is reported as not compared', async () => {
  const text = chain().split('\r\n\r\n')[0] + '\r\n';
  const { c, x } = await arcOf(text, TABLE, { source: 'paste' });
  assert.deepEqual(outcomes(c), [[1, 'pass', 'no-body'], [2, 'pass', 'no-body']]);
  assert.deepEqual([x.kind, x.state], ['intact-headers', 'caveat']);
});

test('a chain with a part missing is not verified, and a message with no ARC has no ARC result', async () => {
  const text = chain().replace(/ARC-Seal: i=1;[^\n]*\n [^\n]*\n [^\n]*\n/, '');
  const c = await check(text);
  assert.deepEqual(c.arc, { sets: [], complete: false });
  assert.equal(HA.analyze(text, { keyCheck: c }).finding.keyCheck.arc.kind, 'incomplete');
  const plain = BASE.join('\r\n') + '\r\n\r\n' + BODY;
  assert.equal((await check(plain)).arc, null);
});

test('a verified chain changes the limit to what a seal proves, and never the blame', async () => {
  const text = chain();
  const before = HA.analyze(text).finding;
  const { f } = await arcOf(text);
  assert.equal(f.status, before.status);
  assert.equal(f.headline.technical, before.headline.technical);
  if (before.limits.some(l => /ARC seals are not verified here/.test(l.technical))) {
    assert.ok(f.limits.some(l => /The ARC seals verify today.*A seal proves who wrote a record, not that the record is true/.test(l.technical)));
    assert.ok(!f.limits.some(l => /ARC seals are not verified here/.test(l.technical)));
  }
});

test('a sealer who forges a whole chain still verifies: the result says who sealed, not that it is true', async () => {
  // list.example seals a record claiming dmarc=pass for a domain it does not own
  const f = seal(['From: Bank <alerts@bank.example>', 'To: pat@receiver.example', 'Subject: Hello', 'Date: Mon, 14 Dec 2026 09:14:00 +0000'], BODY, 1, 'list.example', 'dmarc=pass header.from=bank.example', 'none');
  const text = ['Received: from mx.list.example (mx.list.example [198.51.100.7]) by mx.receiver.example with ESMTPS id r1; Mon, 14 Dec 2026 09:14:40 +0000', 'Authentication-Results: mx.receiver.example; dmarc=fail (p=REJECT sp=REJECT dis=REJECT) header.from=bank.example; arc=none'].concat(f).join('\r\n') + '\r\n\r\n' + BODY;
  const before = HA.analyze(text).finding;
  const { x, f: after } = await arcOf(text);
  assert.ok(['intact', 'intact-now'].includes(x.kind));
  assert.equal(after.status, before.status, 'a seal that verifies does not turn a failure into a forward');
  assert.equal(after.status, 'fail');
});
