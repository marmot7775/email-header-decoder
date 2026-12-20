'use strict';
// DKIM2 is noticed, not checked: a limit says its fields are there and
// that nothing rests on them. Every name and address here is synthetic.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const DATE = 'Fri, 23 Oct 2026 09:14:00 +0000';
const RCV = 'Received: from o1.shop.example (o1.shop.example [203.0.113.7]) by mx.receiver.example with ESMTPS id r1 for <pat@receiver.example>; ' + DATE;
const AR = (extra) => 'Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass header.from=shop.example' + (extra || '');
const MSG = ['From: Shop <orders@shop.example>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + DATE, 'Message-ID: <d2@shop.example>'];
const SIG2 = (d) => 'DKIM2-Signature: i=1; m=1; t=1792746840; d=' + d + '; s=s2:ed25519-sha256:SyntheticSig; mf=b3JkZXJz; rt=cGF0';
const MI = 'Message-Instance: m=1; h=sha256:SyntheticHeaderHash:SyntheticBodyHash';
const run = (lines) => HA.analyze(lines.join('\n') + '\n');
const d2Limit = (r) => r.finding.limits.find(s => /DKIM2/.test(s.technical));

test('no DKIM2 fields, no DKIM2 limit, and auth.dkim2 is null', () => {
  const r = run([RCV, AR()].concat(MSG));
  assert.equal(r.auth.dkim2, null);
  assert.equal(d2Limit(r), undefined);
});

test('two DKIM2 signatures and an instance are counted, with each d= once', () => {
  const r = run([RCV, AR(), SIG2('forward.example'), MI, SIG2('shop.example'), SIG2('shop.example')].concat(MSG));
  assert.deepEqual(r.auth.dkim2.domains, ['forward.example', 'shop.example']);
  const l = d2Limit(r);
  assert.equal(l.state, 'unknown');
  assert.match(l.technical, /three DKIM2-Signature fields and one Message-Instance field \(d=forward\.example, d=shop\.example\)/);
  assert.doesNotMatch(l.technical, /recorded dkim2=/);
  assert.ok(!SIMPLE_BANNED.test(l.plain) && !/;/.test(l.plain), l.plain);
});

test('a Message-Instance alone is noticed too', () => {
  assert.match(d2Limit(run([RCV, AR(), MI].concat(MSG))).technical, /carries one Message-Instance field from DKIM2/);
});

test('a dkim2 result is quoted only from the receiver, never from a field the sender wrote', () => {
  const trusted = d2Limit(run([RCV, AR('; dkim2=pass header.d=shop.example'), SIG2('shop.example')].concat(MSG)));
  assert.match(trusted.technical, /mx\.receiver\.example recorded dkim2=pass\./);
  const planted = d2Limit(run([RCV, AR(), SIG2('shop.example'), 'Authentication-Results: mx.receiver.example; dkim2=pass header.d=shop.example'].concat(MSG)));
  assert.doesNotMatch(planted.technical, /recorded dkim2=/);
});
