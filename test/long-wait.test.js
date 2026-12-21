'use strict';
// The delay line in the finding: the longest wait on the way in, when it
// reaches an hour, and nothing when the stamps cannot support it. Every
// name and address here is synthetic.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const AR = 'Authentication-Results: mx.receiver.example; dkim=pass header.d=shop.example header.s=s1; dmarc=pass header.from=shop.example';
const SIG = 'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; h=from:to:subject:date; bh=SyntheticBh=; b=SyntheticValue';
const MSG = ['From: Shop <orders@shop.example>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: Fri, 23 Oct 2026 06:00:00 +0000', 'Message-ID: <wait@shop.example>'];
// Newest first, as a message carries them.
const run = (received) => HA.analyze([].concat(received, AR, SIG, MSG).join('\n') + '\n').finding;
const inbound = (from, at) => 'Received: from ' + from + ' (' + from + ' [203.0.113.7]) by mx.receiver.example with ESMTPS id r1 for <pat@receiver.example>; ' + at;
const internal = (at) => 'Received: from mx.receiver.example (mx.receiver.example [10.1.0.2]) by store.receiver.example with LMTP id r2; ' + at;
const sender = (at) => 'Received: from app1.shop.example (app1.shop.example [10.0.0.5]) by o1.shop.example with ESMTP id q1; ' + at;

test('a wait of an hour or more where the receiver took the message over is named, with both servers', () => {
  const f = run([inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 06:02:00 +0000')]);
  assert.ok(f.wait, 'no delay line');
  assert.equal(f.wait.state, 'caveat');
  assert.match(f.wait.plain, /three hours 12 minutes at o1\.shop\.example before mx\.receiver\.example took it/);
  assert.match(f.wait.technical, /3h 12m/);
  assert.match(f.wait.technical, /written on the sender's side/);
  assert.ok(!SIMPLE_BANNED.test(f.wait.plain), f.wait.plain);
  assert.ok(!/;/.test(f.wait.plain));
});

test('a wait inside the receiver is named without the sender side note', () => {
  const f = run([internal('Fri, 23 Oct 2026 11:00:00 +0000'), inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 09:13:00 +0000')]);
  assert.ok(f.wait, 'no delay line');
  assert.match(f.wait.plain, /at mx\.receiver\.example before store\.receiver\.example took it/);
  assert.doesNotMatch(f.wait.technical, /sender's side/);
});

test('under an hour says nothing', () => {
  assert.equal(run([inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 08:20:00 +0000')]).wait, null);
});

test('a wait between two stamps the sender wrote says nothing, since the sender could write any time', () => {
  const f = run([inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 09:13:00 +0000'),
    'Received: from laptop.shop.example (laptop.shop.example [10.0.0.9]) by app1.shop.example with ESMTP id q0; Fri, 23 Oct 2026 01:00:00 +0000']);
  assert.equal(f.wait, null);
});

test('a clock that disagrees anywhere on the path says nothing', () => {
  const f = run([internal('Fri, 23 Oct 2026 09:10:00 +0000'), inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 06:02:00 +0000')]);
  assert.equal(f.wait, null);
});

test('a stamp with no usable time zone at either end says nothing', () => {
  assert.equal(run([inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 -0000'), sender('Fri, 23 Oct 2026 06:02:00 +0000')]).wait, null);
  assert.equal(run([inbound('o1.shop.example', 'Fri, 23 Oct 2026 09:14:00 +0000'), sender('Fri, 23 Oct 2026 06:02:00 -0000')]).wait, null);
});
