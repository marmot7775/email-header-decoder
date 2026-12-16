'use strict';
// DKIM replay signs under the sender question, and SRS return paths
// decoded on the Message card. Neither moves the status or the blame.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const ARRIVAL = Date.UTC(2026, 11, 14, 9, 14, 0) / 1000;
const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
// A message from shop.example, DKIM pass at the receiver. o.t is the
// signature's age in seconds at arrival, o.h its h= list.
function msg(o) {
  const t = ARRIVAL - (o.age || 5);
  const h = o.h || 'from:from:to:to:cc:subject:subject:date:date:message-id';
  return [
    'Received: from mail.shop.example (mail.shop.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1; ' + DATE,
    'Authentication-Results: mx.receiver.example; dkim=' + (o.dkim || 'pass') + ' header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=b-1@shop.example; dmarc=pass (p=REJECT) header.from=shop.example',
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; t=' + t + '; h=' + h + '; bh=SyntheticBh=; b=SyntheticValue',
    'Return-Path: <' + (o.rp || 'b-1@shop.example') + '>',
    'From: Shop <orders@shop.example>',
    'To: pat@receiver.example',
    'Subject: Your order',
  ].concat(o.extra || []).concat(['Date: ' + DATE, 'Message-ID: <m1@shop.example>']).join('\n') + '\n';
}
const replay = (o) => HA.analyze(msg(o)).finding.flags.filter(x => x.replay);
const clean = (s) => {
  assert.ok(!/ {2}|—|–|undefined|null|NaN/.test(s.plain + s.technical), s.technical);
  assert.ok(!SIMPLE_BANNED.test(s.plain.replace(/\([^)]*\)/g, '')), 'plain uses a word Simple avoids: ' + s.plain);
};

test('replay: a fresh signature that covers the recipients and oversigns shows no sign', () => {
  assert.deepEqual(replay({}), []);
  assert.equal(HA.analyze(msg({})).finding.status, 'pass');
});

test('replay: a signature ten days old at arrival is a sign, past the retry period', () => {
  const r = replay({ age: 10 * 86400 });
  assert.equal(r.length, 1);
  assert.equal(r[0].state, 'caveat');
  assert.match(r[0].technical, /t= is 10 days before arrival, longer than mail servers keep retrying/);
  assert.match(r[0].plain, /may have taken a real message from shop\.example/);
  clean(r[0]);
  // The finding itself does not change
  assert.equal(HA.analyze(msg({ age: 10 * 86400 })).finding.status, 'pass');
});

test('replay: thirty hours is a sign in hours, with no retry clause; under a day is none', () => {
  const r = replay({ age: 30 * 3600 });
  assert.match(r[0].technical, /30 hours before arrival/);
  assert.doesNotMatch(r[0].technical, /retrying/);
  assert.deepEqual(replay({ age: 20 * 3600 }), []);
});

test('replay: To and Cc left out of h= is a sign', () => {
  const r = replay({ h: 'from:from:subject:date', extra: ['Cc: lee@receiver.example'] });
  assert.equal(r.length, 1);
  assert.match(r[0].technical, /h= does not cover To or Cc/);
  clean(r[0]);
});

test('replay: a second Subject the signature does not cover is a sign', () => {
  const r = replay({ h: 'from:from:to:to:subject:date:date', extra: ['Subject: Urgent: confirm your account'] });
  assert.equal(r.length, 1);
  assert.match(r[0].technical, /more Subject fields than h= lists/);
  clean(r[0]);
});

test('replay: a missing oversign alone is not a sign, and joins one that is', () => {
  assert.deepEqual(replay({ h: 'from:to:subject:date' }), []);
  const r = replay({ h: 'from:to:subject:date', age: 3 * 86400 });
  assert.match(r[0].technical, /From is not oversigned/);
});

test('replay: a signature that did not pass is not read for replay', () => {
  assert.equal(HA.analyze(msg({ dkim: 'fail', age: 10 * 86400 })).auth.replay.length, 0);
});

test('SRS: SRS0 and SRS1 decode to the original sender and the forwarders', () => {
  assert.deepEqual(HA.parse.srsOf('SRS0=HHH=TT=orig.example=alice@fwd.example'), { kind: 'SRS0', forwarder: 'fwd.example', domain: 'orig.example', local: 'alice', first: '' });
  assert.deepEqual(HA.parse.srsOf('SRS0+x1Yz=2K=Orig.Example=a=b@Fwd.Example'), { kind: 'SRS0', forwarder: 'fwd.example', domain: 'orig.example', local: 'a=b', first: '' });
  assert.deepEqual(HA.parse.srsOf('SRS1=HHH=first.example==HHH=TT=orig.example=alice@second.example'), { kind: 'SRS1', forwarder: 'second.example', domain: 'orig.example', local: 'alice', first: 'first.example' });
});

test('SRS: addresses that only look like it are left alone', () => {
  for (const a of ['srs0@shop.example', 'SRS0=HHH=TT=not a domain=alice@fwd.example', 'SRS0=x@fwd.example', 'b-1@shop.example', '', 'SRS1=HHH=first.example=HHH=TT=orig.example=alice@fwd.example']) {
    assert.equal(HA.parse.srsOf(a), null, a);
  }
});

test('SRS: the Message card notes the forward and why SPF named the forwarder, without making it a forward', () => {
  const R = HA.analyze(msg({ rp: 'SRS0=HHH=TT=orig.example=alice@fwd.example' }));
  assert.equal(R.message.returnPath.srs.forwarder, 'fwd.example');
  const n = R.message.notes.find(x => /Sender Rewriting Scheme/.test(x.technical));
  assert.ok(n);
  assert.equal(n.state, 'unknown');
  assert.match(n.technical, /SPF therefore checked fwd\.example, not orig\.example/);
  assert.match(n.plain, /passed on by fwd\.example/);
  clean(n);
  assert.notEqual(R.finding.status, 'forwarded');
});
