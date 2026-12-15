'use strict';
// From domains that imitate a Latin one with Cyrillic, Greek, or Armenian
// letters (IDN homographs). Unlike mathematical bold, these can be
// registered, so DMARC can pass for them.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const L = HA.psl;

const msg = (dom) => [
  'Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; Mon, 14 Dec 2026 09:00:00 -0800',
  'Authentication-Results: mx.receiver.example; dkim=pass header.d=' + dom + ' header.s=s1; spf=pass smtp.mailfrom=orders@' + dom + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=' + dom,
  'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=' + dom + '; s=s1; h=from:to:subject:date; bh=SyntheticBh=; b=SyntheticB',
  'From: Support <support@' + dom + '>',
  'To: pat@receiver.example',
  'Subject: Synthetic case',
  'Date: Mon, 14 Dec 2026 08:59:59 -0800',
  'Message-ID: <case@' + dom + '>',
  '',
].join('\r\n');

test('unicode: an A-label decodes to the letters a client shows', () => {
  assert.equal(L.unicode('xn--pypal-4ve.com'), 'pаypal.com');
  assert.equal(L.unicode('xn--80ak6aa92e.com'), 'аррӏе.com');
  assert.equal(L.unicode('xn--mnchen-3ya.de'), 'münchen.de');
  assert.equal(L.unicode('xn--wgv71a.jp'), '日本.jp');
  assert.equal(L.unicode('shop.example'), 'shop.example');
  // A label that does not decode is left as written.
  assert.equal(L.unicode('xn--aé.com'), 'xn--aé.com');
  assert.equal(L.unicode('xn--zzzzzzzzzzzzzzzzzz.com'), 'xn--zzzzzzzzzzzzzzzzzz.com');
  // Decoding and encoding agree.
  for (const u of ['pаypal.com', 'gοοgle.com', 'правительство.рф']) assert.equal(L.unicode(L.ascii(u)), u);
});

test('homograph: Latin mixed with Cyrillic or Greek reads as the Latin name', () => {
  assert.deepEqual(L.homograph('xn--pypal-4ve.com'), { shown: 'pаypal.com', reads: 'paypal.com', scripts: ['Cyrillic', 'Latin'], whole: false });
  assert.equal(L.homograph('microsοft.com').reads, 'microsoft.com');
  assert.equal(L.homograph('mail.gοοgle.com').reads, 'mail.google.com');
});

test('homograph: a whole Cyrillic label of Latin twins under a Latin top level label', () => {
  const h = L.homograph('xn--80ak6aa92e.com');
  assert.equal(h.reads, 'apple.com');
  assert.equal(h.whole, true);
  assert.deepEqual(h.scripts, ['Cyrillic']);
});

test('homograph: ordinary international domains are left alone', () => {
  for (const d of ['paypal.com', 'paypa1.com', 'münchen.de', 'xn--mnchen-3ya.de', 'bücher.com', '日本.jp',
    'правительство.рф', 'сосо.рф', 'пример.com']) assert.equal(L.homograph(d), null, d);
});

test('homograph: mixed alphabets with no Latin twin are a caveat with no reading', () => {
  const h = L.homograph('shжpp.example');
  assert.equal(h.reads, '');
  const r = HA.analyze(msg('xn--shpp-14d.example'));
  const f = r.finding.flags.find(x => x.homograph);
  assert.equal(f.state, 'caveat');
  assert.doesNotMatch(r.finding.fixes.map(x => x.plain).join(' '), /scam/);
});

for (const dom of ['xn--pypal-4ve.com', 'pаypal.com']) {
  test('finding: DMARC passes for ' + dom + ' and the page says it is not paypal.com', () => {
    const r = HA.analyze(msg(dom));
    const fi = r.finding;
    assert.equal(fi.status, 'pass');
    const f = fi.flags.find(x => x.homograph);
    assert.equal(f.state, 'fail');
    assert.match(f.technical, /IDN homograph/);
    assert.match(f.technical, /letters that read as paypal\.com/);
    assert.match(f.plain, /Latin and Cyrillic letters made to look like paypal\.com/);
    if (dom.startsWith('xn--')) assert.match(f.technical, /shown as pаypal\.com/);
    assert.equal(fi.signals.sender.state, 'fail');
    assert.equal(fi.fixes.length, 1);
    assert.match(fi.fixes[0].plain, /^Treat this as a scam/);
    assert.equal(fi.delivery, null);
    assert.equal(fi.next, null);
  });
}

test('finding: an ordinary international From domain raises no flag', () => {
  const r = HA.analyze(msg('xn--mnchen-3ya.de'));
  assert.equal(r.finding.flags.filter(x => x.homograph).length, 0);
  assert.equal(r.finding.signals.sender.state, 'pass');
});

test('finding: mathematical bold keeps its own forged flag, not a second one', () => {
  const r = HA.analyze(msg('𝐩aypal.com'));
  assert.ok(r.finding.flags.some(x => x.lookalike));
  assert.ok(!r.finding.flags.some(x => x.homograph));
});
