'use strict';
// A returned message (src/bounce.js): the refusals in a delivery status
// notification or in pasted notice text, what each means, who fixes it,
// and what to do. Fixtures are synthetic.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HA, fixture } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const B = HA.bounce;
const read = (name) => HA.analyze(fixture(name));
const decodeSample = (r) => B.decode(Object.assign(B.parseReply(r.eg), { provider: B.providerOf(r.eg, '') }));

test('every rule decodes its own sample reply, so none sits unreachable behind another', () => {
  assert.ok(B.RULES.length > 50);
  const ids = new Set();
  for (const r of B.RULES) {
    assert.ok(!ids.has(r.id), 'two rules share the id ' + r.id);
    ids.add(r.id);
    assert.ok(B.parseReply(r.eg), r.id + ': its sample does not parse as a reply');
    assert.equal(decodeSample(r).rule, r.id, r.id + ' is caught by another rule first');
    assert.ok(B.FAMILY[r.family], r.id + ' names an unknown family');
    assert.ok(B.SOURCES[r.source], r.id + ' names an unknown source');
  }
});

test('wording: every plain sentence a rule can show avoids the words Simple avoids', () => {
  for (const v of Object.values(B.UI)) assert.ok(!SIMPLE_BANNED.test(v) && !/verdict/i.test(v), 'label: ' + v);
  for (const r of B.RULES) {
    const x = decodeSample(r);
    for (const s of [x.says, x.kind, x.who].concat(x.steps).filter(Boolean)) {
      assert.ok(s.plain && !/ {2}|—|–|undefined|null|NaN|\{R\}/.test(s.plain), r.id + ': ' + s.plain);
      assert.ok(!SIMPLE_BANNED.test(s.plain.replace(/\([^)]*\)/g, '')), r.id + ' uses a word Simple avoids: ' + s.plain);
      assert.ok(s.technical && !/\{R\}|undefined/.test(s.technical), r.id + ': ' + s.technical);
      for (const v of [s.plain, s.technical]) assert.ok(!/[–—]|\s-+\s/.test(v) && !/verdict/i.test(v), r.id + ' breaks the copy rules: ' + v);
    }
  }
});

test('a Gmail DMARC refusal in an RFC 3464 notice: one item, the recipient, and the From domain of the returned copy', () => {
  const R = read('bounce-gmail-dmarc.txt');
  assert.ok(R.flags.includes('bounce'));
  const b = R.bounce;
  assert.equal(b.headersOf, 'notice');
  assert.equal(b.items.length, 1);
  const x = b.items[0];
  assert.equal(x.rule, 'g-dmarc');
  assert.equal(x.family, 'auth');
  assert.equal(x.code, '550');
  assert.equal(x.enh, '5.7.26');
  assert.equal(x.state, 'fail');
  assert.deepEqual(x.recipients, ['pat@receiver.example']);
  // The three continuation lines read as one reply
  assert.match(x.text, /this was a legitimate mail/);
  assert.doesNotMatch(x.text, /550-5\.7\.26/);
  assert.equal(b.next.domain, 'shop.example');
  assert.match(b.scope.technical, /notification's own/);
});

test('a Microsoft notice: the readable text and the status part report one refusal, read once', () => {
  const b = read('bounce-exchange-ndr.txt').bounce;
  assert.equal(b.items.length, 1);
  assert.equal(b.items[0].rule, 'm-no-recipient');
  assert.equal(b.items[0].family, 'address');
  assert.deepEqual(b.items[0].recipients, ['sam@partner.example']);
  // An address problem sends nobody to audit a domain
  assert.equal(b.next, null);
});

test('a reply pasted on its own, with no headers, is still read', () => {
  const R = read('bounce-pasted-reply.txt');
  assert.equal(R.input.blockFound, false);
  assert.equal(R.finding, null);
  assert.equal(R.bounce.headersOf, 'none');
  assert.equal(R.bounce.items[0].rule, 'g-full');
  assert.equal(R.bounce.scope, null);
});

test('a delay notice is a warning, not a failure', () => {
  const x = read('bounce-delayed.txt').bounce.items[0];
  assert.equal(x.delayed, true);
  assert.equal(x.temp, true);
  assert.equal(x.state, 'caveat');
  assert.match(x.kind.technical, /Action: delayed/);
  assert.deepEqual(x.recipients, ['kim@slow.example']);
});

test('a message that only mentions a code in its body is not a returned message', () => {
  const R = read('bounce-not-a-notice.txt');
  assert.equal(R.bounce, null);
  assert.ok(!R.flags.includes('bounce'));
});

test('no ordinary fixture reads as a returned message', () => {
  for (const f of fs.readdirSync(path.join(__dirname, 'fixtures'))) {
    if (f.startsWith('bounce-')) continue;
    assert.equal(read(f).bounce, null, f + ' was read as a returned message');
  }
});

test('a reply no rule covers is shown as written, with no meaning attached', () => {
  const x = B.decode({ code: '550', enh: '5.9.77', text: 'Rejected by policy XQ-17' });
  assert.equal(x.known, false);
  assert.equal(x.state, 'unknown');
  assert.equal(x.who, null);
  assert.deepEqual(x.steps, []);
  assert.match(x.registry.technical, /no entry for X\.9\.77/);
});

test('the copy report carries the bounce reading, and hides addresses on request', () => {
  const b = read('bounce-gmail-dmarc.txt').bounce;
  const L = B.lines(b).join('\n');
  assert.match(L, /^Why the message came back: /);
  assert.match(L, /pat@receiver\.example/);
  assert.match(HA.parse.hideAddresses(L), /@receiver\.example/);
  assert.doesNotMatch(HA.parse.hideAddresses(L), /pat@receiver\.example/);
});

test('page: the bounce card is drawn from the result, and the domain links never for a sample', () => {
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  const page = fs.readFileSync(path.join(__dirname, '..', 'ui', 'page.html'), 'utf8');
  assert.match(page, /id="bounce"/);
  assert.match(page, /data-sample="bounce"/);
  assert.match(app, /if \(b\.next && !sample\)/);
  // The usage note still holds its four fields and nothing from the notice
  assert.doesNotMatch(app, /send\(\{[^}]*bounce/);
});
