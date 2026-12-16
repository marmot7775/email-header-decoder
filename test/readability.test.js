// Step 16: readability of the finding, from running the samples on the page.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { HA, fixture } = require('./load.js');

const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
const page = fs.readFileSync(path.join(__dirname, '..', 'ui', 'page.html'), 'utf8');
const body = (name) => app.slice(app.indexOf('function ' + name + '('), app.indexOf('\n  }\n', app.indexOf('function ' + name + '(')));

test('spam question: a quarantine the receiver quoted under the DMARC setting answers yes', () => {
  const f = HA.analyze(fixture('esp-unaligned.txt')).finding;
  assert.match(f.consequence.plain, /Gmail sent this message to spam/);
  assert.equal(f.signals.spam.state, 'fail');
  assert.equal(f.signals.spam.answer.plain, 'Yes. Gmail put this message in spam because of the sender\'s DMARC setting.');
  assert.match(f.signals.spam.answer.technical, /dis=QUARANTINE/);
  // The limit that says Gmail records no spam decision no longer stands.
  assert.ok(!f.limits.some(l => /Gmail/.test(l.plain)), 'no Gmail spam limit');
});

test('spam question: Gmail with dis=NONE still cannot say, and the limit stays', () => {
  const f = HA.analyze(fixture('gmail-show-original.txt')).finding;
  assert.equal(f.signals.spam.state, 'unknown');
  assert.match(f.signals.spam.answer.plain, /^These headers can't say/);
  assert.ok(f.limits.some(l => /Gmail/.test(l.plain)));
});

test('spam question: Microsoft action=quarantine answers yes beside its filter results', () => {
  const S = require('../scripts/sentences.js');
  const text = S.CASES.find(c => c[0] === 'Microsoft action quarantine')[1];
  const f = HA.analyze(text).finding;
  assert.equal(f.signals.spam.state, 'fail');
  assert.match(f.signals.spam.answer.plain, /^Yes\. Microsoft put this message in junk or quarantine/);
});

test('repetition: the DMARC status item and a second spam rating stay in Technical details only', () => {
  const f = HA.analyze(fixture('forwarded.txt')).finding;
  assert.ok(f.signals.sender.items.length && f.signals.sender.items.every(i => i.technicalOnly), 'the headline already says DMARC failed');
  const spam = f.signals.spam.items;
  assert.ok(spam.find(i => /SCL 5/.test(i.technical)).technicalOnly, 'SCL 5 repeats SFV:SPM');
  assert.ok(!spam.find(i => /SFV SPM/.test(i.technical)).technicalOnly);
  const bulk = HA.analyze(fixture('m365-filter-codes.txt')).finding.signals.spam.items;
  assert.ok(bulk.find(i => /SRV BULK/.test(i.technical)).technicalOnly, 'SRV:BULK repeats CAT:BULK');
  assert.ok(!bulk.find(i => /CAT BULK/.test(i.technical)).technicalOnly);
  // The plain list and the report skip them; Technical details lists every item.
  assert.match(body('signalsHtml'), /plainItems\(x\)\.map/);
  assert.match(body('reportText'), /plainItems\(x\)\.forEach/);
  assert.match(body('renderFinding'), /says\(\[f\.signals\.sender\.answer\]\.concat\(f\.signals\.sender\.items/);
});

test('order: why, the DMARC setting, and from here on come before the checks', () => {
  for (const [fn, a, b] of [['renderFinding', '<h3>Why</h3>', '<h3>The checks</h3>'], ['reportText', "'Why: '", "'The checks:'"]]) {
    const s = body(fn);
    assert.ok(s.indexOf(a) > 0 && s.indexOf(a) < s.indexOf(b), fn + ': Why before the checks');
    assert.ok(s.indexOf('What this means from here on') < s.indexOf(b), fn + ': from here on before the checks');
  }
});

test('samples: one line about both lookups, no empty sections', () => {
  assert.equal(HA.finding.SAMPLE_UI.checks, 'The signature check and the DNS settings lookup run on your own messages, not on the samples.');
  assert.ok(!/runs on your own messages/.test(JSON.stringify(HA.finding.KEY_UI) + JSON.stringify(HA.finding.REC_UI)));
});

test('the forward sample is named for what it shows, and the trust rule holds', () => {
  assert.match(page, /data-sample="forwarded">Unproven forward<\/button>/);
  assert.ok(!/Broken by a forward/.test(page));
  const f = HA.analyze(fixture('forwarded.txt')).finding;
  assert.equal(f.status, 'fail', 'the receiver did not vouch, so the forward is not blamed');
  assert.ok(f.fixes.some(x => /forward/.test(x.plain)));
});

test('phone tiles: a domain breaks after a dot, and the hint links to the guide', () => {
  const breakable = eval(/const breakable = (.*);\n/.exec(app)[1].replace(/esc\(x\)/, 'String(x)'));
  assert.equal(breakable('signed by mailer.example'), 'signed by mailer.<wbr>example');
  assert.match(body('tileHtml'), /'<span class="td">' \+ breakable\(t\.d\)/);
  assert.match(page, /<p class="hint"><a href="#h-how">How to copy the headers from your mail program<\/a><\/p>/);
  assert.match(page, /<h2 id="h-how">How to copy the headers<\/h2>/);
});
