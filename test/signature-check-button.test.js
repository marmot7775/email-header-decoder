'use strict';
// The signature check button while a lookup is in flight. runKeyCheck is cut
// from ui/app.js and run with stand-ins for the page, so the test follows
// what the page really does.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const src = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
const m = /function runKeyCheck\(\) \{[\s\S]*?\n  \}\n/.exec(src);
assert.ok(m, 'runKeyCheck() not found');
const m2 = /function runRecordCheck\(\) \{[\s\S]*?\n  \}\n/.exec(src);
assert.ok(m2, 'runRecordCheck() not found');

// Returns the page's state and a way to finish the lookup.
function page(rec) {
  const box = { value: 'first message' };
  const s = { drawn: [], analyzed: [], finish: null };
  const $ = (id) => id === 'headers' ? box : null;
  const HA = {
    dkimkey: { checkAll: () => new Promise((resolve) => { s.finish = resolve; }) },
    dnsrecords: { checkAll: () => new Promise((resolve) => { s.finish = resolve; }) },
    analyze: (text) => { s.analyzed.push(text); return { finding: { keyCheck: null } }; },
  };
  let R = { finding: {} }, keyBusy = false, lastCheck = null, recBusy = false, lastRec = null;
  const analyzeNow = (text) => HA.analyze(text);
  const sample = '', fileOf = null;
  const renderFinding = () => s.drawn.push(keyBusy || recBusy ? 'busy' : 'ready');
  const renderAll = () => s.drawn.push(keyBusy || recBusy ? 'busy' : 'ready');
  const announce = () => {}, fetch = () => {};
  void $; void HA; void sample; void fileOf; void renderFinding; void renderAll; void announce; void fetch; void lastCheck; void lastRec; void analyzeNow;
  // eval is intended: it runs a function cut from this repository's own app.js
  eval((rec ? m2[0] : m[0]) + 's.run = ' + (rec ? 'runRecordCheck' : 'runKeyCheck') + ';' + ' s.read = (text) => { box.value = text; R = { finding: {} }; renderAll(); }; s.type = (text) => { box.value = text; };');
  return s;
}
const settle = () => new Promise((resolve) => setImmediate(resolve));

test('the button is drawn ready again when the lookup ends for the text still in the box', async () => {
  const p = page();
  p.run();
  assert.deepEqual(p.drawn, ['busy']);
  p.finish({ results: [] });
  await settle();
  assert.equal(p.drawn[p.drawn.length - 1], 'ready');
  assert.deepEqual(p.analyzed, ['first message']);
});

test('a new read while the lookup is in flight does not leave the button saying Checking', async () => {
  const p = page();
  p.run();
  p.read('second message'); // drawn while busy: the button shows Checking, disabled
  assert.equal(p.drawn[p.drawn.length - 1], 'busy');
  p.finish({ results: [] });
  await settle();
  // The old result is not applied to the new text, and the button is usable again
  assert.deepEqual(p.analyzed, []);
  assert.equal(p.drawn[p.drawn.length - 1], 'ready');
});

test('typing in the box while the lookup is in flight does not leave the button saying Checking', async () => {
  const p = page();
  p.run();
  p.type('first message, edited');
  p.finish({ results: [] });
  await settle();
  assert.deepEqual(p.analyzed, []);
  assert.equal(p.drawn[p.drawn.length - 1], 'ready');
});

test('the record check button follows the same rules while its lookup is in flight', async () => {
  let p = page(true);
  p.run();
  assert.deepEqual(p.drawn, ['busy']);
  p.finish({ dmarc: null, spf: null });
  await settle();
  assert.equal(p.drawn[p.drawn.length - 1], 'ready');
  assert.deepEqual(p.analyzed, ['first message']);
  p = page(true);
  p.run();
  p.read('second message');
  p.finish({ dmarc: null, spf: null });
  await settle();
  assert.deepEqual(p.analyzed, []);
  assert.equal(p.drawn[p.drawn.length - 1], 'ready');
});
