'use strict';
// No sideways scroll at 375px (CLAUDE.md). The trust line in the Path card
// shows the origin address and the name the sender gave. A full IPv6
// address is 39 characters with no space, and in a grid cell that cannot
// shrink it pushed the page 8px wider than a phone (found 2026-12-02 with a
// Gmail hop from an IPv6 address). The rule is pinned here; the browser
// check at 375px is the proof.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const page = fs.readFileSync(path.join(__dirname, '..', 'ui', 'page.html'), 'utf8');
const rule = (selector) => {
  const at = page.indexOf('\n' + selector + ' {');
  assert.ok(at >= 0, selector + ' rule not found');
  return page.slice(at, page.indexOf('}', at));
};

test('the trust line wraps a long address or host name instead of widening the page', () => {
  const tt = rule('li.trust .tt');
  assert.match(tt, /min-width:\s*0/);
  assert.match(tt, /overflow-wrap:\s*anywhere/);
});

test('a hop row wraps a long host name', () => {
  const route = rule('.hop .route');
  assert.match(route, /min-width:\s*0/);
  assert.match(route, /overflow-wrap:\s*anywhere/);
});
