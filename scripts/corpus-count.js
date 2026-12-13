// corpus-count.js: over a folder of .eml files or an mbox, count the header
// field names no finding, card or note reads, and how many hops messages
// take. Real mail is never committed; this prints counts only.
//
//   node scripts/corpus-count.js <mbox file | folder of .eml> [label]
//
// A field is "read" when its index appears in the src of anything
// analyze() returns. Field names are counted once per message.
'use strict';
const fs = require('fs');
const path = require('path');
const { HA } = require('../test/load.js');

function messages(target) {
  if (fs.statSync(target).isDirectory()) {
    return fs.readdirSync(target).filter(f => f.endsWith('.eml'))
      .map(f => () => fs.readFileSync(path.join(target, f), 'utf8'));
  }
  // public-inbox mboxrd: each message starts with "From mboxrd@z ...".
  const parts = fs.readFileSync(target, 'utf8').split(/^From mboxrd@z [^\n]*\n/m).slice(1);
  return parts.map(p => () => p);
}

function headerBlock(text) {
  const cut = text.search(/\r?\n\r?\n/);
  return cut === -1 ? text : text.slice(0, cut + 1);
}

function srcIndexes(node, out, seen) {
  if (!node || typeof node !== 'object' || seen.has(node)) return;
  seen.add(node);
  if (Array.isArray(node.src)) for (const i of node.src) if (Number.isInteger(i)) out.add(i);
  for (const k of Object.keys(node)) if (k !== 'fields' && k !== 'input') srcIndexes(node[k], out, seen);
}

function count(target) {
  const unread = new Map(), present = new Map(), hops = new Map();
  let n = 0, crashed = 0;
  for (const read of messages(target)) {
    let r;
    try { r = HA.analyze(headerBlock(read())); } catch (e) { crashed++; continue; }
    n++;
    const used = new Set();
    srcIndexes(r, used, new Set());
    const seenRead = new Set(), seenAll = new Set();
    for (const f of r.fields || []) {
      seenAll.add(f.lower);
      if (used.has(f.index)) seenRead.add(f.lower);
    }
    for (const name of seenAll) {
      present.set(name, (present.get(name) || 0) + 1);
      if (!seenRead.has(name)) unread.set(name, (unread.get(name) || 0) + 1);
    }
    const c = r.chain ? r.chain.count : 0;
    hops.set(c, (hops.get(c) || 0) + 1);
  }
  return { n, crashed, unread, present, hops };
}

function report(label, c, top) {
  console.log('\n== ' + label + ': ' + c.n + ' messages, ' + c.crashed + ' crashed');
  console.log('unread field names (messages carrying it unread, of messages carrying it, share of all):');
  [...c.unread.entries()].sort((a, b) => b[1] - a[1]).slice(0, top).forEach(([name, k]) =>
    console.log('  ' + String(k).padStart(6) + ' / ' + String(c.present.get(name)).padStart(6) + '  ' + (100 * k / c.n).toFixed(1).padStart(5) + '%  ' + name));
  console.log('hops per message:');
  let run = 0;
  [...c.hops.entries()].sort((a, b) => a[0] - b[0]).forEach(([h, k]) => {
    run += k;
    console.log('  ' + String(h).padStart(3) + ' hops  ' + String(k).padStart(6) + '  cumulative ' + (100 * run / c.n).toFixed(1) + '%');
  });
}

if (require.main === module) {
  const [target, label] = process.argv.slice(2);
  if (!target) { console.error('usage: node scripts/corpus-count.js <mbox | folder> [label]'); process.exit(2); }
  report(label || target, count(target), Number(process.env.TOP || 60));
}
module.exports = { count, headerBlock, srcIndexes };
