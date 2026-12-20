'use strict';
// Outlook .msg files (src/msg.js): the headers stream out of a compound
// file, and nothing else. The files are built here by test/msg-build.js;
// no real message is committed.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { HA, fixture } = require('./load.js');
const B = require('./msg-build.js');
const cli = require('../bin/header-decoder.js');

const H = fixture('esp-unaligned.txt');

test('msg: the headers come back as written, from the mini stream and from full sectors', () => {
  const small = H.slice(0, 800), big = H + H + H + H;
  assert.ok(Buffer.byteLength(small, 'utf16le') < 4096 && Buffer.byteLength(big, 'utf16le') >= 4096);
  assert.deepEqual(HA.msg.read(B.msg(small)), { ok: true, headers: small });
  assert.deepEqual(HA.msg.read(B.msg(big)), { ok: true, headers: big });
});

test('msg: the 8 bit form of the property is read when the UTF-16 one is absent', () => {
  assert.equal(HA.msg.read(B.msg(H, { narrow: true })).headers, H);
});

test('msg: the finding from a .msg equals the finding from the same headers pasted', () => {
  const r = HA.msg.read(B.msg(H));
  assert.deepEqual(JSON.parse(JSON.stringify(HA.analyze(r.headers).finding)), JSON.parse(JSON.stringify(HA.analyze(H).finding)));
});

test('msg: a message attached to this one does not lend its headers', () => {
  const other = 'From: other@else.example\r\nSubject: attached\r\n';
  assert.equal(HA.msg.read(B.msg(H, { attached: other })).headers, H);
  assert.deepEqual(HA.msg.read(B.msg(null, { attached: other })), { ok: false, why: 'no-headers' });
});

test('msg: a sent copy with no headers says so, and other files are told apart', () => {
  assert.deepEqual(HA.msg.read(B.msg(null)), { ok: false, why: 'no-headers' });
  assert.deepEqual(HA.msg.read(new Uint8Array(Buffer.from(H))), { ok: false, why: 'not-msg' });
  assert.equal(HA.msg.isMsg(new Uint8Array(Buffer.from(H))), false);
  assert.equal(HA.msg.isMsg(B.msg(H)), true);
  assert.deepEqual(HA.msg.read(new Uint8Array(0)), { ok: false, why: 'not-msg' });
});

test('msg: a damaged or hostile file ends as damaged, never a hang or a throw', () => {
  const good = B.msg(H + H + H + H);
  // Cut short at every sector boundary.
  for (let n = 512; n < good.length; n += 512) {
    const r = HA.msg.read(good.subarray(0, n));
    assert.ok(r.ok === false || r.headers.length > 0, 'cut at ' + n);
  }
  // A FAT whose entries all point at sector 1: a loop.
  const loop = good.slice();
  const dv = new DataView(loop.buffer);
  for (let i = 1; i < 128; i++) dv.setUint32(512 + 4 * i, 1, true);
  assert.equal(HA.msg.read(loop).ok, false);
  // A directory whose siblings point at each other.
  const ring = B.msg(H).slice();
  const dir = (new DataView(ring.buffer).getUint32(0x30, true) + 1) * 512;
  const rv = new DataView(ring.buffer);
  for (let i = 1; i < 4; i++) { rv.setUint32(dir + i * 128 + 0x44, i === 1 ? 2 : 1, true); rv.setUint32(dir + i * 128 + 0x48, i === 1 ? 2 : 1, true); }
  assert.doesNotThrow(() => HA.msg.read(ring));
  // Every byte of the header flipped in turn.
  for (let i = 8; i < 0x60; i++) { const x = B.msg(H).slice(); x[i] ^= 0xff; assert.doesNotThrow(() => HA.msg.read(x), 'byte ' + i); }
  // Random bytes behind the magic number.
  let seed = 7;
  for (let t = 0; t < 40; t++) {
    const x = B.msg(H).slice();
    for (let k = 0; k < 60; k++) { seed = (seed * 1103515245 + 12345) & 0x7fffffff; x[8 + seed % (x.length - 8)] = seed & 0xff; }
    assert.doesNotThrow(() => HA.msg.read(x));
  }
});

test('msg: every message the page shows for a file is plain, with no banned words', () => {
  const { SIMPLE_BANNED } = require('./simple-words.js');
  for (const [k, v] of Object.entries(HA.msg.UI)) {
    assert.ok(!/[–—;]|\s-+\s/.test(v), k);
    assert.ok(!SIMPLE_BANNED.test(v.replace(/the headers|internet headers/g, '')), k + ': ' + v);
  }
});

test('msg: the terminal tool reads a .msg file, and names the reason when it holds no headers', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hd-msg-'));
  try {
    fs.writeFileSync(path.join(d, 'a.msg'), B.msg(H));
    fs.writeFileSync(path.join(d, 'sent.msg'), B.msg(null));
    const o = [], e = [];
    assert.equal(await cli.main([path.join(d, 'a.msg')], { log: s => o.push(s), err: s => e.push(s) }), 0);
    assert.match(o.join('\n'), /\nFailed: This message failed the sender check/);
    assert.equal(await cli.main([path.join(d, 'sent.msg')], { log: s => o.push(s), err: s => e.push(s) }), 2);
    assert.match(e.join('\n'), /holds no internet headers/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('msg: the page takes .msg in its file picker and routes it through msg.js', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'ui', 'page.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  assert.match(page, /accept="[^"]*\.msg/);
  assert.match(app, /HA\.msg\.isMsg\(bytes\)/);
  assert.ok(require('../build.js').SRC.includes('msg.js'));
});
