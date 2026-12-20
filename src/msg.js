// msg.js: the internet headers out of an Outlook .msg file. A .msg is a
// Compound File Binary (MS-CFB): sectors chained by a FAT, a directory
// of named streams, and a mini stream for the small ones. Outlook keeps
// the headers a message arrived with in the property
// PR_TRANSPORT_MESSAGE_HEADERS (MS-OXPROPS 0x007D), stored at the top of
// the file as the stream __substg1.0_007D001F (UTF-16) or
// __substg1.0_007D001E (8 bit). Only that stream is read: no body, no
// attachment, and nothing inside a message attached to this one.
// read(bytes) takes a Uint8Array and returns
// { ok: true, headers } or { ok: false, why }, where why is
// not-msg, damaged, or no-headers. Pure: no network, no DOM.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
  const END = 0xfffffffe, FREE = 0xffffffff, NOSTREAM = 0xffffffff;
  // A bound on every walk, so a file that loops cannot hang the page.
  const MAX_STEPS = 1 << 20;

  function isMsg(b) { return !!b && b.length >= 512 && MAGIC.every((v, i) => b[i] === v); }

  function read(b) {
    if (!isMsg(b)) return { ok: false, why: 'not-msg' };
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const u16 = (o) => dv.getUint16(o, true), u32 = (o) => dv.getUint32(o, true);
    try {
      const shift = u16(0x1e), miniShift = u16(0x20);
      if ((shift !== 9 && shift !== 12) || miniShift !== 6) return { ok: false, why: 'damaged' };
      const size = 1 << shift, mini = 1 << miniShift;
      const at = (n) => (n + 1) * size;
      const sector = (n) => { const o = at(n); if (o < 0 || o + size > b.length) throw new Error('sector outside the file'); return b.subarray(o, o + size); };
      // The DIFAT lists the sectors that hold the FAT: 109 in the header,
      // the rest in a chain of DIFAT sectors.
      const fatSectors = [];
      for (let i = 0; i < 109; i++) { const s = u32(0x4c + 4 * i); if (s < END) fatSectors.push(s); }
      for (let s = u32(0x44), n = 0; s < END; n++) {
        if (n > MAX_STEPS) throw new Error('DIFAT loop');
        const o = at(s);
        if (o + size > b.length) throw new Error('DIFAT outside the file');
        for (let i = 0; i < size / 4 - 1; i++) { const v = u32(o + 4 * i); if (v < END) fatSectors.push(v); }
        s = u32(o + size - 4);
      }
      const per = size / 4;
      const fat = (n) => { const fs = fatSectors[Math.floor(n / per)]; if (fs === undefined) throw new Error('FAT entry missing'); const o = at(fs) + 4 * (n % per); if (o + 4 > b.length) throw new Error('FAT outside the file'); return u32(o); };
      // A chain of sectors joined into one array, cut to len when given.
      const chain = (start, len) => {
        const parts = [];
        let total = 0;
        for (let s = start, n = 0; s < END; s = fat(s), n++) {
          if (n > MAX_STEPS) throw new Error('sector loop');
          parts.push(sector(s)); total += size;
          if (len !== undefined && total >= len) break;
        }
        const out = new Uint8Array(len === undefined ? total : Math.min(len, total));
        let o = 0;
        for (const p of parts) { if (o >= out.length) break; out.set(p.subarray(0, Math.min(p.length, out.length - o)), o); o += p.length; }
        return out;
      };
      const dir = chain(u32(0x30));
      const dd = new DataView(dir.buffer, dir.byteOffset, dir.byteLength);
      const count = Math.floor(dir.length / 128);
      const entry = (i) => {
        if (i >= count) return null;
        const o = i * 128, nlen = Math.min(dd.getUint16(o + 0x40, true), 64);
        let name = '';
        for (let k = 0; k + 2 < nlen; k += 2) name += String.fromCharCode(dd.getUint16(o + k, true));
        return { name, type: dir[o + 0x42], left: dd.getUint32(o + 0x44, true), right: dd.getUint32(o + 0x48, true), child: dd.getUint32(o + 0x4c, true), start: dd.getUint32(o + 0x74, true), size: dd.getUint32(o + 0x78, true) };
      };
      const rootE = entry(0);
      if (!rootE || rootE.type !== 5) return { ok: false, why: 'damaged' };
      // The root storage's own children: its red-black tree, walked whole.
      const top = [];
      const stack = [rootE.child];
      const seen = new Set();
      while (stack.length) {
        const i = stack.pop();
        if (i === NOSTREAM || i === FREE || seen.has(i)) continue;
        seen.add(i);
        if (seen.size > MAX_STEPS) throw new Error('directory loop');
        const e = entry(i);
        if (!e) continue;
        top.push(e);
        stack.push(e.left, e.right);
      }
      const find = (n) => top.find(e => e.type === 2 && e.name.toLowerCase() === n);
      const wide = find('__substg1.0_007d001f'), narrow = find('__substg1.0_007d001e');
      const e = wide || narrow;
      if (!e || !e.size) return { ok: false, why: 'no-headers' };
      const cutoff = u32(0x38) || 4096;
      let data;
      if (e.size >= cutoff) data = chain(e.start, e.size);
      else {
        // A small stream lives in the mini stream, chained by the mini FAT.
        const miniStream = chain(rootE.start, rootE.size);
        const miniFat = chain(u32(0x3c));
        const mf = new DataView(miniFat.buffer, miniFat.byteOffset, miniFat.byteLength);
        data = new Uint8Array(e.size);
        let o = 0;
        for (let s = e.start, n = 0; s < END && o < e.size; n++) {
          if (n > MAX_STEPS) throw new Error('mini sector loop');
          const from = s * mini;
          if (from >= miniStream.length) throw new Error('mini sector outside the stream');
          const piece = miniStream.subarray(from, Math.min(from + mini, miniStream.length));
          data.set(piece.subarray(0, Math.min(piece.length, e.size - o)), o);
          o += mini;
          if (4 * s + 4 > miniFat.length) throw new Error('mini FAT entry missing');
          s = mf.getUint32(4 * s, true);
        }
      }
      let text = '';
      if (wide) { const v = new DataView(data.buffer, data.byteOffset, data.byteLength); for (let i = 0; i + 1 < data.length; i += 2) text += String.fromCharCode(v.getUint16(i, true)); }
      else for (let i = 0; i < data.length; i++) text += String.fromCharCode(data[i]);
      text = text.replace(/\u0000+$/, '');
      if (!text.trim()) return { ok: false, why: 'no-headers' };
      return { ok: true, headers: text };
    } catch (err) {
      return { ok: false, why: 'damaged' };
    }
  }

  // What the page says when a .msg gives no headers, in plain words.
  const UI = {
    'no-headers': 'This Outlook file holds no internet headers. Outlook keeps them only for mail that arrived from outside: a sent copy, a draft, or a message that stayed inside one Exchange organization has none. Open the copy the recipient received.',
    damaged: 'This Outlook file could not be read. It may be cut short or damaged. Save the message again, or copy the headers from File, then Properties.',
    read: 'Read from an Outlook file. It holds the headers but not the message as it was sent, so the signature check treats it as pasted text.',
  };

  HA.msg = { read, isMsg, UI };
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.msg;
})(typeof globalThis !== 'undefined' ? globalThis : this);
