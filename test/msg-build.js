'use strict';
// A small writer for Compound File Binary files (MS-CFB version 3, 512
// byte sectors), so the .msg tests build their own synthetic files and
// no real message is committed. streams: [{ name, data: Buffer }] at the
// root, or { name, storage: [...] } for a storage one level down.
// Streams under 4096 bytes go to the mini stream, as Outlook writes them.
const SECTOR = 512, MINI = 64, CUTOFF = 4096, END = 0xfffffffe, FREE = 0xffffffff, NONE = 0xffffffff;

function build(streams) {
  // Flatten into directory entries. Entry 0 is the root.
  const entries = [{ name: 'Root Entry', type: 5, kids: [] }];
  const add = (list, parent) => {
    // CFB order: shorter names first, then by upper case code units.
    const sorted = list.slice().sort((a, b) => a.name.length - b.name.length || (a.name.toUpperCase() < b.name.toUpperCase() ? -1 : 1));
    for (const s of sorted) {
      const e = { name: s.name, type: s.storage ? 1 : 2, data: s.data || null, kids: [] };
      entries.push(e); parent.kids.push(e);
      if (s.storage) add(s.storage, e);
    }
  };
  add(streams, entries[0]);
  entries.forEach((e, i) => { e.id = i; });
  // Siblings as a chain to the right, which a reader walks like any tree.
  for (const e of entries) {
    e.child = e.kids.length ? e.kids[0].id : NONE;
    e.kids.forEach((k, i) => { k.left = NONE; k.right = i + 1 < e.kids.length ? e.kids[i + 1].id : NONE; });
  }
  entries[0].left = entries[0].right = NONE;

  // The mini stream and its FAT.
  const miniFat = [];
  const miniParts = [];
  for (const e of entries) {
    if (e.type !== 2 || e.data.length >= CUTOFF) continue;
    const n = Math.max(1, Math.ceil(e.data.length / MINI));
    e.start = miniFat.length;
    for (let i = 0; i < n; i++) miniFat.push(i + 1 < n ? e.start + i + 1 : END);
    const padded = Buffer.alloc(n * MINI); e.data.copy(padded); miniParts.push(padded);
  }
  const miniStream = Buffer.concat(miniParts);

  // Sector layout: FAT at 0, then directory, mini FAT, mini stream, big streams.
  const fat = [0xfffffffd];
  const sectors = [null];
  const put = (buf) => {
    const n = Math.max(1, Math.ceil(buf.length / SECTOR));
    const start = sectors.length;
    for (let i = 0; i < n; i++) { const s = Buffer.alloc(SECTOR); buf.copy(s, 0, i * SECTOR, Math.min(buf.length, (i + 1) * SECTOR)); sectors.push(s); fat.push(i + 1 < n ? start + i + 1 : END); }
    return start;
  };
  const dirSectors = Math.ceil(entries.length / 4);
  const dirStart = put(Buffer.alloc(dirSectors * SECTOR));
  const mfBuf = Buffer.alloc(Math.max(1, Math.ceil(miniFat.length / 128)) * SECTOR, 0xff);
  miniFat.forEach((v, i) => mfBuf.writeUInt32LE(v, 4 * i));
  const miniFatStart = miniFat.length ? put(mfBuf) : END;
  entries[0].start = miniStream.length ? put(miniStream) : END;
  entries[0].size = miniStream.length;
  for (const e of entries) if (e.type === 2 && e.data.length >= CUTOFF) e.start = put(e.data);
  if (fat.length > 128) throw new Error('too large for this writer');

  const dir = Buffer.alloc(dirSectors * SECTOR);
  for (let i = 0; i < dirSectors * 4; i++) {
    const o = i * 128, e = entries[i];
    if (!e) { dir.writeUInt32LE(NONE, o + 0x44); dir.writeUInt32LE(NONE, o + 0x48); dir.writeUInt32LE(NONE, o + 0x4c); continue; }
    Buffer.from(e.name, 'utf16le').copy(dir, o);
    dir.writeUInt16LE(2 * e.name.length + 2, o + 0x40);
    dir[o + 0x42] = e.type; dir[o + 0x43] = 1;
    dir.writeUInt32LE(e.left, o + 0x44); dir.writeUInt32LE(e.right, o + 0x48); dir.writeUInt32LE(e.child, o + 0x4c);
    dir.writeUInt32LE(e.type === 1 ? 0 : e.start === undefined ? END : e.start, o + 0x74);
    dir.writeUInt32LE(e.type === 2 ? e.data.length : e.type === 5 ? e.size : 0, o + 0x78);
  }
  for (let i = 0; i < dirSectors; i++) dir.copy(sectors[dirStart + i], 0, i * SECTOR, (i + 1) * SECTOR);

  const fatBuf = Buffer.alloc(SECTOR, 0xff);
  fat.forEach((v, i) => fatBuf.writeUInt32LE(v, 4 * i));
  sectors[0] = fatBuf;

  const h = Buffer.alloc(SECTOR);
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(h);
  h.writeUInt16LE(0x3e, 0x18); h.writeUInt16LE(3, 0x1a); h.writeUInt16LE(0xfffe, 0x1c);
  h.writeUInt16LE(9, 0x1e); h.writeUInt16LE(6, 0x20);
  h.writeUInt32LE(1, 0x2c); h.writeUInt32LE(dirStart, 0x30); h.writeUInt32LE(CUTOFF, 0x38);
  h.writeUInt32LE(miniFatStart, 0x3c); h.writeUInt32LE(miniFat.length ? mfBuf.length / SECTOR : 0, 0x40);
  h.writeUInt32LE(END, 0x44); h.writeUInt32LE(0, 0x48);
  for (let i = 0; i < 109; i++) h.writeUInt32LE(i === 0 ? 0 : FREE, 0x4c + 4 * i);
  return new Uint8Array(Buffer.concat([h].concat(sectors)));
}

// A message file the way Outlook lays one out, with the given headers.
function msg(headers, opts) {
  opts = opts || {};
  const wide = opts.narrow || headers === null ? null : Buffer.from(headers, 'utf16le');
  const streams = [
    { name: '__properties_version1.0', data: Buffer.alloc(32) },
    { name: '__substg1.0_0037001F', data: Buffer.from('Synthetic subject', 'utf16le') },
    { name: '__substg1.0_1000001F', data: Buffer.from('Synthetic body text.', 'utf16le') },
  ];
  if (headers !== null) streams.push(wide ? { name: '__substg1.0_007D001F', data: wide } : { name: '__substg1.0_007D001E', data: Buffer.from(headers, 'latin1') });
  // A message attached to this one carries headers of its own.
  if (opts.attached) streams.push({ name: '__attach_version1.0_#00000000', storage: [{ name: '__substg1.0_3701000D', storage: [{ name: '__substg1.0_007D001F', data: Buffer.from(opts.attached, 'utf16le') }] }] });
  return build(streams);
}

module.exports = { build, msg };
