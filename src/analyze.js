// analyze.js: the one entry point. analyze(text) returns a plain,
// JSON-safe object the page renders and the tests assert on.
//
// Shapes every step keeps:
//   Sentence = { state, technical, plain, src }
//     state is pass | caveat | fail | unknown. caveat is a pass that does
//     not count or carries a condition. technical and plain are the same
//     finding for two readers. src lists the field indexes it came from.
//   Any value the page shows carries src the same way.
//   finding = { keyCheck, recordCheck, status, state, headline: Sentence, cause: Sentence,
//     consequence: Sentence | null, delivery: Sentence | null, details, fixes, flags, limits: [Sentence],
//     forwarded: { yes, by, preForward, src } }; see finding.js.
//   bounce = null, or a returned message read: { headersOf, reporter,
//     intro, scope, items, dropped, next }; see bounce.js.
//   decoded = { filters: [{ id, name, items, note, outcome, src, side }],
//     platform: { name, confidence, evidence, mailer, statement },
//     list: [item], notes: [Sentence] }, where an item is
//     { key, raw, level, technical, plain, src }; see providers.js.
//
// Step 3 adds finding and decoded beside input, message, chain,
// alignment, auth and fields.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const P = HA.parse;
  const say = P.sentence;

  const STEP = 3;

  function all(fields, name) { return fields.filter(f => f.lower === name); }
  function first(fields, name) { return fields.find(f => f.lower === name) || null; }

  function buildMessage(fields) {
    const notes = [];
    const froms = all(fields, 'from');
    let from = null;
    if (froms.length) {
      const addrs = P.parseAddresses(froms[0].value);
      if (addrs[0]) from = Object.assign({}, addrs[0], { src: [froms[0].index], count: addrs.length, domains: Array.from(new Set(addrs.map(a => a.domain).filter(Boolean))) });
      if (addrs.length > 1) notes.push(say('caveat', 'The From field lists ' + addrs.length + ' addresses. DMARC evaluates one author domain; receivers differ on how they treat the rest.', 'The message names more than one sender, which some mail systems treat with suspicion.', [froms[0].index]));
      if (!addrs[0] || !addrs[0].domain) notes.push(say('fail', 'The From field holds no usable address, so there is no author domain to check.', 'The sender\'s address is missing or broken.', [froms[0].index]));
    } else if (fields.length) {
      notes.push(say('fail', 'There is no From field. RFC 5322 3.6 requires one, and without it there is no author domain to check.', 'The message does not say who sent it.', []));
    }
    if (froms.length > 1) {
      notes.push(say('fail', 'The message carries ' + froms.length + ' From fields. RFC 5322 3.6 allows exactly one; the card shows the first. Receivers handle this differently, and many reject the message.', 'This message names two different senders. That is not allowed, and it is a common trick in forged mail.', froms.map(f => f.index)));
    }
    const list = (name) => { const f = first(fields, name); return f ? { addresses: P.parseAddresses(f.value), text: f.decoded, src: [f.index] } : null; };
    const toF = first(fields, 'to');
    const subjF = first(fields, 'subject');
    const dateF = first(fields, 'date');
    const midF = first(fields, 'message-id');
    const rpF = first(fields, 'return-path');
    let returnPath = null;
    if (rpF) {
      const a = P.parseAddresses(rpF.value)[0] || { address: '', domain: '', empty: true };
      returnPath = { address: a.address, domain: a.domain, empty: !!a.empty, src: [rpF.index], srs: P.srsOf(a.address) };
      const srs = returnPath.srs;
      if (srs) {
        const orig = srs.local + '@' + srs.domain, via = srs.first ? srs.first + ', then ' + srs.forwarder : srs.forwarder;
        notes.push(say('unknown', 'The Return-Path is an ' + srs.kind + ' address (Sender Rewriting Scheme). ' + via + ' rewrote it when forwarding, and the original reverse path was ' + orig + '. SPF therefore checked ' + srs.forwarder + ', not ' + srs.domain + '. A sender can write an SRS address too, so only the receiver\'s own record makes this a forward.',
          'The hidden return address (Return-Path) shows the message was passed on by ' + via + '. The original sender was at ' + srs.domain + '. That\'s why the list of servers allowed to send (SPF) was checked for ' + srs.forwarder + '. Anyone can write an address like this, so it isn\'t proof of a forward.', [rpF.index]));
      }
    }
    let date = null;
    if (dateF) { const d = P.parseDate(dateF.value); date = { text: dateF.value, time: d.time, tzKnown: d.tzKnown, src: [dateF.index] }; }
    return {
      from, fromCount: froms.length,
      to: toF ? { addresses: P.parseAddresses(toF.value), text: toF.decoded, src: [toF.index] } : null,
      cc: list('cc'), sender: list('sender'), replyTo: list('reply-to'), deliveredTo: list('delivered-to'),
      subject: subjF ? { value: subjF.decoded, src: [subjF.index] } : null,
      date,
      messageId: midF ? { value: midF.value.replace(/^<|>$/g, '').trim(), src: [midF.index] } : null,
      returnPath,
      notes,
    };
  }

  // Machine flags the tests and later steps key on. Sentences carry the
  // wording; these carry only the condition.
  function flagsOf(text, parsed, message, chain, auth) {
    const f = [];
    if (!String(text || '').trim()) { f.push('empty-input'); return f; }
    if (!parsed.blockFound) { f.push('not-headers'); return f; }
    if (message.fromCount > 1) f.push('two-from');
    if (!chain.count) f.push('no-received');
    if (!message.date) f.push('no-date');
    if (auth.all.some(r => r.untrusted)) f.push('untrusted-ar');
    if (auth.signatures.some(s => s.partialBody)) f.push('dkim-body-limit');
    if (auth.signatures.some(s => s.expired)) f.push('dkim-expired');
    if (auth.dmarc.disagreement) f.push('dmarc-disagreement');
    return f;
  }

  // The input kind: bare headers, a full .eml, a copy of Gmail's Show
  // original page, or Outlook's Internet headers box.
  const KINDS = { bare: 'headers', eml: 'eml', 'gmail-original': 'show-original', 'outlook-headers': 'outlook-headers', none: 'not-headers' };

  // opts.keyCheck is the result of the signature check (dkimkey.js), when
  // the reader ran one; the finding then states what it found.
  // opts.recordCheck is the result of the record check (dnsrecords.js).
  function analyze(text, opts) {
    const parsed = P.parseHeaders(text);
    const fields = parsed.fields;
    const message = buildMessage(fields);
    const chain = HA.received.buildChain(fields);
    const { auth, alignment } = HA.auth.buildAuth(fields, chain, message);
    const decoded = HA.providers.decodeAll(fields, message, auth, chain);
    // A returned message: its refusals, read from the text around the
    // header block. null for ordinary mail.
    const bounce = String(text || '').trim() ? HA.bounce.read(parsed, fields, message) : null;
    const finding = parsed.blockFound ? HA.finding.build({ message, chain, auth, alignment, decoded, fields, keyCheck: opts && opts.keyCheck, recordCheck: opts && opts.recordCheck }) : null;
    const flags = flagsOf(text, parsed, message, chain, auth);
    if (finding && finding.status === 'forwarded') flags.push('forwarded');
    if (bounce) flags.push('bounce');
    if (finding && finding.flags.some(x => x.hidden)) flags.push('hidden-characters');
    // Sentences joined after say() built them get contracted here too.
    const seen = new Set();
    (function walk(x) {
      if (!x || typeof x !== 'object' || seen.has(x)) return;
      seen.add(x);
      if (typeof x.plain === 'string') x.plain = P.contract(x.plain);
      for (const k in x) walk(x[k]);
    })({ message, chain, finding, alignment, auth, decoded, bounce, notes: parsed.notes });
    return {
      version: '0.4',
      step: STEP,
      input: { kind: String(text || '').trim() ? KINDS[parsed.format] || parsed.format : 'empty', bytes: typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(text || '')).length : String(text || '').length, repairedLines: parsed.repairedLines, blockFound: parsed.blockFound, format: parsed.format, block: parsed.block, fieldCount: fields.length, bodyPresent: parsed.bodyPresent, notes: parsed.notes },
      message,
      chain,
      finding,
      bounce,
      alignment,
      auth,
      decoded,
      fields,
      flags,
    };
  }

  HA.analyze = analyze;
  // Node: require() returns this layer; the browser reads HA instead.
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.analyze;
})(typeof globalThis !== 'undefined' ? globalThis : this);
