// finding.js: the one result the page leads with. Reads the auth,
// alignment, chain and decoded objects and writes no DOM. Every sentence
// is built from identifiers in the headers. Where the headers cannot
// show something (adkim and aspf, the organizational domain, Gmail's
// spam decision) the finding says so instead of assuming a default.
//
// finding = { status, state, headline, cause, consequence, delivery, details,
//   fixes, flags, limits, forwarded }
//   status is pass | fail | forwarded | none | error | unknown:
//     forwarded  failed here, but the forwarder's record shows a pass
//                before the forward, so the forward is to blame
//     none       the From domain has no DMARC record
//     error      the receiver could not read the DMARC record
//     unknown    the headers hold nothing to judge by
//   headline, cause, consequence and delivery are Sentences (the last two
//   may be null); the rest are lists. wait is a Sentence or null: the
//   longest wait on the way in, when it reaches LONG_WAIT.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const P = HA.parse;
  const say = P.sentence;
  const SPF_CAUSES = new WeakSet(); // causes that already say what the SPF row says

  const STATE_OF = { pass: 'pass', fail: 'fail', forwarded: 'caveat', none: 'caveat', error: 'caveat', unknown: 'unknown' };
  // The status chip beside the plain headline, so Simple words only. Kept
  // here, not in ui/app.js, so the Simple word test covers it (issue 37).
  const STATUS_WORD = { pass: 'Passed', fail: 'Failed', forwarded: 'Broken by a forward', none: 'No DMARC setting', error: 'DMARC error', unknown: 'Cannot judge' };
  const MAILBOX_OPERATORS = ['Google', 'Microsoft', 'Apple', 'Yahoo'];
  const LEVEL_STATE = { pass: 'pass', warn: 'caveat', fail: 'fail', info: 'unknown' };
  const uniq = (a) => Array.from(new Set(a.filter(i => i !== null && i !== undefined))).sort((x, y) => x - y);
  const numWord = (n) => ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'][n] || String(n);

  function joinList(items, word) {
    if (items.length <= 1) return items.join('');
    if (items.length === 2) return items[0] + ' ' + (word || 'and') + ' ' + items[1];
    return items.slice(0, -1).join(', ') + ', ' + (word || 'and') + ' ' + items[items.length - 1];
  }

  // The receiver as the page names it: the primary field's authserv-id,
  // or Microsoft 365 for the Exchange Online form that names none.
  function receiverOf(auth, chain) {
    const rec = auth.primary >= 0 ? auth.all[auth.primary] : null;
    if (rec && rec.authserv) return rec.authserv;
    if (rec && auth.exchangeOnline) return 'Microsoft 365';
    return chain.trust.operator || 'the receiver';
  }

  // The receiver as Simple wording names it: the mailbox provider people
  // know, never an authserv-id.
  function plainReceiver(r) {
    if (r === 'Microsoft 365') return 'Microsoft';
    const o = HA.psl.orgDomain(r) || r;
    return { 'google.com': 'Gmail', 'outlook.com': 'Microsoft', 'microsoft.com': 'Microsoft', 'office365.com': 'Microsoft', 'yahoo.com': 'Yahoo', 'yahoodns.net': 'Yahoo', 'aol.com': 'AOL', 'icloud.com': 'iCloud Mail', 'me.com': 'iCloud Mail', 'apple.com': 'iCloud Mail' }[o] || 'the recipient\'s email provider';
  }

  // How a fix names the sending service: by name only at high confidence,
  // with the name as a pointer at medium, unnamed otherwise.
  function serviceOf(platform) {
    if (platform && platform.confidence === 'high') return { t: platform.name, p: platform.name };
    if (platform && platform.confidence === 'medium') return { t: 'the sending service (the headers point to ' + platform.name + ')', p: 'the service that sends this mail (probably ' + platform.name + ')' };
    return { t: 'the sending service', p: 'the service that sends this mail' };
  }

  // One phrase per identifier that did not carry DMARC, in both voices.
  // unaligned marks a pass on a domain that is not the From domain's.
  const SPF_WORD = { fail: 'failed', softfail: 'soft failed', neutral: 'was neutral', none: 'found no record', permerror: 'hit a permanent error in the record', temperror: 'hit a temporary DNS error', policy: 'was overridden by local policy' };
  // A DKIM row read from i= has no known d= (issue 30).
  const dkimId = (k, d) => 'DKIM ' + (k.dFromI ? 'i=@' : 'd=') + d + (k.selector ? ' s=' + k.selector : '');
  function dkimPiece(k) {
    const d = k.domain || 'an unnamed domain';
    const id = dkimId(k, d);
    if (k.result === 'pass' && !k.relaxed) return { t: id + ' passed', p: 'it was signed by ' + d, unaligned: true, src: k.src };
    if (k.result === 'pass') return null;
    if (k.result === 'fail') return { t: id + ' failed verification', p: 'the signature from ' + d + ' did not check out', src: k.src };
    if (!k.result) return { t: 'the DKIM signature from ' + d + ' has no recorded result', p: 'the signature from ' + d + ' was not checked', src: k.src };
    return { t: 'DKIM for ' + d + ' returned ' + k.result, p: 'the signature from ' + d + ' could not be checked', src: k.src };
  }
  function spfPiece(spf) {
    const helo = /helo/i.test(spf.identity);
    const d = spf.domain;
    if (!spf.result) return { t: 'no SPF result was recorded', p: 'no check of the sending server was recorded', src: spf.src };
    if (!d) return { t: 'SPF returned ' + spf.result + ' with no domain named', p: 'the sending server check named no domain', src: spf.src };
    const name = helo ? 'the HELO identity ' + d : 'the Return-Path domain ' + d + ' (RFC5321.MailFrom)';
    if (spf.result === 'pass' && !spf.relaxed) return { t: 'SPF passed for ' + name, p: helo ? 'the sending server called itself ' + d : 'it came from a server that ' + d + ' allows', unaligned: true, src: spf.src };
    if (spf.result === 'pass') return null;
    const plain = { fail: 'the sending server is not on ' + d + '\'s list of approved servers', softfail: 'the sending server is not on ' + d + '\'s list of approved servers', none: d + ' publishes no list of approved servers' }[spf.result] || { neutral: d + '\'s list of approved servers gave no clear answer', permerror: d + '\'s list of approved servers is set up wrong, so it couldn\'t be read', temperror: d + '\'s list of approved servers couldn\'t be read this time' }[spf.result] || 'the sending server check for ' + d + ' gave no clear answer';
    return { t: 'SPF ' + (SPF_WORD[spf.result] || 'returned ' + spf.result) + ' for ' + name, p: plain, src: spf.src };
  }
  function failPieces(auth) {
    const pieces = [];
    if (!auth.dkim.length) pieces.push({ t: 'there was no DKIM signature', p: 'it carried no signature', src: [] });
    for (const k of auth.dkim) { const x = dkimPiece(k); if (x) pieces.push(x); }
    const s = spfPiece(auth.spf); if (s) pieces.push(s);
    return pieces;
  }
  // "..., so neither aligned with the From domain shop.example."
  const upFirst = (x) => x.charAt(0).toUpperCase() + x.slice(1);
  function failClause(pieces, from) {
    const un = pieces.filter(x => x.unaligned).length;
    const t = joinList(pieces.map(x => x.t));
    const p = joinList(pieces.map(x => x.p.split('the signature from ' + from).join('the signature').split(from + '\'s list of').join('the sender\'s list of')));
    if (un && un === pieces.length) return { t: t + ', but ' + (un === 1 ? 'it does not align' : 'neither aligns') + ' with the From domain ' + from + ' (RFC5322.From).', p: p + '. ' + (un === 1 ? 'That is not ' : 'Neither of those is ') + from + ', the domain in the From address.' };
    if (un) return { t: t + ', and nothing that passed aligns with the From domain ' + from + ' (RFC5322.From).', p: p + '. Nothing that checked out matches ' + from + ', the domain in the From address.' };
    return { t: t + ', so no identifier passed for the From domain ' + from + ' (RFC5322.From).', p: p + '. Nothing proved it came from ' + from + '.' };
  }
  function passPieces(auth) {
    const out = [];
    for (const k of auth.dkim) if (k.result === 'pass' && k.relaxed) out.push({ t: dkimId(k, k.domain) + ' passed' + (k.sha1 ? ' (a=rsa-sha1, which RFC 8301 3.1 says verifiers must treat as failed)' : ''), p: (k.dFromI ? 'it was signed on behalf of ' : 'it was signed by ') + k.domain + (k.sha1 ? ' with an outdated method (rsa-sha1) that mail systems should no longer accept' : ''), d: k.domain, kind: 'dkim', dFromI: k.dFromI, sha1: !!k.sha1, relaxedOnly: k.relaxedOnly, src: k.src });
    const s = auth.spf;
    // A null reverse path has SPF check the HELO identity (RFC 7208 2.4),
    // worded as spfPiece words it.
    const helo = /helo/i.test(s.identity);
    if (s.result === 'pass' && s.relaxed) out.push({ t: 'SPF passed for ' + (helo ? 'the HELO identity ' + s.domain : 'the Return-Path domain ' + s.domain + ' (RFC5321.MailFrom)'), p: helo ? 'the sending server called itself ' + s.domain + ', and ' + s.domain + ' allows it' : 'it came from a server that ' + s.domain + ' allows', d: s.domain, kind: 'spf', helo, relaxedOnly: s.relaxedOnly, src: s.src });
    return out;
  }
  function passClause(pieces, from) {
    // An i= domain below the From domain is a relaxed match whatever d= is.
    const relaxed = pieces.some(x => x.relaxedOnly || (x.dFromI && x.d !== from)) ? ' under relaxed alignment, through the organizational domain' : '';
    // Every pass is the From domain itself: name it once.
    const own = !relaxed && pieces.every(x => x.d === from) && !pieces.some(x => x.helo || x.dFromI || x.sha1);
    const both = pieces.length > 1;
    const ownP = both ? 'it was signed by ' + from + ', the domain in the From address, and came from a server it allows.'
      : pieces[0] && pieces[0].kind === 'spf' ? 'it came from a server allowed by ' + from + ', the domain in the From address.' : 'it was signed by ' + from + ', the domain in the From address.';
    return {
      t: joinList(pieces.map(x => x.t)) + ', and ' + (pieces.length === 1 ? 'it aligns' : 'both align') + ' with the From domain ' + from + ' (RFC5322.From)' + relaxed + '.',
      p: own ? ownP : joinList(pieces.map(x => x.p)) + '. ' + (pieces.length === 1 ? 'That' : 'Both') + (relaxed ? ' belong' + (pieces.length === 1 ? 's' : '') + ' to ' + from + ', the domain in the From address, or to its parent domain.' : ' match' + (pieces.length === 1 ? 'es ' : ' ') + from + ', the domain in the From address.'),
    };
  }

  // Per identifier, the longer statement the details list carries.
  function rowSentence(r, from, via, kc) {
    const forwarded = via === 'forward';
    const note = r.comments && r.comments[0] && r.comments[0].length <= 80 ? ' (' + r.comments[0] + ')' : '';
    if (r.kind === 'dkim') {
      const d = r.domain || 'an unnamed domain';
      const sel = r.selector ? ' s=' + r.selector : '';
      if (r.ambiguous) return say('unknown', 'A DKIM result for d=' + d + ' names neither s= nor b=, and two signatures carry d=' + d + ', so this page cannot tell which one it describes.', 'One signature result could belong to either of two signatures, so this page does not pick one.', r.src);
      if (!r.result) return say('unknown', 'DKIM-Signature d=' + d + sel + ' carries no result from the receiver.', 'One signature on the message was not checked by the receiver.', r.src);
      if (r.result === 'pass' && r.dFromI && r.relaxed) return say('pass', 'DKIM passed for i=@' + d + sel + ', which aligns with ' + from + ' in relaxed mode. No DKIM-Signature here shows its d=, so strict mode cannot be judged.', 'The message was signed on behalf of ' + d + ', which belongs to the sender.', r.src);
      if (r.result === 'pass' && r.sha1 && r.relaxed) return say('caveat', 'DKIM passed for d=' + d + sel + ', which aligns with ' + from + ', but the signature uses rsa-sha1. RFC 8301 3.1 says verifiers must not accept rsa-sha1, so a receiver that follows it would not count this pass.', 'The message was signed by ' + d + ', but with an outdated method (rsa-sha1) that mail systems should no longer accept.', r.src);
      if (r.result === 'pass') return r.relaxed
        ? say('pass', 'DKIM passed for d=' + d + sel + ', which aligns with ' + from + (r.relaxedOnly ? ' in relaxed mode only.' : '.'), 'The message was signed by ' + d + ', which belongs to the sender.', r.src)
        : say('caveat', 'DKIM passed for d=' + d + sel + ', which does not align with ' + from + '. A pass on another domain does not count for DMARC.', 'The message was signed, but by ' + d + ', not by the sender\'s own domain.', r.src);
      // The cause the signature check found replaces the line that the
      // headers cannot show which, marked as checked today.
      if (r.result === 'fail' && kc) return say('fail', 'DKIM failed for d=' + d + sel + note + '. Checked today (' + kc.day + '): ' + kc.line.technical, 'The signature from ' + d + ' did not check out. Checked today (' + kc.day + '): ' + kc.line.plain, r.src);
      if (r.result === 'fail') return say('fail', 'DKIM failed for d=' + d + sel + note + '.' + (forwarded ? ' The message was forwarded, and forwarders often change it enough to break the signature.' : via === 'list' ? ' The message came through a mailing list, and lists change it enough to break the signature.' : ' Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.'), 'The signature from ' + d + ' did not check out' + (forwarded ? ', most likely because the forward changed the message.' : via === 'list' ? ', because the mailing list changed the message.' : '.'), r.src);
      return say(r.state, 'DKIM returned ' + r.result + ' for d=' + d + sel + note + '.', 'The signature from ' + d + ' could not be checked.', r.src);
    }
    if (r.absent) return say('unknown', 'No SPF domain: there is no smtp.mailfrom, Received-SPF envelope-from or Return-Path to read it from.', 'The headers do not say which domain the sending server was checked against.', r.src);
    const id = /helo/i.test(r.identity) ? 'the HELO name ' + r.domain : r.domain;
    const ip = r.ip ? ' for ' + r.ip : '';
    if (r.result === 'pass') return r.relaxed
      ? say('pass', 'SPF passed for ' + id + ip + ', which aligns with ' + from + (r.relaxedOnly ? ' in relaxed mode only.' : '.'), 'The sending server is approved by ' + r.domain + ', which belongs to the sender.', r.src)
      : say('caveat', 'SPF passed for ' + id + ip + ', which does not align with ' + from + '. A pass on another domain does not count for DMARC.', 'The sending server is approved, but by ' + r.domain + ', not by the sender\'s own domain.', r.src);
    if (!r.result) return say('unknown', 'SPF domain ' + id + ' (from ' + r.identity + ') carries no result from the receiver.', 'The receiver did not record a check of the sending server.', r.src);
    return say(r.state, 'SPF ' + (SPF_WORD[r.result] || 'returned ' + r.result) + ' for ' + id + ip + note + '.' + (forwarded && /fail/.test(r.result) ? ' A forward sends from the forwarder\'s own server, which the sender\'s SPF record does not list.' : ''), ({ fail: r.domain + '\'s list of approved servers does not include the server that sent this.', softfail: r.domain + '\'s list of approved servers does not include the server that sent this, and asks receivers to treat that as suspicious rather than refuse it.', neutral: r.domain + '\'s list of approved servers makes no statement about the server that sent this.', none: r.domain + ' publishes no list of approved servers.', permerror: r.domain + '\'s list of approved servers is set up wrong, so it couldn\'t be read.', temperror: r.domain + '\'s list of approved servers couldn\'t be read this time.' }[r.result] || 'The check of the sending server against ' + r.domain + ' gave a result this page doesn\'t know (' + r.result + ').'), r.src);
  }

  // Forwarding, from the ARC chain. An ARC set the final receiver sealed
  // itself is not a forward. The earliest forwarding set's
  // ARC-Authentication-Results holds what that forwarder saw on arrival.
  function forwardOf(auth, chain, from) {
    const op = chain.trust.operator;
    const opOf = (s) => HA.received.operatorOf(s.sealer.host) || HA.received.operatorOf(s.sealer.domain);
    // Not a forward either: a set whose record holds no SPF, DKIM or DMARC
    // result (Gmail seals sent mail with arc=none alone), or an i=1 set
    // from the operator the message started at: the first hop was a login,
    // or stayed inside that operator (Microsoft 365 seals a tenant's
    // outgoing mail).
    const first = chain.hops[0];
    const startedThere = first && (first.authenticated || first.internal || HA.received.operatorOf(first.fromHost) === HA.received.operatorOf(first.byHost));
    const originOp = startedThere ? HA.received.operatorOf(first.byHost) : '';
    const checked = (s) => s.preForward.some(x => ['spf', 'dkim', 'dmarc'].includes(x.method));
    const sets = auth.arc.instances.filter(s => (!op || opOf(s) !== op) && checked(s) && !(s.i === 1 && originOp && opOf(s) === originOp));
    if (!sets.length) return { yes: false, by: [], writer: '', pre: [], preResult: '', intact: false, receiverArc: '', src: [] };
    const set = sets[0];
    const pre = set.preForward;
    const dm = pre.find(x => x.method === 'dmarc');
    let preResult = '';
    if (dm) preResult = dm.result;
    else if (pre.length && from.defined) {
      const ok = pre.some(x => x.result === 'pass' && (x.method === 'dkim' ? HA.auth.alignRow('dkim', P.domainOf(x.ids['header.d'] || x.ids['header.i'] || ''), 'pass', from).relaxed : x.method === 'spf' ? HA.auth.alignRow('spf', P.domainOf(x.ids['smtp.mailfrom'] || ''), 'pass', from).relaxed : false));
      preResult = ok ? 'pass' : 'fail';
    }
    return { yes: true, by: Array.from(new Set(sets.map(s => s.sealer.domain || s.sealer.host || 'an unnamed forwarder'))), writer: set.sealer.host || set.sealer.domain || 'the first forwarder', set: set.i, pre, preResult, derived: !dm && !!preResult, intact: auth.arc.state === 'pass', receiverArc: auth.arcResult ? auth.arcResult.result : '', src: uniq(sets.flatMap(s => s.src)), aarSrc: set.aar ? [set.aar.field] : set.src.slice() };
  }
  function preText(fw) {
    return joinList(fw.pre.filter(x => ['spf', 'dkim', 'dmarc'].includes(x.method)).map(x => {
      const id = x.ids['header.d'] || x.ids['header.from'] || x.ids['smtp.mailfrom'] || '';
      return x.method + '=' + x.result + (id ? ' (' + id + ')' : '');
    }));
  }

  // Mailing lists, from List-Id. A list that tags the subject or adds a
  // footer breaks the author's DKIM and sends the message on from its own
  // domain. Mailman and others keep what the list's server recorded on
  // arrival in Authentication-Results-Original (or X-Original-
  // Authentication-Results); it is quoted, never relied on.
  function listOf(ctx) {
    const { decoded, auth, message } = ctx;
    const fields = ctx.fields || [];
    const lid = decoded.list.find(i => i.key === 'List-Id');
    if (!lid) return { yes: false, take: false };
    const m = /<([^<>]+)>/.exec(lid.raw); // [^<>] keeps a long run of < linear
    const id = (m ? m[1] : lid.raw).trim().toLowerCase();
    const org = HA.psl.orgDomain(id) || id;
    const ofList = (d) => !!d && HA.psl.orgDomain(d) === org;
    const resent = auth.dkim.some(k => k.result === 'pass' && !k.relaxed && ofList(k.domain)) || (auth.spf.result === 'pass' && !auth.spf.relaxed && ofList(auth.spf.domain));
    const orig = fields.find(f => f.lower === 'authentication-results-original' || f.lower === 'x-original-authentication-results');
    const ar = orig ? HA.auth.parseAuthResults(orig.value) : null;
    const pre = ar ? ar.results.filter(x => ['spf', 'dkim', 'dmarc'].includes(x.method)) : [];
    const dmPre = pre.find(x => x.method === 'dmarc');
    // A subject tag counts as the list's only when it names the list: an
    // author's own [PATCH v2 1/2] is not a change the list made.
    const label = id.split('.')[0].replace(/[^a-z0-9]/g, '');
    const lead = /^\s*(?:(?:re|fwd?|aw)\s*:\s*|\[[^\]]{1,80}\]\s*)*/i.exec(message.subject ? message.subject.value : '')[0];
    const tag = (lead.match(/\[[^\]]{1,80}\]/g) || []).map(t => [null, t]).find(t => { const n = t[1].slice(1, -1).toLowerCase().replace(/[^a-z0-9]/g, ''); return n.length > 1 && label.length > 1 && (label.includes(n) || n.includes(label)); }) || null;
    return { yes: true, id, org, resent, broken: auth.dkim.filter(k => k.result === 'fail' && !ofList(k.domain)), writer: (ar && ar.authserv) || 'the list\'s server', origName: orig ? orig.name : '', pre, preResult: dmPre ? dmPre.result : '', preSrc: orig ? [orig.index] : [], tag: tag ? tag[1] : '', mailman: fields.some(f => f.lower === 'x-mailman-version'), src: lid.src };
  }

  // What the DMARC policy meant for this message, as far as the receiver
  // quoted it. Microsoft's oreject and pct.* are named, not interpreted:
  // auth.js keeps their disposition empty for the reason given there.
  // A subdomain From falls under the organizational domain's sp= when the
  // receiver quoted one.
  function consequenceOf(status, dm, from, receiver, org) {
    const pol = dm.policy, disp = dm.disposition;
    const src = dm.src;
    if (status === 'none') return say('caveat', from + ' publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.', from + ' has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.', src);
    if (status === 'unknown' || status === 'error') return null;
    if (pol.action) {
      const a = pol.action;
      const fails = status !== 'pass';
      const M = {
        none: fails ? 'Microsoft recorded action=none: it applied no DMARC action to this message.' : 'Microsoft recorded action=none; the message passed, so no action was needed.',
        quarantine: 'Microsoft recorded action=quarantine: the policy sent this message to junk or quarantine.',
        reject: 'Microsoft recorded action=reject.',
        oreject: 'Microsoft recorded action=oreject: the domain\'s policy is reject and Microsoft overrode it. Microsoft\'s own pages disagree on whether that means junk or quarantine, so the page does not say which. The message was not refused outright.',
        'pct.quarantine': 'Microsoft recorded action=pct.quarantine: the policy is quarantine with pct below 100, and this message was picked to be delivered anyway.',
        'pct.reject': 'Microsoft recorded action=pct.reject: the policy is reject with pct below 100, and this message was picked to be delivered anyway.',
      };
      const t = M[a] || 'Microsoft recorded action=' + a + ', which is not in its published list, so it is shown as written.';
      const plain = { quarantine: 'Microsoft put the message in junk or quarantine because of the sender\'s DMARC setting.', reject: 'Microsoft refused the message because of the sender\'s DMARC setting.', oreject: 'The sender\'s DMARC setting says to refuse fake mail. Microsoft kept the message but treated it as suspicious instead.', 'pct.quarantine': 'The sender\'s DMARC setting covers only part of its mail, and this message happened to be let through.', 'pct.reject': 'The sender\'s DMARC setting covers only part of its mail, and this message happened to be let through.' }[a] || (fails ? 'Microsoft took no action over the failure, so it didn\'t send the message to junk for this reason.' : 'The message passed, so the sender\'s DMARC setting didn\'t come into play.');
      return say(fails ? (a === 'none' || /^pct/.test(a) ? 'caveat' : 'fail') : 'pass', t, plain, src);
    }
    if (!pol.p) return say('unknown', receiver + ' did not quote the DMARC policy of ' + from + ', so the headers do not show what a failure means for this domain. The record is in DNS, which this page does not read.', 'The headers don\'t say what ' + from + ' asks mail providers to do with fake mail.', src);
    // The receiver quotes the record it found, which for a subdomain is the
    // subdomain's own record when one exists, and that record's sp= does not
    // apply to the subdomain itself (RFC 7489 6.3). When the disposition
    // matches p= and not sp=, the sp= reading cannot be right, so the page
    // quotes both tags and does not say which domain published them.
    const subOrg = !!pol.sp && !!org && org !== from;
    const quotedP = subOrg && !!disp.value && disp.value !== pol.sp && disp.value === pol.p;
    const sub = subOrg && !quotedP;
    const pv = sub ? pol.sp : pol.p, tag = sub ? 'sp=' : 'p=';
    const P_WORD = { none: 'which asks for no action', quarantine: 'which asks for failing mail to go to spam', reject: 'which asks for failing mail to be refused' };
    const pw = tag + pv + (sub ? ' for subdomains such as ' + from : '') + (P_WORD[pv] ? ', ' + P_WORD[pv] : '');
    const pub = quotedP ? receiver + ' quoted p=' + pol.p + ' and sp=' + pol.sp + ' from the record it found, which may be the record of ' + from + ' itself' : (sub ? org : from) + ' publishes ' + pw;
    if (status === 'pass') return say('pass', pub + '. This message passed, so the policy did not come into play.', 'The message passed, so the sender\'s DMARC setting didn\'t come into play.', src);
    if (disp.source === 'dis') {
      const D = { none: 'did not apply it to this message', quarantine: 'sent this message to spam', reject: 'refused this message' };
      const did = D[disp.value] || 'recorded ' + disp.raw;
      return say(disp.value === 'none' ? 'caveat' : 'fail', pub + ', and ' + receiver + ' ' + did + ' (' + disp.raw + ').', (sub ? org : from) + '\'s DMARC setting ' + (pv === 'reject' ? 'asks providers to refuse fake mail' : pv === 'quarantine' ? 'asks providers to send fake mail to spam' : 'only watches and asks for no action') + '. ' + plainReceiver(receiver).replace(/^t/, 'T') + ' ' + did + '.', src);
    }
    return say('unknown', pub + '. The headers do not record what ' + receiver + ' did with this message.', 'The headers show ' + (sub ? org : from) + '\'s DMARC setting, but not what ' + plainReceiver(receiver) + ' did with this message.', src);
  }

  function fixesOf(status, ctx) {
    const { auth, svc, receiver, fw, dm } = ctx;
    const from = ctx.alignment.from.domain;
    const f = [];
    const add = (state, t, p, src) => f.push(say(state, t, p, src || []));
    // The service's own name for the setting, when the service is named
    // with high confidence and its documentation was read
    // (src/platform-setup.js). Otherwise the fix stays generic.
    const pf = ctx.decoded && ctx.decoded.platform;
    const su = pf && pf.confidence === 'high' ? HA.platformSetup.of(pf.name) : null;
    const dkT = su ? ' ' + pf.name + ' calls it ' + su.dkim + ', under ' + su.where + '.' : '';
    const dkP = su ? ' ' + pf.name + ' calls this ' + su.dkim + '. Look under ' + su.where + '.' : '';
    const rp = su && su.rp ? su.rp : null;
    const rpT = !rp ? '' : rp.kind === 'separate' ? ' ' + pf.name + ' calls it ' + rp.term + (rp.where ? ', on ' + rp.where : '') + '.'
      : rp.kind === 'support' ? ' ' + pf.name + ' calls it ' + rp.term + ', and its support team turns it on.'
      : rp.kind === 'addon' ? ' ' + pf.name + ' allows it only with ' + rp.term + '.' : '';
    const rpP = !rp ? '' : rp.kind === 'separate' ? ' (' + pf.name + ' calls it ' + rp.term + '.)'
      : rp.kind === 'support' ? ' At ' + pf.name + ' you ask their support team for it (' + rp.term + ').'
      : rp.kind === 'addon' ? ' At ' + pf.name + ' that needs ' + rp.term + '.' : '';
    const noRp = !!rp && rp.kind === 'none';
    const sameRp = !!rp && rp.kind === 'same';
    if (status === 'unknown') {
      if (ctx.why === 'no-received') add('unknown', 'Paste the headers of the copy the recipient received. This copy did not pass through a receiving server, so nothing was checked.', 'These headers come from a sent or draft copy. Open the message in the recipient\'s mailbox and copy its headers from there.');
      else if (ctx.why === 'two-from' || ctx.why === 'multi-domain') add('fail', 'Treat the message as suspicious: with no single From domain, DMARC cannot protect the recipient.', 'Do not trust this message. It names more than one sender, which is a common trick in forged mail.');
      else if (ctx.why === 'no-from') add('unknown', 'Paste the complete header block; there is no usable From address to check against.', 'The sender\'s address is missing, so copy the full headers again and make sure the From line is included.');
      else add('unknown', 'Get the same message from a Gmail or Microsoft 365 mailbox; both record SPF, DKIM and DMARC results.', 'Send the same message to a Gmail or Outlook mailbox and copy the headers from there. Those services write down the results this page needs.');
      return f;
    }
    if (status === 'forwarded') {
      add('caveat', 'Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder\'s ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.', 'The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (' + fw.by[fw.by.length - 1] + '). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.', fw.src);
      add('caveat', 'If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.', 'If you did not set up this forward, there is nothing to change. Ask for a copy sent straight to you to check the sender.', fw.src);
      return f;
    }
    if (ctx.list && ctx.list.unproven && status === 'fail') {
      const L = ctx.list;
      add('fail', 'Judge the sender by a copy delivered straight to the mailbox. Nothing from before the list shows a pass, so this failure could come from the list or from a forgery that borrowed a list\'s headers. If nobody at ' + from + ' sent it, treat it as forged.', 'Don\'t trust this message on its word. Ask for a copy sent straight to you, without the list, and check that one. If nobody at ' + from + ' sent it, treat it as forged.', L.src);
      add('caveat', 'If you run ' + L.id + ' and it did carry this message: ' + (L.mailman ? 'in Mailman, set DMARC mitigation to replace the From address with the list\'s own for every post' : 'have the list rewrite the From address to its own') + ', or ARC-seal outgoing mail so receivers that trust the seal see the result from before the list.', 'If you run the list and it did send this: have it send under its own address (it can keep the sender\'s name).', L.src);
      return f;
    }
    if (ctx.list && ctx.list.take) {
      const L = ctx.list, ok = L.preResult === 'pass';
      const forgery = L.pre.length ? '' : ' Nothing from before the list shows a pass, though, so if nobody at ' + from + ' sent it, it is a forgery that borrowed a list\'s headers.';
      add('caveat', 'Nothing to change at ' + from + (ok ? ': its mail passed before the list.' : ' on the strength of this message.') + ' Mail through a list that changes messages fails DMARC unless the list rewrites the From address or the receiver trusts the list\'s ARC seal.' + forgery, 'If you sent this, your setup is not the problem as far as these headers show. Lists that change messages break these checks.' + (forgery ? ' If you didn\'t send it, it may be forged to look like list mail.' : ''), L.preSrc.concat(L.src));
      add('caveat', 'If you run ' + L.id + ': ' + (L.mailman ? 'in Mailman, set DMARC mitigation to replace the From address with the list\'s own for every post, not only for domains with p=quarantine or p=reject' : 'have the list rewrite the From address to its own') + '; or stop tagging the subject and adding a footer; or ARC-seal outgoing mail so receivers that trust the seal see the result from before the list.', 'If you run the list: have it send under its own address (it can keep the sender\'s name), or stop it adding a subject tag and a footer.', L.src);
      return f;
    }
    // A forwarder claims a pass the receiver did not confirm: the failure
    // could be the forward or a forgery, and SPF here checked the forwarder.
    const unproven = fw.yes && fw.preResult === 'pass';
    if (unproven) add('caveat', 'Judge the sender by a copy delivered straight to the mailbox. The forwarder\'s record shows a pass before the forward, but the receiver did not confirm it, so this failure could come from the forward or from a forgery.', 'Ask for a copy sent straight to you, without the forward, and check that one. The forwarding service says the message passed before it forwarded it, but nothing here confirms that.', fw.src);
    if (fw.yes && fw.preResult === 'fail') add('fail', 'Look at the sender, not the forward: the message failed before it was forwarded. If ' + from + ' did not send it, it is forged and the DMARC failure is correct.', 'The problem started before the forward. If ' + from + ' did not send this message, it is forged, and the failed check is working as it should.', fw.aarSrc);
    if (status === 'none') {
      add('caveat', 'Publish a DMARC record at _dmarc.' + from + ' with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.', 'Ask whoever manages the DNS for ' + from + ' to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.', dm.src);
    }
    if (status === 'error') {
      if (dm.result === 'permerror') add('fail', 'Fix the DMARC record at _dmarc.' + from + ': ' + receiver + ' could not parse it. Look for a mistyped tag, a missing v=DMARC1 at the start, or two records at the same name.', 'The sender\'s DMARC record is written wrong, so mail systems ignore it. Ask whoever manages the DNS for ' + from + ' to check the record named _dmarc.' + from + ' for typos, or for a second copy that should be deleted.', dm.src);
      else add('caveat', 'The DMARC lookup failed for a temporary reason, so there is nothing to fix from these headers. If it repeats, check the DNS hosting of ' + from + '.', 'The check failed for a temporary reason. If it keeps happening, ask whoever hosts the DNS for ' + from + ' whether their servers had trouble.', dm.src);
    }
    if (dm.disagreement && dm.disagreement.reason === 'strict-mode') {
      const k = auth.dkim.find(x => x.result === 'pass' && x.relaxedOnly);
      const tag = k ? 'adkim' : 'aspf';
      const sub = k ? k.domain : auth.spf.domain;
      add('fail', 'The record most likely sets ' + tag + '=s. ' + (k ? 'Sign with d=' + from : 'Use a Return-Path domain of exactly ' + from) + ' rather than a subdomain, or change the record to ' + tag + '=r. Confirm by reading _dmarc.' + from + '; this page does not query DNS.',
        from + '\'s DMARC record most likely requires an exact domain match. Either have ' + svc.t + ' ' + (k ? 'sign with ' + from + ' itself instead of ' + sub : 'use ' + from + ' itself for the hidden return address (Return-Path) instead of ' + sub) + ', or ask whoever manages the DNS for ' + from + ' to allow subdomains (relaxed alignment). Check the record first. This page cannot read it.', (k ? k.src : auth.spf.src).concat(dm.src));
      return f;
    }
    const dkimAligned = auth.dkim.some(k => k.result === 'pass' && k.relaxed);
    const spfAligned = auth.spf.result === 'pass' && auth.spf.relaxed;
    const unaligned = auth.dkim.find(k => k.result === 'pass' && !k.relaxed);
    const failed = auth.dkim.find(k => k.result === 'fail');
    const perm = auth.dkim.find(k => k.result === 'permerror');
    const temp = auth.dkim.find(k => k.result === 'temperror');
    if (!dkimAligned) {
      if (!auth.dkim.length) add(status === 'pass' ? 'caveat' : 'fail', (status === 'pass' ? 'DMARC depends on SPF alone, and a forward breaks SPF. ' : '') + 'Turn on DKIM signing for ' + from + ' at ' + svc.t + '. Aligned DKIM lets DMARC pass, including after a forward.' + dkT, 'Turn on email signing (DKIM) for ' + from + ' in the settings of ' + svc.p + '. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.' + dkP, auth.spf.src);
      else if (unaligned) add(status === 'pass' ? 'caveat' : 'fail', 'At ' + svc.t + ', set up domain authentication for ' + from + ' so the DKIM signature carries d=' + from + ' or a subdomain of it, instead of d=' + unaligned.domain + '.' + dkT, 'In the settings of ' + svc.p + ', turn on domain authentication for ' + from + '. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of ' + unaligned.domain + '.' + dkP, unaligned.src);
      const fkc = failed && ctx.kcCause ? ctx.kcCause(failed.signature) : null;
      if (fkc) for (const st of fkc.steps) add('fail', st.technical, st.plain, failed.src);
      else if (failed && !fw.yes) add('fail', 'The signature from d=' + failed.domain + ' broke between signing and ' + receiver + '. Look for anything that edits mail after ' + svc.t + ' signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at ' + (failed.selector || '<selector>') + '._domainkey.' + failed.domain + ' is the one it signs with.', 'Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave ' + svc.p + '. That is the usual cause of a broken signature.', failed.src);
      if (temp) add('caveat', 'A temperror on the key query says nothing about the key. If it repeats, check that the nameservers for ' + temp.domain + ' answer promptly and that ' + (temp.selector || '<selector>') + '._domainkey.' + temp.domain + ' resolves.', 'The key lookup failed for a temporary reason, which is not a setup fault. If it keeps happening, ask whoever hosts the DNS for ' + temp.domain + ' whether their servers were slow to answer.', temp.src);
      if (perm) add('fail', 'Publish or repair the DKIM key at ' + (perm.selector || '<selector>') + '._domainkey.' + perm.domain + '; ' + receiver + ' could not use it.', 'The key that checks this signature could not be read. Ask whoever manages the DNS for ' + perm.domain + ' to compare the record named ' + (perm.selector || '<selector>') + '._domainkey.' + perm.domain + ' with what ' + svc.p + ' says it should be.', perm.src);
    }
    const sha1 = auth.dkim.find(k => k.sha1 && k.relaxed);
    if (sha1) add('caveat', 'Sign with rsa-sha256 at ' + svc.t + ' instead of rsa-sha1 for d=' + sha1.domain + '. RFC 8301 3.1 has verifiers treat rsa-sha1 as failed, so this pass may not hold at other receivers.', 'Ask ' + svc.p + ' to sign with the current method (rsa-sha256). This message uses an old one (rsa-sha1) that mail systems following current rules no longer accept, so it may fail elsewhere.', sha1.src);
    const s = auth.spf;
    if (s.domain && !/helo/i.test(s.identity) && !unproven) {
      if (s.result === 'fail' || s.result === 'softfail') add('fail', 'If this is your mail, add ' + svc.t + ' to the SPF record of ' + s.domain + (s.ip ? ' so it covers ' + s.ip : '') + '. If it is not, the SPF failure is correct.', 'If you sent this, ask whoever manages the DNS for ' + s.domain + ' to add ' + svc.p + ' to its list of allowed servers (the SPF record). The service\'s setup page gives the exact entry. If you didn\'t send it, someone else used your domain and the check correctly failed it.', s.src);
      else if (s.result === 'none') add('fail', 'Publish an SPF record for ' + s.domain + ' that lists the servers that send for it.', 'Ask whoever manages the DNS for ' + s.domain + ' to publish an SPF record listing the services that send your mail.', s.src);
      else if (s.result === 'permerror') add('fail', 'Repair the SPF record of ' + s.domain + ': check its syntax and keep it within 10 DNS lookups.', 'The SPF record for ' + s.domain + ' is broken, often because it lists too many services. Ask whoever manages its DNS to check and simplify it.', s.src);
      else if (s.result === 'pass' && !s.relaxed && !fw.yes && (dkimAligned || unaligned || !auth.dkim.length) && status !== 'pass' && sameRp) add('caveat', 'At ' + pf.name + ', the ' + su.dkim + ' setup also sets the Return-Path (bounce) domain under ' + from + ', so SPF aligns from the same setup.', 'The same setup also puts the hidden return address (Return-Path) on ' + from + ', so both checks match. There is no second step.', s.src);
      else if (s.result === 'pass' && !s.relaxed && !fw.yes && (dkimAligned || unaligned || !auth.dkim.length) && status !== 'pass' && !noRp) add('caveat', 'Second, after DKIM: set a custom Return-Path (bounce) domain under ' + from + ' at ' + svc.t + ' so SPF aligns too.' + rpT, 'Once the signature is fixed, you can also give ' + svc.p + ' a custom return address on ' + from + '. ' + (rp ? '' : 'Services call it a custom return path or sending domain. ') + 'It\'s optional.' + rpP, s.src);
    }
    if (status === 'pass') {
      if (!spfAligned && s.result === 'pass' && dkimAligned && noRp) add('pass', 'Alignment comes from DKIM alone, which is enough. ' + pf.name + ' keeps its own domain in the Return-Path and offers no custom one.', 'Nothing needs fixing. ' + pf.name + ' always uses its own return address, and the signature is enough.', s.src);
      else if (!spfAligned && s.result === 'pass' && dkimAligned && sameRp) add('pass', 'Alignment comes from DKIM alone, which is enough. At ' + pf.name + ', the ' + su.dkim + ' setup also covers the Return-Path domain, so completing it aligns SPF too.', 'Nothing needs fixing. If you want both checks to match, finish the ' + su.dkim + ' setup at ' + pf.name + ', which also sets the return address.', s.src);
      else if (!spfAligned && s.result === 'pass' && dkimAligned) add('pass', 'Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under ' + from + ' at ' + svc.t + '.' + rpT, 'Nothing needs fixing. If you want both checks to match, give ' + svc.p + ' a custom return address on ' + from + (rp ? '.' : ' (often called a custom return path).') + rpP, s.src);
      // A mailbox provider's own domain is not the reader's to change.
      // Not when the record check found a stronger policy published today.
      const stronger = !!ctx.rc && ctx.rc.results.some(x => x.key === 'dmarc' && x.policy && x.policy !== 'none');
      if (dm.policy.p === 'none' && !stronger && !MAILBOX_OPERATORS.includes(HA.received.operatorOf(from))) add('caveat', from + ' publishes p=none, so forged mail is not stopped. Once aggregate reports show every real source passing, move to p=quarantine.', 'Your DMARC setting only watches. It doesn\'t stop fake mail that uses your domain. Once the DMARC reports show all your real mail passing, ask whoever manages the DNS for ' + from + ' to change it to quarantine.', dm.src);
    }
    if (!f.length && status !== 'pass') add('unknown', 'Nothing in these headers points at a single change. Compare with a copy of the same message delivered to a different mailbox provider.', 'These headers do not show one clear fix. Send the same message to another mailbox, such as Gmail or Outlook, and compare.');
    return f;
  }

  function limitsOf(ctx) {
    const { auth, alignment, chain, fw } = ctx;
    const l = [];
    // The record check read adkim, aspf and the organizational domain from
    // DNS, so those two limits no longer hold.
    const dmToday = ctx.rc ? ctx.rc.results.find(x => x.key === 'dmarc' && x.known && x.kind !== 'none' && x.kind !== 'multiple') : null;
    if (alignment.modeNote && !dmToday) l.push(alignment.modeNote);
    const from = alignment.from;
    const relaxedRows = alignment.rows.filter(r => r.passed && r.relaxedOnly);
    const approx = [from].concat(alignment.rows).filter(x => x.approximate && x.domain);
    if (from.defined && (relaxedRows.length || approx.length) && !dmToday) {
      l.push(say('unknown', 'The organizational domain' + (from.org ? ' ' + from.org : '') + ' comes from a short built in suffix list, not from DNS or the full Public Suffix List that receivers use' + (approx.length ? '; for ' + Array.from(new Set(approx.map(x => x.domain))).join(', ') + ' it is an approximation' : '') + '. Relaxed alignment here rests on it.', 'This page works out where the sender\'s organization begins from its own short list, so the looser domain match is its best reading, not a certainty.', from.src.concat(relaxedRows.flatMap(r => r.src))));
    }
    // Not when Gmail quoted dis=quarantine: then the headers do say it.
    if (chain.trust.operator === 'Google' && !quarantined(ctx.dm)) l.push(say('unknown', 'Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.', 'Gmail does not record in the headers whether it put the message in spam. Only the mailbox shows that.', []));
    // A DKIM result read from i= with no matching signature: d= is not here (issue 30).
    for (const x of alignment.rows.filter(r => r.dFromI && r.passed && r.relaxed && r.strict === null)) {
      l.push(say('unknown', 'The DKIM result names only i=@' + x.domain + ', and no DKIM-Signature here matches it, so its d= is not in the headers. RFC 6376 3.5 puts i= at or below d=, so relaxed alignment holds; strict alignment (adkim=s) cannot be judged.',
        'The headers don\'t show the exact domain the signature used, only a name under it. It belongs to the sender\'s organization, so the usual, looser match holds.', x.src.concat(from.src)));
    }
    const ub = auth.unbackedDkim;
    if (ub) l.push(say('caveat', 'The only trusted Authentication-Results field' + (ub.authserv ? ' (authserv-id ' + ub.authserv + ')' : '') + ' sits below the receiver\'s only Received stamp, where the sender could have written it. It reports dkim=pass, but the headers hold no DKIM-Signature, so nothing here backs that pass.', 'The sender could have written these check results. They say the message carries a valid digital signature (DKIM), but the headers hold no signature to back that.', ub.src));
    // The signature check verified the seals: the limit is what a seal proves.
    const sealed = ctx.kc && ctx.kc.arc && ['intact', 'intact-now'].includes(ctx.kc.arc.kind);
    if (fw.yes && sealed) l.push(say('unknown', 'The ARC seals verify today, so the results before the forward are what the named sealers wrote. A seal proves who wrote a record, not that the record is true.', 'The forwarding service\'s record is confirmed as its own. Whether to believe what it saw before the forward is still a matter of trusting that service.', fw.src));
    else if (fw.yes) l.push(say('unknown', 'ARC seals are not verified here, so the results before the forward are the forwarder\'s own record' + (fw.receiverArc === 'pass' ? '; ' + ctx.receiver + ' reported arc=pass, which means it did verify them.' : '.'), 'This page can\'t confirm the forwarding service\'s own record, so what it saw before the forward is taken on its word.', fw.src));
    // DKIM2 is a draft this page does not verify yet: say it is there, so a
    // reader does not take its silence for a missing signature.
    const d2 = auth.dkim2;
    if (d2) {
      const n = (k, w) => k ? numWord(k) + ' ' + w + (k === 1 ? '' : 's') : '';
      const parts = [n(d2.signatures, 'DKIM2-Signature field'), n(d2.instances, 'Message-Instance field')].filter(Boolean);
      const rep = d2.reported.length ? ' ' + ctx.receiver + ' recorded dkim2=' + d2.reported.map(r => r.result).join(', dkim2=') + '.' : '';
      l.push(say('unknown', 'The message carries ' + joinList(parts) + (d2.domains.length ? ' (d=' + d2.domains.join(', d=') + ')' : '') + ' from DKIM2, an IETF draft (draft-ietf-dkim-dkim2-spec). This page does not verify DKIM2 yet, so nothing above rests on it.' + rep,
        'The message also carries a newer kind of digital signature, DKIM2, which is still a draft standard. This page doesn\'t check it yet, so nothing above depends on it.', uniq(d2.src.concat(d2.reported.flatMap(r => r.src)))));
    }
    return l;
  }

  // Invisible and direction control characters in a domain the checks read
  // (issue 31). IDNA (RFC 5892) disallows all of them except ZWNJ and ZWJ,
  // which a few scripts need after particular letters, so a From domain
  // whose visible text is plain ASCII, or that holds any other one of them,
  // cannot be registered: it is forged.
  const cp = (c) => 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
  function hiddenIn(message, auth) {
    const G = new RegExp(HA.psl.HIDDEN.source, 'g');
    const out = [];
    const check = (what, plainWhat, d, src, from) => {
      const found = Array.from(new Set(String(d || '').match(G) || []));
      if (!found.length) return;
      const seen = d.replace(G, '');
      const forged = from && (/^[\x00-\x7f]+$/.test(seen) || found.some(c => c !== '\u200c' && c !== '\u200d'));
      const codes = joinList(found.map(cp));
      const bidi = found.filter(c => /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(c)).length;
      const kind = found.length === 1 ? (bidi ? 'a direction control character that reorders how text is shown' : 'an invisible character') : !bidi ? 'invisible characters' : bidi === found.length ? 'direction control characters that reorder how text is shown' : 'invisible and direction control characters';
      out.push(Object.assign(say(from ? (forged ? 'fail' : 'caveat') : 'caveat',
        'The ' + what + ' ' + d + ' holds ' + codes + ', ' + kind + ', so it is not ' + seen + '.' + (forged ? ' IDNA (RFC 5892) does not allow ' + (found.length === 1 ? 'it' : 'them') + ' here, so no registered domain is spelled that way.' : ''),
        plainWhat + ' holds a hidden character, so it isn\'t ' + seen + ' even though it looks like it.' + (forged ? ' No real address can be spelled that way, so this message is forged.' : ''), src), { hidden: true, forged: !!forged, seen }));
    };
    const fa = message.from;
    if (fa) check('From domain', 'The sender\'s address', fa.domain, fa.src, true);
    const rp = message.returnPath;
    if (rp) check('Return-Path domain', 'The hidden return address (Return-Path)', rp.domain, rp.src, false);
    for (const sig of auth.signatures) check('DKIM d= domain', 'The domain that signed the message', sig.d, sig.src, false);
    return out;
  }

  function flagsOf(ctx) {
    const { message, auth, decoded, status } = ctx;
    const fl = [];
    const fa = message.from;
    if (fa && fa.display && /@/.test(fa.display)) {
      // One character before the @ is enough to know an address is there; a
      // run before it would be scanned again from every character of a long word.
      const m = fa.display.match(/[^\s<>"'()@]@[^\s<>"'()]+/);
      const dd = m ? P.domainOf(m[0]) : '';
      if (dd && fa.domain && HA.psl.orgDomain(dd) !== HA.psl.orgDomain(fa.domain)) fl.push(say('fail', 'The display name shows an address at ' + dd + ', while the real From domain is ' + fa.domain + '. That is a common impersonation layout.', 'The name shown for the sender contains an address at ' + dd + ', but the message comes from ' + fa.domain + '. Forged mail often does this.', fa.src));
    }
    // Look-alike letters (mathematical bold, fullwidth) that NFKC folds to
    // plain ASCII. IDNA rejects them, so no domain in DNS is spelled so.
    if (fa && fa.domain && /[^\x00-\x7f]/.test(fa.domain)) {
      const folded = fa.domain.normalize('NFKC').toLowerCase();
      if (folded !== fa.domain && /^[\x00-\x7f]+$/.test(folded)) fl.push(Object.assign(say('fail', 'The From domain ' + fa.domain + ' is written in look-alike characters that read as ' + folded + '. IDNA (RFC 5892) does not allow them, so no registered domain is spelled that way.', 'The sender\'s address uses special characters made to look like ' + folded + '. No real address can be spelled that way, so this message is forged.', fa.src), { lookalike: true }));
    }
    // A registrable domain that imitates a Latin one (an IDN homograph):
    // DMARC can pass for it, since its owner set it up.
    const hg = fa && fa.domain && !fl.some(x => x.lookalike) ? HA.psl.homograph(fa.domain) : null;
    if (hg) {
      const shownT = 'The From domain ' + fa.domain + (hg.shown !== fa.domain.toLowerCase() ? ', shown as ' + hg.shown + ',' : '');
      const odd = hg.scripts.filter(x => x !== 'Latin');
      const how = hg.whole ? 'is written in ' + joinList(odd) + ' letters' : 'mixes ' + joinList(['Latin'].concat(odd).filter(x => hg.scripts.includes(x))) + ' letters';
      fl.push(Object.assign(hg.reads
        ? say('fail', shownT + ' ' + how + ' that read as ' + hg.reads + '. It is a separate domain anyone can register (an IDN homograph), so its SPF, DKIM, and DMARC results speak for it, not for ' + hg.reads + '.',
          'The sender\'s address ' + how + ' made to look like ' + hg.reads + '. It is a different address that anyone can buy, so passing the sender check (DMARC) says nothing about ' + hg.reads + '.', fa.src)
        : say('caveat', shownT + ' ' + how + ' in one label, which the Highly Restrictive profile of UTS 39 does not allow. Look-alike domains are built this way.',
          'The sender\'s address ' + how + '. Scam addresses do this to look like a real company\'s.', fa.src),
        { homograph: true, reads: hg.reads, shown: hg.shown }));
    }
    for (const x of hiddenIn(message, auth)) fl.push(x);
    const untrustedPass = auth.all.filter(r => r.untrusted && r.entries.some(e => e.method === 'dmarc' && e.result === 'pass'));
    if (untrustedPass.length && status !== 'pass') fl.push(say('caveat', 'An Authentication-Results field the receiver did not write claims dmarc=pass. It is ignored here: the sender or a hop before the receiver could have written it.', 'One set of results in the headers claims the message passed, but the receiving system did not write it, so it is ignored.', untrustedPass.flatMap(r => r.src)));
    for (const it of decoded.list) if (it.key === 'Reply-To' && it.level === 'warn') fl.push(say('caveat', it.technical, it.plain, it.src));
    for (const x of replayFlags(auth)) fl.push(x);
    return fl;
  }

  // DKIM replay: a message the domain really signed, sent again unchanged
  // by someone else to other recipients. The signature still passes, so
  // only signs show in the headers, and none proves it. Three count: a
  // signature older than a day at arrival, To or Cc left unsigned, and a
  // signed field that appears more times than h= covers. A From that is
  // not oversigned only adds to a sign that counted, since many honest
  // signers do not oversign.
  const DAY = 86400, RETRY = 5 * DAY;
  const ageText = (sec) => sec < 2 * DAY ? Math.round(sec / 3600) + ' hours' : numWord(Math.round(sec / DAY)) + ' days';
  function replayFlags(auth) {
    const out = [];
    for (const r of auth.replay || []) {
      const t = [], p = [];
      if (r.age !== null && r.age > DAY) {
        t.push('its t= is ' + ageText(r.age) + ' before arrival' + (r.age > RETRY ? ', longer than mail servers keep retrying (RFC 5321 4.5.4.1: four to five days)' : ''));
        p.push('it was made ' + ageText(r.age) + ' before the message arrived');
      }
      const unsigned = [r.toPresent && !r.toSigned ? 'To' : '', r.ccPresent && !r.ccSigned ? 'Cc' : ''].filter(Boolean);
      if (unsigned.length) {
        t.push('h= does not cover ' + unsigned.join(' or '));
        p.push('it doesn\'t cover the ' + unsigned.join(' or ') + ' line');
      }
      if (r.extra.length) {
        const names = r.extra.map(n => n.replace(/(^|-)([a-z])/g, (m, a, b) => a + b.toUpperCase()).replace('Message-id', 'Message-ID'));
        t.push('the message has more ' + joinList(names) + ' fields than h= lists (RFC 6376 5.4.2 signs from the bottom up)');
        p.push('the message has a second ' + joinList(names) + ' line it doesn\'t cover');
      }
      if (!t.length) continue;
      const over = !r.fromOversigned ? ' From is not oversigned, so a second From could be added unsigned.' : '';
      out.push(Object.assign(say('caveat',
        'DKIM d=' + r.d + (r.s ? ' s=' + r.s : '') + ' passed and aligns, but ' + joinList(t) + '. Those are signs of DKIM replay: a signed message resent unchanged by someone else.' + over + ' The headers can\'t prove a replay.',
        'The digital signature from ' + r.d + ' is genuine, but ' + joinList(p) + '. Someone may have taken a real message from ' + r.d + ' and sent it to other people. The headers can\'t prove that.', r.src), { replay: true }));
    }
    return out;
  }

  // The signature check the reader starts with a button (dkimkey.js). It
  // looks up the DKIM key and verifies each signature again, today. What
  // the receiver recorded at delivery and what this check found are two
  // facts, stated side by side. Where they disagree the page gives no
  // reason. A verification failure on pasted text is could not confirm,
  // since copying can change whitespace; only a message file supports a
  // failure. The words on the button live here so the Simple word test
  // reads them.
  const KEY_UI = {
    failed: 'Find out why the signature failed',
    check: 'Check the signature',
    again: 'Check again',
    under: 'This looks up the sender\'s published key (DKIM key) and checks the signature again.',
    underArc: 'This looks up each published key and checks the signature and the forwarding record again.',
    arc: 'The forwarding record',
    busy: 'Checking the signature.',
    arrived: 'When the message arrived',
    today: 'Checked today',
    who: 'Who fixes it',
  };
  const TEXT_FAILS = ['body-mismatch', 'header-changed', 'key-mismatch', 'ed25519-fail'];
  const KEY_FAILS = ['no-key', 'revoked', 'malformed', 'too-short'];
  const KEY_WORD = { pass: 'Checks out', 'pass-now': 'Checks out today', 'no-body': 'Partly checked', pasted: 'Could not confirm', 'passed-then': 'Doesn\'t check out today', 'no-answer': 'No answer', 'not-checked': 'Not checked' };

  function keyResult(r, ctx, check) {
    const { auth, receiver, svc } = ctx;
    const row = auth.dkim.find(k => k.signature === r.signature) || null;
    const src = auth.signatures[r.signature] ? auth.signatures[r.signature].src : [];
    const rsrc = row ? uniq(row.src.concat(src)) : src;
    const d = r.d || 'an unnamed domain';
    const id = 'd=' + d + (r.s ? ' s=' + r.s : '');
    const name = r.name || 'the key name';
    const rcv = plainReceiver(receiver);
    const Rcv = upFirst(rcv);
    const got = row && row.result ? row.result : '';
    const dnsOwner = 'whoever manages the DNS for ' + d;
    const paste = check.source !== 'file';
    const via = r.dns && r.dns.target ? ' The name is a CNAME to ' + r.dns.target + '.' : '';

    // What the receiver recorded at delivery.
    const note = row && row.comments && row.comments[0] && row.comments[0].length <= 80 ? ' (' + row.comments[0] + ')' : '';
    const recorded = auth.primary < 0 ? say('unknown', 'No receiver\'s Authentication-Results is in these headers, so no result from delivery exists for ' + id + '.', 'These headers hold no record from a receiving mail system for this signature.', src)
      : !got ? say('unknown', receiver + ' recorded no DKIM result for ' + id + ' at delivery.', Rcv + ' recorded no result for this signature when the message arrived.', rsrc)
        : say(HA.auth.resultState(got), receiver + ' recorded dkim=' + got + ' for ' + id + note + ' at delivery.', Rcv + ({ pass: ' recorded that this signature passed', fail: ' recorded that this signature failed' }[got] || ' recorded that it could not check this signature') + ' when the message arrived.', rsrc);

    // The raw observation, in the protocol's terms.
    const bodyT = !r.body ? '' : r.body.matches ? ' The body hash matches bh=.' : r.body.short ? ' The body is shorter than l=' + r.l + ' octets, so the body hash cannot match bh=.' : ' The body hash computed here, ' + r.body.computed + ', does not equal bh=.';
    const keyT = r.k === 'ed25519' ? 'Ed25519 key' : (r.bits || '') + '-bit RSA key';
    const dnsT = r.dns ? ({ nxdomain: 'NXDOMAIN', nodata: 'no TXT answer', servfail: r.dns.why || 'SERVFAIL', timeout: 'no answer before the timeout', error: r.dns.why || 'no response', ok: 'a TXT answer' }[r.dns.status] || r.dns.status) : '';
    const OBS = {
      'no-key': 'The TXT query for ' + name + ' returned ' + dnsT + ', so no DKIM key record exists there.' + via + ' RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature).',
      revoked: 'The key record at ' + name + ' has an empty p=, which RFC 6376 3.6.1 defines as a revoked key.' + via + ' A verifier returns PERMFAIL (key revoked).',
      malformed: 'The TXT record at ' + name + ' is not a usable DKIM key record: ' + (r.why || 'it does not parse') + '.' + via + ' RFC 6376 6.1.2 has verifiers ignore malformed key records.',
      'too-short': 'The RSA key at ' + name + ' is ' + r.bits + ' bits.' + via + ' RFC 8301 3.2 says verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid.',
      pass: 'DKIM ' + id + ' verifies: the ' + r.a + ' signature over the header hash (c=' + r.c + ', ' + r.signedCount + ' of the ' + r.listed + ' names in h= present) checks against the ' + keyT + ' at ' + name + '.' + bodyT + (r.l !== null && r.l !== undefined ? ' l=' + r.l + ' limits the body hash to that many octets.' : ''),
      'no-body': 'The ' + r.a + ' signature over the header hash (c=' + r.c + ') checks against the ' + keyT + ' at ' + name + ', so the fields in h= and the key are intact. ' + (check.truncated ? 'The file is larger than this page reads, so bh= was not compared.' : 'No body followed the headers, so bh= was not compared.'),
      'body-mismatch': 'The ' + r.a + ' signature over the header hash checks against the ' + keyT + ' at ' + name + ', so the fields in h= and the key are intact.' + bodyT + ' The body changed after signing (c=' + r.c + ', RFC 6376 3.7).',
      'header-changed': 'The RSA public key operation with the ' + keyT + ' at ' + name + ' yields valid PKCS #1 v1.5 padding (RFC 8017 9.2) around a different SHA-256 hash. The key is the one that signed, and a field listed in h=, or the DKIM-Signature field itself, changed after signing (c=' + r.c + ').' + bodyT,
      'key-mismatch': 'The RSA public key operation with the ' + keyT + ' at ' + name + ' does not yield PKCS #1 v1.5 padding (RFC 8017 9.2), so that key did not produce this b= value. The key in DNS is not the key that signed.',
      'ed25519-fail': 'The ed25519-sha256 signature (RFC 8463) does not verify against the key at ' + name + '. An Ed25519 failure does not show whether the signed data changed or the key differs.' + bodyT,
    };

    let kind = r.outcome;
    if (r.outcome === 'dns-failed') kind = 'no-answer';
    else if (['sha1', 'unknown-alg', 'incomplete', 'unsupported'].includes(r.outcome)) kind = 'not-checked';
    else if (r.outcome === 'pass') kind = got && got !== 'pass' ? 'pass-now' : 'pass';
    else if (TEXT_FAILS.includes(r.outcome) && paste) kind = 'pasted';
    else if (got === 'pass' && (TEXT_FAILS.includes(r.outcome) || KEY_FAILS.includes(r.outcome))) kind = 'passed-then';
    const cause = TEXT_FAILS.includes(kind) || KEY_FAILS.includes(kind);
    const state = cause ? 'fail' : kind === 'pass' ? 'pass' : kind === 'pass-now' || kind === 'no-body' ? 'caveat' : 'unknown';

    const L = {
      'no-key': ['The signature from ' + d + ' points to a published key (DKIM key) that is not there for ' + d + '. Nobody can check the signature without it, so mail signed this way fails. Ask ' + svc.p + ' for the DNS setting to add.'],
      revoked: ['The key for this signature from ' + d + ' was switched off on purpose (revoked). Mail signed with it fails. Ask ' + svc.p + ' to sign with its current key.'],
      malformed: ['The published key (DKIM key) for ' + d + ' is there but written wrong, so the signature cannot be checked. Copy it again from the settings of ' + svc.p + '.'],
      'too-short': ['The published key (DKIM key) for ' + d + ' is too short for mail systems to trust. Ask ' + svc.p + ' for a longer one.'],
      'no-answer': ['The lookup got no answer, so this check did not run. Try again in a minute.', 'The TXT query for ' + name + ' over DNS over HTTPS returned ' + dnsT + '. Nothing was verified, and this says nothing about the key.'],
      pass: ['The signature from ' + d + ' matches the key published today. The message was not changed after it was signed.'],
      'pass-now': [Rcv + ' recorded a failure when the message arrived, but this copy checks out today. This page cannot show what was different then.', OBS.pass + ' ' + receiver + ' recorded dkim=' + got + ' at delivery. The key in DNS or the message it saw may have differed, and this page does not say which.'],
      'body-mismatch': ['The message text was changed after ' + d + ' signed it, so the signature no longer matches. A forwarder, a mailing list, or a security filter that adds a footer or rewrites links can do that.'],
      'no-body': ['The signed details at the top of the message are intact and the key matches. ' + (check.truncated ? 'The message file is larger than this page reads, so the message text could not be checked.' : 'The message text was not included, so it could not be checked. Drop the whole message file on the box to check it.')],
      'header-changed': ['A signed detail, such as the subject or the From line, was changed after ' + d + ' signed the message. Something between the sender and the mailbox edited the message.'],
      'key-mismatch': ['The published key (DKIM key) for ' + d + ' is not the one that signed this message. Ask ' + svc.p + ' for its current DNS setting and compare the two.'],
      'ed25519-fail': ['The signature from ' + d + ' does not match. For this kind of signature the page cannot tell whether the message changed or the key is wrong.'],
      pasted: ['Copying can change spaces, so this check could not confirm the signature from pasted text. Drop the message file on the box for a firm answer.', 'Verification from pasted text did not succeed, which a paste can cause by itself: copying can change the whitespace and line folds the canonicalization covers. Seen here: ' + (OBS[r.outcome] || '') + ' Only the message file gives a firm result.'],
      'passed-then': [Rcv + ' recorded that this signature passed when the message arrived, but it does not check out today. This page cannot show what changed since then.', receiver + ' recorded dkim=pass at delivery. Seen today: ' + (OBS[r.outcome] || '') + ' The key in DNS or this copy may differ from what the receiver saw, and this page does not say which.'],
      'not-checked': {
        sha1: ['This signature uses an outdated method (rsa-sha1), so this page does not check it.', 'a=' + r.a + ' is not verified here. RFC 8301 3.1 says rsa-sha1 MUST NOT be used for signing or verifying.'],
        'unknown-alg': ['This signature uses a method this page does not know, so it was not checked.', 'a=' + (r.a || '(none)') + ' is not rsa-sha256 or ed25519-sha256, so nothing was looked up or verified.'],
        incomplete: ['The signature in these headers is missing parts, so it could not be checked. Copy the full headers again.', 'The DKIM-Signature field lacks a usable d=, s=, h=, bh= or b=, so nothing was looked up or verified.'],
        unsupported: ['This browser cannot check this kind of signature. Try the current version of Chrome, Firefox, or Safari.', 'This browser\'s WebCrypto has no Ed25519, so the ed25519-sha256 signature (RFC 8463) was not verified. The key at ' + name + ' was found.'],
      }[r.outcome],
    }[kind];
    const line = say(state, L[1] || OBS[kind], L[0], src);

    // Who fixes it, then the steps. Only a cause gets them.
    const mailOwner = 'whoever manages your mail';
    const again = ['Send a new message and verify it again. Receivers that already judged this one keep their result.', 'Send a new message and check that one here.'];
    const fromSvc = [dnsOwner + ' publishes the record, and ' + svc.t + ' supplies it.', upFirst(dnsOwner) + ' fixes this, with the setting from ' + svc.p + '.'];
    const moved = ['If the message passed through a forwarder or a mailing list, the change happened there and nothing at ' + d + ' needs fixing.', 'If the message came through a forward or a mailing list, the change happened there. Your own setup is not the problem.'];
    const direct = ['Send a message straight to a mailbox with no forward and verify that copy from its file.', 'Send a message straight to a mailbox, save it as a file, and check that copy here.'];
    const W = {
      'no-key': [fromSvc, [
        ['Get the DKIM key record for ' + (r.s ? 'selector ' + r.s : 'this selector') + ' from ' + svc.t + '.', 'Ask ' + svc.p + ' for the DKIM setting for ' + d + '. It has a name and a value.'],
        [r.dns && r.dns.target ? name + ' is a CNAME to ' + r.dns.target + ', which has no TXT record. The key belongs at that target, usually in the sending service\'s own zone.' : 'Publish it as a TXT record, or as the CNAME the service gives, at ' + name + '.', 'Ask ' + dnsOwner + ' to add it at the company that hosts the DNS.'], again]],
      revoked: [[svc.t + ' chooses the key it signs with.', upFirst(svc.p) + ' fixes this, in its signing settings.'], [
        ['An empty p= at ' + name + ' is deliberate. Find which selector ' + svc.t + ' signs ' + d + ' with now.', 'Ask ' + svc.p + ' which key it signs mail from ' + d + ' with now.'],
        ['Publish the record for the current selector if it is not in DNS yet.', 'If it gives you a new DNS setting, ask ' + dnsOwner + ' to add it.'], again]],
      malformed: [[dnsOwner + ' repairs the record.', upFirst(dnsOwner) + ' fixes this.'], [
        ['Copy the key record for ' + (r.s ? 'selector ' + r.s : 'this selector') + ' from ' + svc.t + ' again, whole.', 'Open the settings of ' + svc.p + ' and copy the DKIM value for ' + d + ' again, all of it.'],
        ['Replace the TXT value at ' + name + '. Common faults are a truncated p=, a pasted line break, stray quotation marks, and two records at one name.', 'Ask ' + dnsOwner + ' to replace the value, with no extra spaces, quotation marks, or line breaks.'], again]],
      'too-short': [[svc.t + ' generates the key, and ' + dnsOwner + ' publishes it.', upFirst(svc.p) + ' makes a new key, and ' + dnsOwner + ' adds it.'], [
        ['Generate a 2048-bit RSA key at ' + svc.t + ' under a new selector. RFC 8301 3.2 says signers SHOULD use at least 2048 bits.', 'Ask ' + svc.p + ' to make a new, longer key for ' + d + '.'],
        ['Publish the new record, then retire ' + name + '.', 'Ask ' + dnsOwner + ' to add the new DNS setting it gives you.'], again]],
      'body-mismatch': [['Whoever runs the systems between ' + svc.t + ' and the mailbox.', upFirst(mailOwner) + ' can find what changed it.'], [
        ['Look for anything that edits the body after ' + svc.t + ' signs it: a gateway footer, a disclaimer, or link rewriting.', 'Ask ' + mailOwner + ' whether anything adds a footer, a disclaimer, or tracking links after messages leave ' + svc.p + '.'], moved, direct]],
      'header-changed': [['Whoever runs the systems between ' + svc.t + ' and the mailbox.', upFirst(mailOwner) + ' can find what changed it.'], [
        ['Look for anything that rewrites a field in h= after ' + svc.t + ' signs it, such as a subject tag or a From rewrite.', 'Ask ' + mailOwner + ' whether anything changes the subject or the From line after messages leave ' + svc.p + ', such as a tag added to the subject.'], moved, direct]],
      'key-mismatch': [fromSvc, [
        ['Get the key ' + svc.t + ' signs ' + (r.s ? 'selector ' + r.s : 'this selector') + ' with now.', 'Ask ' + svc.p + ' for its current DKIM setting for ' + d + '.'],
        ['Compare its p= with the record at ' + name + ' and replace the stale one. A key rotated after this message was sent gives the same result.', 'Ask ' + dnsOwner + ' to compare it with the DNS setting for ' + d + ', and to replace the value if they differ.'], again]],
      'ed25519-fail': [['Start with the key, then the path.', 'Start with ' + svc.p + '.'], [
        ['Compare the p= at ' + name + ' with the key ' + svc.t + ' signs with.', 'Ask ' + svc.p + ' for its current DKIM setting for ' + d + ', and compare it with the DNS setting.'],
        ['If they match, look for anything that edits the message after signing.', 'If they match, ask ' + mailOwner + ' whether anything changes messages after they are sent.']]],
    }[kind];
    const who = W ? say(state, upFirst(W[0][0]), W[0][1], src) : null;
    const steps = W ? W[1].map(x => say(state, x[0], x[1], src)) : [];

    // A working key under 2048 bits is a caveat, not a failure.
    const notes = [];
    if (r.k === 'rsa' && r.bits >= 1024 && r.bits < 2048 && ['pass', 'pass-now', 'no-body'].includes(kind)) notes.push(say('caveat', 'The RSA key at ' + name + ' is ' + r.bits + ' bits. RFC 8301 3.2 says signers SHOULD use RSA keys of at least 2048 bits.', 'The key works, but it is shorter than mail systems now recommend. Ask ' + svc.p + ' for a longer one.', src));

    // Plain values for the Technical details fold.
    const facts = [];
    if (r.name) facts.push(['Key name', r.name]);
    if (r.dns) facts.push(['Lookup', dnsT + (r.dns.cname.length ? ', through CNAME ' + r.dns.cname.join(', then ') : '') + (r.dns.records > 1 ? ', ' + r.dns.records + ' TXT records' : '')]);
    if (r.k) facts.push(['Key', (r.k === 'ed25519' ? 'k=ed25519' : 'k=rsa, ' + r.bits + ' bits') + (r.testing ? ', t=y' : '')]);
    if (r.a) facts.push(['Signature', 'a=' + r.a + (r.c ? ', c=' + r.c : '') + (r.l !== null && r.l !== undefined ? ', l=' + r.l : '')]);
    if (r.listed) facts.push(['Signed fields', r.signedCount + ' of the ' + r.listed + ' names in h= are present']);
    if (r.body) facts.push(['Body hash', r.body.matches ? 'matches bh=' : r.body.short ? 'body shorter than l=' : 'computed ' + r.body.computed + ', which is not bh=']);

    return { signature: r.signature, d: r.d, s: r.s, outcome: r.outcome, kind, state, cause, received: got, word: KEY_WORD[kind] || (cause ? 'Cause found' : 'Not checked'), line, recorded, who, steps, notes, facts, src };
  }

  // The ARC part of the signature check (RFC 8617 5.2): every ARC-Seal,
  // and the ARC-Message-Signature of the newest set. A chain that verifies
  // shows which sealers wrote it. Whether a sealer's record is believed is
  // the receiver's choice, and this never says it is. Like a DKIM result,
  // a failure on pasted text is could not confirm, and a recorded pass
  // that fails today is unknown.
  const ARC_WORD = { intact: 'Checks out', 'intact-now': 'Checks out today', 'intact-headers': 'Partly checked', broken: 'Doesn\'t check out', 'passed-then': 'Doesn\'t check out today', key: 'Key missing', pasted: 'Could not confirm', 'no-answer': 'No answer', 'not-checked': 'Not checked', incomplete: 'Not checked' };
  function arcCheckOf(ctx, check) {
    const a = check && check.arc;
    if (!a || !ctx.auth.arc.present) return null;
    const { auth, receiver } = ctx;
    const rcv = plainReceiver(receiver), Rcv = upFirst(rcv);
    const src = uniq(auth.arc.instances.flatMap(x => x.src));
    const got = auth.arcResult ? auth.arcResult.result : '';
    const recorded = auth.primary < 0 ? say('unknown', 'No receiver\'s Authentication-Results is in these headers, so no ARC result from delivery exists.', 'These headers hold no record from a receiving mail system for the forwarding record.', [])
      : !got ? say('unknown', receiver + ' recorded no arc= result at delivery.', Rcv + ' recorded no result for the forwarding record when the message arrived.', src)
        : say(HA.auth.resultState(got), receiver + ' recorded arc=' + got + ' at delivery.', Rcv + ' recorded that the forwarding record ' + ({ pass: 'checked out', fail: 'did not check out' }[got] || 'could not be checked') + ' when the message arrived.', auth.arcResult.src);
    const paste = check.source !== 'file';
    const facts = [], notes = [];
    const out = (kind, state, tech, plain) => ({ kind, state, word: ARC_WORD[kind], recorded, line: say(state, tech, plain, src), notes, facts, src });
    if (!a.complete) return out('incomplete', 'unknown', 'The ARC sets in these headers are not a whole chain: a part is missing, repeated, or out of order. No seal was verified.', 'The forwarding record in these headers is incomplete, so it was not checked.');

    const n = a.sets.length, last = a.sets[n - 1];
    const partT = (x) => (x.part === 'seal' ? 'ARC-Seal' : 'ARC-Message-Signature') + ' i=' + x.i + ' (d=' + (x.d || 'unnamed') + (x.s ? ' s=' + x.s : '') + ')';
    const OUT_T = { pass: 'verifies', 'no-body': 'verifies over the header, body not compared', 'body-mismatch': 'body hash differs', 'header-changed': 'signed data changed', 'key-mismatch': 'not this key\'s signature', 'ed25519-fail': 'does not verify', 'no-key': 'no key in DNS', revoked: 'key revoked', malformed: 'key record malformed', 'too-short': 'key under 1024 bits', 'dns-failed': 'no answer', sha1: 'rsa-sha1, not checked', 'unknown-alg': 'unknown algorithm', incomplete: 'tags missing', unsupported: 'no Ed25519 in this browser' };
    for (const set of a.sets) facts.push(['Set i=' + set.i, 'seal d=' + set.seal.d + ' s=' + set.seal.s + ': ' + (OUT_T[set.seal.outcome] || set.seal.outcome) + '. Message signature d=' + set.ams.d + ' s=' + set.ams.s + ': ' + (OUT_T[set.ams.outcome] || set.ams.outcome) + '.']);
    // What the chain rests on: every seal, and the newest message signature.
    const needed = a.sets.map(x => x.seal).concat([last.ams]);
    const find = (list) => needed.find(x => list.includes(x.outcome));
    const who = (x) => x.d || 'an unnamed service';

    // An older message signature that no longer verifies is expected.
    const stale = a.sets.slice(0, -1).map(x => x.ams).filter(x => TEXT_FAILS.includes(x.outcome));
    if (stale.length && !paste) notes.push(say('unknown', joinList(stale.map(partT), 'and') + ' no longer ' + (stale.length === 1 ? 'verifies' : 'verify') + '. RFC 8617 5.2 requires only the newest ARC-Message-Signature to validate, since a later hop may change the message.', 'An earlier service\'s signature over the message no longer matches. That is normal once a later service changes the message, as a mailing list does.', stale.flatMap(x => x.src)));

    let x;
    if ((x = find(['dns-failed']))) return out('no-answer', 'unknown', 'The TXT query for ' + x.name + ' over DNS over HTTPS got no answer, so the chain was not verified.', 'The lookup got no answer, so the forwarding record was not checked. Try again in a minute.');
    if ((x = find(['sha1', 'unknown-alg', 'incomplete', 'unsupported']))) return out('not-checked', 'unknown', partT(x) + ' was not verified: ' + OUT_T[x.outcome] + '. The chain is not judged without it.', 'Part of the forwarding record is signed in a way this page does not check, so it was not judged.');
    if ((x = find(KEY_FAILS))) return out('key', got === 'pass' ? 'unknown' : 'caveat', partT(x) + ' cannot be verified today: ' + OUT_T[x.outcome] + ' at ' + x.name + '. RFC 8617 5.2 fails a chain whose seal does not validate.' + (got === 'pass' ? ' ' + receiver + ' recorded arc=pass at delivery, when the key may still have been published.' : ''),
      'The forwarding record cannot be confirmed today. The key that ' + who(x) + ' signed its part with is no longer published.' + (got === 'pass' ? ' ' + Rcv + ' confirmed it when the message arrived.' : ''));
    if ((x = find(TEXT_FAILS))) {
      const what = x.part === 'seal' ? 'The data it covers, the ARC sets up to i=' + x.i + ', is not what ' + who(x) + ' sealed' + (x.outcome === 'key-mismatch' ? ', or the key in DNS is not the one that sealed' : '') + '.'
        : (x.outcome === 'body-mismatch' ? 'The body hash differs from bh=' : 'A field in h= changed, or the key differs') + ', so the message is not as ' + who(x) + ' last saw it.';
      if (paste) return out('pasted', 'unknown', 'Verification from pasted text did not succeed, which a paste can cause by itself. Seen here: ' + partT(x) + ' does not verify. Only the message file gives a firm result.', 'Copying can change spaces, so this check could not confirm the forwarding record from pasted text. Drop the message file on the box for a firm answer.');
      if (got === 'pass') return out('passed-then', 'unknown', receiver + ' recorded arc=pass at delivery. Seen today: ' + partT(x) + ' does not verify. ' + what + ' This copy or the key may differ from what the receiver saw, and this page does not say which.', Rcv + ' recorded that the forwarding record checked out when the message arrived, but it does not check out today. This page cannot show what changed since then.');
      return out('broken', 'fail', partT(x) + ' does not verify today. ' + what + ' RFC 8617 5.2 fails the chain.', 'The forwarding record does not check out. The part signed by ' + who(x) + ' no longer matches the message, so what it says happened before the forward cannot be relied on.');
    }
    const sealers = joinList(Array.from(new Set(a.sets.map(s => s.seal.d))), 'and');
    const trust = ' That shows which sealers wrote the chain. Whether a sealer\'s record is believed is the receiver\'s choice.';
    const trustP = ' That shows who handled the message, not whether a mail system trusts them.';
    const headT = (n === 1 ? 'The ARC-Seal' : 'All ' + numWord(n) + ' ARC-Seals') + ' and the ARC-Message-Signature of the newest set (i=' + n + ') verify against the keys published by ' + sealers + ' (RFC 8617 5.2).';
    if (last.ams.outcome === 'no-body') return out('intact-headers', 'caveat', headT.replace('verify against', 'verify over the header against') + ' ' + (check.truncated ? 'The file is larger than this page reads' : 'No body followed the headers') + ', so bh= of the newest set was not compared.' + trust, 'The forwarding record is intact as far as it could be checked. The message text was not included, so that part was not compared. Drop the whole message file on the box to check it.');
    if (got === 'fail') return out('intact-now', 'caveat', headT + ' ' + receiver + ' recorded arc=' + got + ' at delivery, and this page does not say what differed.' + trust, 'The forwarding record checks out today: each service that passed the message along signed its part, and the signatures match. ' + Rcv + ' recorded otherwise when the message arrived. This page cannot show what was different then.');
    return out('intact', 'pass', headT + trust, 'The forwarding record checks out: each service that passed the message along signed its part, and the signatures match.' + trustP);
  }

  function keyCheckOf(ctx, check) {
    if (!check || !Array.isArray(check.results)) return null;
    const arc = arcCheckOf(ctx, check);
    if (!check.results.length && !arc) return null;
    const rcv = plainReceiver(ctx.receiver);
    const intro = say('unknown',
      'Checked ' + check.day + ' from ' + (check.source === 'file' ? 'the message file' : 'the pasted text') + '. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results ' + ctx.receiver + ' recorded at delivery are a separate fact and are not changed by this check.',
      'Checked today, ' + check.day + '. What ' + rcv + ' recorded when the message arrived is shown separately.', []);
    return { at: check.at, day: check.day, source: check.source === 'file' ? 'file' : 'paste', intro, results: check.results.filter(r => ctx.auth.signatures[r.signature]).map(r => keyResult(r, ctx, check)), arc };
  }

  // The record check the reader starts with a button (dnsrecords.js). It
  // looks up the DMARC record that covers the From domain and the SPF
  // record of the domain SPF checked, as they stand today, and evaluates
  // both for this message. What the receiver recorded at delivery and
  // what the lookup found are two facts, side by side, and where they
  // disagree the page gives no reason. The words on the button live here
  // so the Simple word test reads them.
  const REC_UI = {
    go: 'Look up the DNS settings',
    again: 'Look up again',
    under: 'This looks up the DMARC setting, the list of approved servers (SPF), the brand logo setting (BIMI), and the sending server\'s name as they stand today.',
    busy: 'Looking up the DNS settings.',
    arrived: 'When the message arrived',
    today: 'Looked up today',
    who: 'Who fixes it',
    dmarc: 'The DMARC setting',
    spf: 'The list of approved servers (SPF)',
    bimi: 'The brand logo setting (BIMI)',
    ptr: 'The sending server\'s name (reverse DNS)',
  };
  // On a built-in sample neither lookup runs, so the finding carries one
  // line near its end in place of both sections.
  const SAMPLE_UI = { checks: 'The signature check and the DNS settings lookup run on your own messages, not on the samples.' };
  const POLICY_PLAIN = { none: 'watch only (none)', quarantine: 'send failures to spam (quarantine)', reject: 'refuse failures (reject)' };

  function recDmarc(ctx, check) {
    const { auth, alignment, receiver } = ctx;
    const w = check.dmarc;
    if (!w) return null;
    const from = alignment.from, fd = from.domain, dm = auth.dmarc;
    const rcv = plainReceiver(receiver), Rcv = upFirst(rcv);
    const src = uniq(from.src.concat(dm.src));
    const dnsOwner = 'whoever manages the DNS for ' + (w.source || fd);
    const stepWord = { record: 'a record', none: 'no record', multiple: 'more than one record', failed: 'no answer' };
    const facts = [];
    const notes = [];
    let kind, state, word, line, who = null;

    // What the receiver recorded at delivery.
    const was = dm.policy.p;
    const recorded = auth.primary < 0 ? say('unknown', 'No receiver\'s Authentication-Results is in these headers, so no DMARC result from delivery exists.', 'These headers hold no record from a receiving mail system for the sender check (DMARC).', [])
      : !dm.reported ? say('unknown', receiver + ' recorded no DMARC result at delivery.', Rcv + ' recorded no result for the sender check (DMARC) when the message arrived.', src)
        : say(dm.state, receiver + ' recorded dmarc=' + dm.result + (was ? ' with p=' + was + (dm.policy.sp ? ' and sp=' + dm.policy.sp : '') : ' and quoted no policy') + ' for ' + (dm.headerFrom || fd) + ' at delivery.',
          Rcv + ' recorded that the message ' + ({ pass: 'passed', fail: 'failed' }[dm.result] || 'got no clear result from') + ' the sender check (DMARC)' + (POLICY_PLAIN[was] ? ', and read the DMARC setting as ' + POLICY_PLAIN[was] : '') + ' when it arrived.', src);

    const walked = w.steps.map(s => '_dmarc.' + s.domain + ' ' + stepWord[s.status]).join(', ');
    facts.push(['Tree walk', walked]);
    if (w.org) facts.push(['Organizational domain', w.org + ({ 'psd-n': ', from psd=n', 'psd-y': ', one label below a psd=y record', 'fewest-labels': ', the record with the fewest labels', 'no-record': ', no record found' }[w.how] || '')]);

    if (!w.source && (w.incomplete || w.ownStatus === 'failed')) {
      kind = 'no-answer'; state = 'unknown'; word = 'No answer';
      line = say('unknown', 'A TXT query in the tree walk from _dmarc.' + fd + ' got no answer over DNS over HTTPS, so the walk is incomplete and no policy is stated.', 'The lookup got no answer, so this check did not run. Try again in a minute.', src);
    } else if (!w.source && w.ownStatus === 'multiple') {
      kind = 'multiple'; state = 'fail'; word = 'Set up wrong';
      line = say('fail', '_dmarc.' + fd + ' returns more than one DMARC record. RFC 9989 4.10 has a receiver discard all of them, so no policy applies to ' + fd + ' today.', fd + ' has more than one DMARC setting today. Mail systems ignore all of them when that happens, so ' + fd + ' is not protected.', src);
      who = say('fail', upFirst(dnsOwner) + ' removes every DMARC record at _dmarc.' + fd + ' but one.', upFirst(dnsOwner) + ' fixes this, by deleting the extra DMARC settings so one is left.', src);
    } else if (!w.source) {
      kind = 'none'; state = was ? 'caveat' : 'unknown'; word = 'No setting';
      line = say(state, 'No DMARC record covers ' + fd + ' today. The tree walk (RFC 9989 4.10) asked ' + numWord(w.steps.length) + ' name' + (w.steps.length === 1 ? '' : 's') + ', from _dmarc.' + fd + ' up, and found no usable record.' + (was ? ' ' + receiver + ' recorded p=' + was + ' at delivery, and this page does not say what changed.' : ''),
        fd + ' has no DMARC setting today, so mail systems are not told what to do with mail that fails the sender check.' + (was ? ' ' + Rcv + ' read one when the message arrived. This page cannot show what changed.' : ''), src);
    } else {
      const t = w.tags;
      const inherited = w.source !== HA.psl.lookup(fd).key;
      facts.unshift(['Record name', '_dmarc.' + w.source], ['Record', w.record], ['Applies', w.applied + '=' + w.policy], ['Modes', 'adkim=' + t.adkim + (t.adkimSet ? '' : ' (default)') + ', aspf=' + t.aspf + (t.aspfSet ? '' : ' (default)')]);
      // Alignment under the modes the record sets, with each organizational
      // domain from its own tree walk. A walk that got no answer leaves the
      // suffix list's reading in place.
      const key = (d) => HA.psl.lookup(d).key;
      const fk = key(fd);
      const orgOf = (d) => check.orgs && check.orgs[key(d)];
      const rows = alignment.rows.filter(r => r.passed && r.domain).map((r) => {
        const mode = r.kind === 'dkim' ? t.adkim : t.aspf;
        const exact = key(r.domain) === fk;
        const fo = orgOf(fd), ro = orgOf(r.domain);
        const sameOrg = fo && ro ? fo === ro : r.relaxed;
        return { r, mode, exact, sameOrg, ok: exact || (mode === 'r' && sameOrg), name: (r.kind === 'dkim' ? 'DKIM d=' : 'SPF ') + r.domain };
      });
      const ok = rows.filter(x => x.ok);
      const comp = auth.computed.result;
      const near = rows.filter(x => !x.ok && x.sameOrg && x.mode === 's');
      const modesT = 'adkim=' + t.adkim + ' and aspf=' + t.aspf;
      const head = 'The DMARC record for ' + fd + ' today is at _dmarc.' + w.source + (inherited ? ', its organizational domain by the tree walk (RFC 9989 4.10)' : '') + ', and ' + w.applied + '=' + w.policy + ' applies, with ' + modesT + '.';
      const headP = 'Today the DMARC setting for ' + fd + ' is ' + POLICY_PLAIN[w.policy] + '.' + (inherited ? ' It comes from ' + w.source + ', the main domain.' : '');
      if (comp === 'none') {
        kind = 'found'; state = 'unknown'; word = 'Found';
        line = say('unknown', head, headP, src);
      } else if (ok.length) {
        kind = comp === 'pass' ? 'match' : 'match-now'; state = comp === 'pass' ? 'pass' : 'caveat'; word = comp === 'pass' ? 'Matches' : 'Matches today';
        const exactOnly = ok.every(x => x.mode === 's');
        line = say(state, head + ' Under those modes DMARC computes to pass through ' + joinList(ok.map(x => x.name), 'and') + '.' + (comp === 'pass' ? '' : ' Relaxed alignment from this page\'s suffix list computed fail: the tree walk puts the organizational domain elsewhere.'),
          headP + (exactOnly ? ' It asks for an exact domain match, and this message matches exactly.' : ' It allows a close domain match, and this message matches.') + (comp === 'pass' ? '' : ' The headers alone had suggested it would not.'), src);
      } else if (comp === 'pass') {
        kind = near.length ? 'strict' : 'org-moved'; state = 'fail'; word = 'Fails today';
        line = near.length
          ? say('fail', head + ' ' + joinList(near.map(x => x.name), 'and') + ' passed and shares an organizational domain with ' + fd + ', but ' + (near.some(x => x.r.kind === 'dkim') ? 'adkim=s' : 'aspf=s') + ' requires the same name, so nothing aligns and DMARC computes to fail under the published modes.',
            headP + ' It asks for an exact domain match. This message was vouched for by ' + joinList(Array.from(new Set(near.map(x => x.r.domain))), 'and') + ', which is close but not exact, so it fails the sender check (DMARC) under today\'s setting.', src)
          : say('fail', head + ' The tree walk puts ' + fd + ' under the organizational domain ' + (orgOf(fd) || 'it could not determine') + ' and ' + joinList(rows.map(x => x.name + ' under ' + (orgOf(x.r.domain) || 'one it could not determine')), 'and') + ', so no passing identifier aligns and DMARC computes to fail. This page\'s suffix list had computed a relaxed pass.',
            headP + ' Looked up today, the domains in this message do not belong to the same organization, so it fails the sender check (DMARC).', src);
        if (near.length) who = say('fail', upFirst(dnsOwner) + ' sets the alignment mode, and ' + ctx.svc.t + ' chooses the domain it signs or bounces with. Either sign with d=' + fd + ' itself or publish the relaxed mode.', upFirst(dnsOwner) + ' can loosen the setting to allow a close match, or ' + ctx.svc.p + ' can sign as ' + fd + ' exactly.', src);
      } else {
        kind = 'found'; state = 'unknown'; word = 'Found';
        line = say('unknown', head + ' Under those modes no passing identifier aligns with ' + fd + ', as the headers already showed.', headP + ' Looking it up does not change the result for this message.', src);
      }
      // The policy the receiver quoted against the one that applies today.
      const wasFor = w.applied === 'p' ? was : dm.policy.sp || was;
      if (wasFor && POLICIES_SET.has(wasFor) && wasFor !== w.policy) {
        if (state === 'pass' || state === 'unknown') { state = 'caveat'; word = 'Changed'; }
        notes.push(say('caveat', receiver + ' quoted ' + (w.applied === 'p' || !dm.policy.sp ? 'p=' : 'sp=') + wasFor + ' at delivery, and ' + w.applied + '=' + w.policy + ' applies today. This page does not say what changed in between.', Rcv + ' read the DMARC setting as ' + POLICY_PLAIN[wasFor] + ' when the message arrived, and today it is ' + POLICY_PLAIN[w.policy] + '. This page cannot show when it changed.', src));
      }
      if (t.pBad) notes.push(say('caveat', 'The record\'s p= is ' + (t.pWas ? t.pWas + ', which is not a policy' : 'missing') + '. RFC 9989 4.7 has a receiver read it as p=none because rua= is present.', 'The DMARC setting is written wrong, so mail systems treat it as watch only (none). Ask ' + dnsOwner + ' to correct it.', src));
      if (t.t === 'y') notes.push(say('caveat', 'The record carries t=y, the test mode of RFC 9989 4.7, which asks receivers not to apply the stated policy in full.', 'The DMARC setting is marked as a test, so mail systems may go easier on failures than it says.', src));
      if (t.pct && t.pct !== '100') notes.push(say('caveat', 'The record carries pct=' + t.pct + '. RFC 9989 removed the pct tag, so a receiver that follows it ignores the value.', 'The DMARC setting uses an older option (pct) that newer mail systems ignore.', src));
      if (!t.rua) notes.push(say('caveat', 'The record has no rua=, so no receiver sends aggregate reports for ' + w.source + '.', 'The DMARC setting names no address for reports, so nobody sees who sends mail as ' + fd + '.', src));
      const listOrg = HA.psl.lookup(fd).orgKey;
      if (w.org && listOrg && w.org !== listOrg) notes.push(say('unknown', 'The tree walk gives the organizational domain ' + w.org + ', and this page\'s suffix list gave ' + listOrg + '. Receivers that follow RFC 9989 use the tree walk.', 'Looked up today, the sender\'s organization begins at ' + w.org + ', not where the headers alone suggested.', src));
      if (w.incomplete) notes.push(say('unknown', 'One query in the tree walk got no answer, so a record at that name is not ruled out.', 'One lookup got no answer, so part of this result is a best reading.', src));
    }
    return { key: 'dmarc', title: REC_UI.dmarc, domain: fd, policy: w.policy || '', kind, state, word, recorded, line, who, notes, facts, src, known: kind !== 'no-answer' && !w.incomplete };
  }
  const POLICIES_SET = new Set(['none', 'quarantine', 'reject']);

  function recSpf(ctx, check) {
    const { auth, receiver, svc } = ctx;
    const s = check.spf;
    if (!s) return null;
    const row = auth.spf;
    const sd = row.domain || s.domain, got = row.result || '';
    const rcv = plainReceiver(receiver), Rcv = upFirst(rcv);
    const src = row.src;
    const ip = s.ip;
    const moved = !!(ctx.fw && ctx.fw.yes) || !!(ctx.list && ctx.list.take);
    const dnsOwner = 'whoever manages the DNS for ' + sd;
    const notes = [];
    let kind = s.result, state, word, line, who = null;

    const recorded = auth.primary < 0 && !got ? say('unknown', 'No receiver\'s SPF result is in these headers.', 'These headers hold no record from a receiving mail system for the list of approved servers (SPF).', [])
      : !got ? say('unknown', receiver + ' recorded no SPF result at delivery.', Rcv + ' recorded no result for the list of approved servers (SPF) when the message arrived.', src)
        : say(HA.auth.resultState(got), receiver + ' recorded spf=' + got + ' for ' + sd + (ip ? ' from ' + ip : '') + ' at delivery.',
          Rcv + ({ pass: ' recorded that the sending server was on the list of approved servers for ' + sd, fail: ' recorded that the sending server was not on the list of approved servers for ' + sd, softfail: ' recorded that the sending server was not on the list of approved servers for ' + sd, none: ' found no list of approved servers for ' + sd }[got] || ' could not get a clear answer from the list of approved servers for ' + sd) + ' when the message arrived.', src);

    const where = s.at && s.at !== s.domain ? ' in the record at ' + s.at + (s.path && s.path.length > 1 ? ', reached through ' + s.path.slice(1).concat([s.at]).join(', then ') : '') : '';
    const used = ' The evaluation used ' + (s.lookups ? numWord(s.lookups) : 'none') + ' of the 10 DNS lookups RFC 7208 4.6.4 allows.';
    const differs = (now) => got && got !== now;
    const fixWho = () => say('fail', upFirst(dnsOwner) + ' publishes the SPF record, and ' + svc.t + ' documents the term to add.', upFirst(dnsOwner) + ' fixes this, with the setting from ' + svc.p + '.', src);
    const P_ERR = {
      multiple: [sd + ' publishes ' + numWord(s.count || 2) + ' SPF records today. RFC 7208 4.5 makes more than one a permerror.', sd + ' has more than one list of approved servers today. Mail systems treat that as an error, so the check fails. Ask ' + dnsOwner + ' to merge them into one.'],
      syntax: ['The SPF record at ' + s.at + ' does not parse: ' + (s.detail || 'a term is not valid') + '. RFC 7208 4.6 makes that a permerror.', 'The list of approved servers for ' + s.at + ' is written wrong, so mail systems cannot read it. Ask whoever manages the DNS for ' + s.at + ' to correct it.'],
      lookups: ['Evaluating the SPF record for ' + sd + ' reaches the limit of 10 DNS lookups (RFC 7208 4.6.4) before any term matches ' + ip + ', which is a permerror.', 'The list of approved servers for ' + sd + ' points to too many other lists. Mail systems stop after 10 lookups and treat the check as an error. Ask ' + dnsOwner + ' to shorten it.'],
      voids: ['More than two lookups in the SPF record for ' + sd + ' returned no data. RFC 7208 4.6.4 makes that a permerror.', 'The list of approved servers for ' + sd + ' points to names that no longer exist, and mail systems treat that as an error. Ask ' + dnsOwner + ' to remove them.'],
      'include-none': [(s.term || 'A term') + ' in the SPF record at ' + s.at + ' names ' + (s.name || 'a domain') + ', which publishes no SPF record. RFC 7208 5.2 makes that a permerror.', 'The list of approved servers for ' + sd + ' points to another list, at ' + (s.name || 'another domain') + ', that does not exist. Mail systems treat that as an error. Ask ' + dnsOwner + ' to remove it or correct the name.'],
      'mx-count': [(s.term || 'An mx term') + ' in the SPF record at ' + s.at + ' names more than 10 mail exchangers. RFC 7208 4.6.4 makes that a permerror.', 'The list of approved servers for ' + sd + ' names too many mail servers at once, and mail systems treat that as an error. Ask ' + dnsOwner + ' to shorten it.'],
    };
    if (s.result === 'temperror') {
      kind = 'no-answer'; state = 'unknown'; word = 'No answer';
      line = say('unknown', 'A query for ' + (s.name || sd) + ' got no answer over DNS over HTTPS, so SPF was not evaluated.', 'The lookup got no answer, so this check did not run. Try again in a minute.', src);
    } else if (s.result === 'not-evaluated') {
      state = 'unknown'; word = 'Found';
      line = say('unknown', sd + ' publishes an SPF record today. The headers show no client address, so the record was not evaluated.', sd + ' has a list of approved servers today. These headers do not show which server sent the message, so it was not checked against the list.', src);
    } else if (s.result === 'unknown') {
      state = 'unknown'; word = 'Not checked';
      line = say('unknown', (s.term || 'A term') + ' in the SPF record at ' + s.at + ' is ' + (s.why === 'ptr' ? 'a ptr mechanism' : 'a macro') + ', which this page does not evaluate, so no result for ' + ip + ' is computed.', 'The list of approved servers for ' + sd + ' uses a feature this page does not read, so the sending server was not checked against it.', src);
    } else if (s.result === 'pass') {
      state = differs('pass') ? 'caveat' : 'pass'; word = differs('pass') ? 'Listed today' : 'Listed';
      line = say(state, 'Evaluated today (RFC 7208 4), ' + ip + ' passes SPF for ' + sd + ': it matches ' + s.term + where + '.' + used + (differs('pass') ? ' ' + receiver + ' recorded spf=' + got + ' at delivery, and this page does not say what changed.' : ''),
        'The server that sent this message is on the list of approved servers for ' + sd + ' today.' + (differs('pass') ? ' ' + Rcv + ' recorded otherwise when the message arrived. This page cannot show what changed.' : ''), src);
    } else if (s.result === 'none') {
      state = got === 'pass' ? 'caveat' : 'fail'; word = 'No list';
      line = say(state, sd + ' publishes no SPF record today' + (s.why === 'nxdomain' ? ': the name does not exist in DNS' : ': no TXT record there starts with v=spf1') + '.' + (got === 'pass' ? ' ' + receiver + ' recorded spf=pass at delivery, and this page does not say what changed.' : ''),
        sd + ' has no list of approved servers today, so this check cannot pass for it.' + (got === 'pass' ? ' ' + Rcv + ' found one when the message arrived. This page cannot show what changed.' : ''), src);
      if (state === 'fail' && !moved) who = fixWho();
    } else if (s.result === 'permerror') {
      const e = P_ERR[s.why] || ['The SPF record for ' + sd + ' evaluates to permerror.', 'The list of approved servers for ' + sd + ' is set up wrong, so mail systems cannot read it.'];
      state = 'fail'; word = 'Set up wrong'; kind = 'permerror-' + s.why;
      line = say('fail', e[0] + (got === 'pass' ? ' ' + receiver + ' recorded spf=pass at delivery, and this page does not say what changed.' : ''), e[1], src);
    } else {
      // fail, softfail or neutral
      const soft = s.result !== 'fail';
      state = got === 'pass' ? 'caveat' : s.result === 'neutral' ? 'caveat' : 'fail'; word = got === 'pass' ? 'Not listed today' : 'Not listed';
      const top = s.record ? HA.dnsrecords.spfParse(s.record).terms.filter(t => t.kind !== 'all').map(t => t.text) : [];
      line = say(state, 'Evaluated today (RFC 7208 4), SPF for ' + sd + ' returns ' + s.result + ' for ' + ip + (s.term ? ': the first term that matches is ' + s.term + where : ': no term matches') + '.' + used + (top.length ? ' The record authorizes ' + joinList(top.slice(0, 8), 'and') + (top.length > 8 ? ', and more' : '') + '.' : '') + (got === 'pass' ? ' ' + receiver + ' recorded spf=pass at delivery, and this page does not say what changed.' : ''),
        'The server that sent this message is not on the list of approved servers for ' + sd + ' today.' + (soft && s.result === 'softfail' ? ' The list asks mail systems to treat that as suspicious instead of refusing the message.' : '') + (got === 'pass' ? ' ' + Rcv + ' recorded that it was when the message arrived. This page cannot show what changed.' : '') + (moved && got !== 'pass' ? ' A forward or a mailing list sends from its own server, so this is expected for mail that was passed along.' : ''), src);
      if (state === 'fail' && !moved) who = say('fail', upFirst(dnsOwner) + ' adds the term ' + svc.t + ' documents to the SPF record, if ' + ip + ' is a server that should send for ' + sd + '.', upFirst(dnsOwner) + ' fixes this, by adding ' + svc.p + ' to the list, if that server should be sending mail for ' + sd + '.', src);
    }
    const facts = [['Domain', sd]];
    if (ip) facts.push(['Address', ip]);
    if (s.record) facts.push(['Record', s.record]);
    if (s.visited && s.visited.length > 1) facts.push(['Records read', s.visited.map(v => v.domain).join(', ')]);
    if (!['not-evaluated', 'temperror'].includes(s.result)) facts.push(['Result today', s.result + (s.term ? ', from ' + s.term + (s.at && s.at !== s.domain ? ' at ' + s.at : '') : '')], ['DNS lookups', s.lookups + ' of 10' + (s.voids ? ', ' + s.voids + ' void' : '')]);
    return { key: 'spf', title: REC_UI.spf, domain: sd, kind, state, word, recorded, line, who, notes, facts, src, known: !['no-answer', 'unknown'].includes(kind) };
  }

  // BIMI as published today. The logo and the certificate are named, never
  // fetched, so the page cannot say a logo shows.
  function recBimi(ctx, check) {
    const b = check.bimi;
    if (!b) return null;
    const fd = ctx.alignment.from.domain;
    const src = ctx.alignment.from.src.concat(b.selSrc || []);
    const owner = 'whoever manages the DNS for ' + b.domain;
    const pol = check.dmarc && check.dmarc.policy ? check.dmarc.policy : '';
    const enforced = pol === 'quarantine' || pol === 'reject';
    const at = b.fallback ? ' Nothing is published at ' + b.first + ', so this is the record of ' + b.domain + '.' : '';
    const atP = b.fallback ? ' It comes from ' + b.domain + ', since ' + fd + ' has none of its own.' : '';
    const sel = b.fromField ? ' The message names the selector ' + b.selector + ' in BIMI-Selector.' : '';
    const notes = [], facts = [['Name asked', b.name]];
    if (b.record) facts.push(['Record', b.record]);
    let state, word, kind = b.status, line, who = null;
    if (b.status === 'failed') {
      state = 'unknown'; word = 'No answer';
      line = say('unknown', 'The query for ' + b.name + ' got no answer, so a BIMI record is not ruled out.', 'The lookup got no answer, so this page can\'t say whether a brand logo is set up.', src);
    } else if (b.status === 'none') {
      state = 'unknown'; word = 'Not set up';
      line = say('unknown', 'No BIMI record is published at ' + b.name + (b.first ? ' or ' + b.first : '') + '.' + sel + ' BIMI is optional, and without it no mailbox shows a brand logo from DNS.', fd + ' has no brand logo setting (BIMI). It\'s optional. Without it, mailboxes that show logos won\'t show one for ' + fd + '.', src);
    } else if (b.status === 'multiple') {
      state = 'fail'; word = 'Written wrong';
      line = say('fail', 'More than one BIMI record is published at ' + b.name + ', which receivers treat as no record.' + sel, fd + ' has more than one brand logo setting (BIMI), so mailboxes ignore them all.', src);
      who = say('fail', upFirst(owner) + ' removes every BIMI record at ' + b.name + ' but one.', upFirst(owner) + ' fixes this, by deleting the extra settings so one is left.', src);
    } else if (b.status === 'declined') {
      state = 'unknown'; word = 'Turned off';
      line = say('unknown', 'The BIMI record at ' + b.name + ' has empty l= and a=, which declines BIMI for the domain.' + at + sel, fd + ' has a brand logo setting (BIMI) that says not to show a logo.' + atP, src);
    } else {
      line = say(enforced ? 'pass' : 'caveat', 'A BIMI record is published at ' + b.name + (b.l ? ', with the logo at ' + b.l : ', with no logo l=') + (b.a ? ' and a mark certificate at ' + b.a : ' and no certificate a=') + '.' + at + sel + ' The logo and the certificate were not fetched.',
        fd + ' has a brand logo setting (BIMI)' + (b.a ? ' with a certificate for the logo' : ' without a certificate') + '.' + atP + ' This page didn\'t open the logo or check the certificate.', src);
      state = enforced ? 'pass' : 'caveat';
      word = enforced ? 'Set up' : 'Set up, not in force';
      if (b.l) facts.push(['Logo', b.l]);
      if (b.a) facts.push(['Certificate', b.a]);
      if (!enforced) {
        notes.push(say('caveat', 'BIMI asks for DMARC at p=quarantine or p=reject, and ' + (pol ? 'the policy today is ' + pol : 'no DMARC policy was found today') + ', so receivers show no logo.', 'A brand logo needs the sender check (DMARC) set to send failures to spam or refuse them. ' + (pol ? 'Today it\'s set to watch only, so no logo shows.' : 'No DMARC setting was found, so no logo shows.'), src));
        who = say('caveat', upFirst(owner) + ' moves the DMARC record to p=quarantine or p=reject once every legitimate sender passes.', upFirst(owner) + ' can fix this, by making the DMARC setting stricter once every service that sends for ' + fd + ' passes.', src);
      }
      if (!b.a) notes.push(say('caveat', 'Gmail and Apple Mail show a BIMI logo only with a mark certificate (VMC or CMC) named in a=.', 'Gmail and Apple Mail show a logo only when the setting lists a certificate for it.', src));
    }
    return { key: 'bimi', title: REC_UI.bimi, domain: b.domain, kind, state, word, recorded: say('unknown', 'Receivers record BIMI in their own fields, if at all, and these headers are not read for it.', 'The headers don\'t show whether a logo was shown when the message arrived.', []), line, who, notes, facts, src, known: b.status !== 'failed' };
  }

  // The receiver's iprev result (RFC 8601 2.7.3), as a fact from delivery.
  // A fail is a caveat, never a fail: it does not touch DMARC. For mail
  // that was forwarded or came through a list, the server it names is
  // the forwarder's.
  const IPREV_PLAIN = {
    pass: ' checked the sending server\'s name (reverse DNS) when the message arrived, and it led back to the server\'s address.',
    fail: ' found that the sending server had no name (reverse DNS), or a name that didn\'t lead back to its address, when the message arrived.',
  };
  function iprevSay(auth, receiver, via) {
    const x = auth.iprev;
    if (!x) return null;
    const Rcv = upFirst(plainReceiver(receiver));
    const who = x.ip ? ' for ' + x.ip + (x.name ? ' (' + x.name + ')' : '') : x.name ? ' for ' + x.name : '';
    const T = {
      pass: ': the client\'s PTR name resolved back to the connecting address',
      fail: ': the connecting address had no PTR record, or its PTR name did not resolve back to it',
      temperror: ': a DNS lookup failed for a reason that may not last',
      permerror: ': the reverse DNS answer could not be used',
    };
    const state = x.result === 'pass' ? 'pass' : x.result === 'fail' ? 'caveat' : 'unknown';
    const moved = via ? ' The message came through a ' + (via === 'list' ? 'mailing list' : 'forward') + ', so this is the ' + (via === 'list' ? 'list\'s' : 'forwarder\'s') + ' server.' : '';
    const rules = x.result === 'fail' && !via ? ' Google\'s sender guidelines ask for valid forward and reverse DNS on every sending address.' : '';
    return say(state, receiver + ' recorded iprev=' + x.result + who + ' at delivery' + (T[x.result] || ', a result this page does not read') + ' (RFC 8601 2.7.3).' + rules + moved,
      Rcv + (IPREV_PLAIN[x.result] || ' couldn\'t check the sending server\'s name (reverse DNS) when the message arrived.') + (rules ? ' Gmail asks every sending server to have one that does.' : '') + (via ? ' The message was passed on, so this is the server that passed it on.' : ''), x.src);
  }

  // Reverse DNS for the address the receiver saw, and whether its name
  // leads back to that address (forward confirmed).
  function recPtr(ctx, check) {
    const p = check.ptr;
    if (!p || !ctx.chain) return null;
    const hop = ctx.chain.hops[ctx.chain.trust.boundaryIdx] || {};
    const src = ctx.chain.trust.src || [];
    const rcv = plainReceiver(ctx.receiver), Rcv = upFirst(rcv);
    const moved = !!(ctx.fw && ctx.fw.yes) || !!(ctx.list && ctx.list.take);
    const ipr = ctx.auth.iprev;
    const recorded = ipr ? iprevSay(ctx.auth, ctx.receiver, '')
      : hop.rdns
      ? say('unknown', ctx.receiver + '\'s Received stamp names the client ' + hop.rdns + ' for ' + p.ip + ', usually the reverse name it found at delivery.', Rcv + ' wrote down the name ' + hop.rdns + ' for the server when the message arrived.', src)
      : say('unknown', ctx.receiver + '\'s Received stamp names no reverse DNS name for ' + p.ip + '. Some receivers never write one.', Rcv + ' didn\'t write down a name for the server. Some mail systems never do.', src);
    const names = p.names.map(x => x.name);
    const facts = [['Name asked', p.name]];
    if (names.length) facts.push(['Names', names.join(', ')]);
    const notes = [];
    if (moved) notes.push(say('unknown', 'This address is the last server before ' + ctx.receiver + ', which for a forward or a list is the forwarder, not the original sender.', 'The message was passed on, so this is the server that passed it on, not the one that first sent it.', src));
    const sendRules = ' Google\'s sender guidelines ask for valid forward and reverse DNS on every sending address.';
    const who = say('caveat', 'Whoever runs ' + p.ip + ' (the sending service or the hosting company) sets the PTR record and an A or AAAA record that matches it.', 'Whoever runs the sending server fixes this. That\'s usually the email service or the hosting company, not ' + (ctx.alignment.from.domain || 'the sender') + '.', src);
    let state, word, line, kind = p.status;
    if (p.status === 'failed') {
      state = 'unknown'; word = 'No answer';
      line = say('unknown', 'The PTR query for ' + p.ip + ' got no answer.', 'The lookup got no answer, so this page can\'t say what the server is called.', src);
    } else if (p.status === 'none') {
      state = 'caveat'; word = 'No name';
      line = say('caveat', p.ip + ' has no PTR record today.' + sendRules, 'The server at ' + p.ip + ' has no name in DNS today (reverse DNS). Gmail asks every sending server to have one.', src);
    } else if (p.confirmed) {
      state = 'pass'; word = 'Matches';
      const n = p.names.find(x => x.back).name;
      line = say('pass', p.ip + ' has the PTR name ' + n + ', and ' + n + ' resolves back to ' + p.ip + ' (forward confirmed reverse DNS).', 'The server at ' + p.ip + ' is named ' + n + ', and that name leads back to it.', src);
    } else {
      state = 'caveat'; word = 'Doesn\'t match';
      kind = 'unconfirmed';
      line = say('caveat', p.ip + ' has the PTR name ' + joinList(names) + ', but ' + (names.length > 1 ? 'none resolves' : 'it does not resolve') + ' back to ' + p.ip + '.' + (p.incomplete ? ' One forward query got no answer.' : '') + sendRules, 'The server at ' + p.ip + ' is named ' + joinList(names) + ', but that name doesn\'t lead back to it. Gmail asks for a name that does.', src);
    }
    // The receiver's iprev and today's answer disagree: say so, give no reason.
    const thenOk = ipr && ipr.result === 'pass', thenBad = ipr && ipr.result === 'fail';
    if ((thenOk && ['none', 'unconfirmed'].includes(kind)) || (thenBad && state === 'pass'))
      line = say(line.state, line.technical + ' ' + ctx.receiver + ' recorded iprev=' + ipr.result + ' at delivery, and this page does not say what changed.', line.plain + ' ' + Rcv + ' recorded otherwise when the message arrived. This page cannot show what changed.', uniq(line.src.concat(ipr.src)));
    return { key: 'ptr', title: REC_UI.ptr, domain: p.ip, kind, state, word, recorded, line, who: state === 'caveat' && !moved ? who : null, notes, facts, src, known: p.status !== 'failed' && !p.incomplete };
  }

  function recordCheckOf(ctx, check) {
    if (!check || (!check.dmarc && !check.spf && !check.bimi && !check.ptr)) return null;
    const rcv = plainReceiver(ctx.receiver);
    const intro = say('unknown',
      'Looked up ' + check.day + ' over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results ' + ctx.receiver + ' recorded at delivery are a separate fact and are not changed by this lookup.',
      'Looked up today, ' + check.day + '. DNS settings can change, so they may differ from what ' + rcv + ' saw when the message arrived.', []);
    const results = [recDmarc(ctx, check), recSpf(ctx, check), recBimi(ctx, check), recPtr(ctx, check)].filter(Boolean);
    return results.length ? { at: check.at, day: check.day, intro, results } : null;
  }

  // Where to go from one message to the whole domain: its audit at
  // dns-audit.com and its sender map at sendermap.dns-audit.com, both
  // opened with the From domain. Not for a From domain that cannot exist,
  // and not for a mailbox provider's own domain, which is not the reader's
  // to fix. A link sends nothing until the reader follows it.
  const NEXT_UI = { head: 'Check the whole domain', audit: 'Audit', auditAt: 'at dns-audit.com', map: 'Map the services that send mail for' };
  const NEXT_NAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
  function nextOf(ctx, flags) {
    const from = ctx.alignment.from;
    if (!from.defined || !from.domain) return null;
    const key = HA.psl.lookup(from.domain).key;
    if (!NEXT_NAME.test(key) || flags.some(x => x.lookalike || (x.homograph && x.reads) || (x.hidden && x.forged))) return null;
    if (MAILBOX_OPERATORS.includes(HA.received.operatorOf(from.domain))) return null;
    const q = encodeURIComponent(key);
    return { domain: key,
      intro: say('unknown', 'One message shows one sending path. The audit reads the DNS for ' + key + ' itself: SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, BIMI, and DNSSEC. Sendermap lists every service its records authorize or point to.', 'These headers show one message. A domain check reads every email setting for ' + key + ', whichever service sent the message.', from.src),
      audit: 'https://dns-audit.com/?d=' + q, map: 'https://sendermap.dns-audit.com/?d=' + q };
  }

  // The block under the headline. It answers two questions from results
  // the page already has, so a forged display name or a spam rating does
  // not sit under a Passed headline. Is the sender who it appears to be
  // (the DMARC status and the flags)? Did the receiving system treat it
  // as spam (what the receiver's own filter recorded)? Each signal is
  // named with its reason. No score. Filter fields written before the
  // receiver took custody are the sender's side's to write and are left
  // out, and Microsoft compauth is an authentication result, not a spam
  // rating. The questions live here so the Simple word test reads them.
  const SIGNAL_UI = { sender: 'Is the sender who it appears to be?', spam: 'Did the receiving system treat it as spam?' };
  // An item marked technicalOnly says again what the plain words around
  // it already say: the headline for a DMARC status, or another filter
  // value for the same rating. The plain list and the plain report leave
  // it out; Technical details keep every item.
  const techOnly = (s) => Object.assign(s, { technicalOnly: true });
  // Microsoft fields that repeat another field's rating in plain words:
  // SCL 5 or 6 is the rating SFV:SPM already gives, and SRV:BULK is the
  // CAT:BULK reading.
  const SAID_BY = [[(i) => i.key === 'SCL' && (i.raw === '5' || i.raw === '6'), (i) => i.key === 'SFV' && i.raw === 'SPM'], [(i) => i.key === 'SRV' && i.raw === 'BULK', (i) => i.key === 'CAT' && i.raw === 'BULK']];
  // The receiver quoted a quarantine disposition for a DMARC failure.
  function quarantined(dm) {
    const d = dm.disposition;
    return dm.reported && dm.result !== 'pass' && d.value === 'quarantine' && (d.source === 'dis' || d.source === 'action');
  }
  function signalsOf(ctx, status, flags) {
    const { decoded, chain, alignment, dm, receiver } = ctx;
    const fd = alignment.from.domain;
    const who = [];
    if (status === 'fail') who.push(techOnly(say('fail', 'DMARC failed for the From domain ' + fd + ' (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.', 'This message failed the sender check (DMARC), so nothing proves it came from ' + fd + '.', dm.src)));
    else if (status === 'none') who.push(techOnly(say('caveat', fd + ' publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.', fd + ' has no DMARC setting, so the headers can\'t prove the message came from ' + fd + '.', dm.src)));
    else if (status === 'error') who.push(techOnly(say('caveat', 'DMARC could not be evaluated for ' + fd + ', so the result says nothing about the author domain.', 'The sender check (DMARC) couldn\'t run for ' + fd + ', so the headers can\'t prove who sent this.', dm.src)));
    else if (status === 'unknown' && (ctx.why === 'two-from' || ctx.why === 'multi-domain')) who.push(say('fail', 'There is no single From domain, so DMARC protects no author domain here.', 'The message names more than one sender, which is a common trick in forged mail.', alignment.from.src));
    for (const x of flags) who.push(x);
    const young = newDomainOf(ctx);
    if (young) who.push(young);
    const blind = status === 'unknown' && !who.length;
    const worst = (list) => ['fail', 'caveat'].find(st => list.some(x => x.state === st)) || 'unknown';
    const sender = who.length
      ? { state: worst(who), answer: say(worst(who), numWord(who.length).replace(/^./, c => c.toUpperCase()) + ' signal' + (who.length === 1 ? ' says' : 's say') + ' the author may not be who the From line shows.', who.some(x => x.state === 'fail') ? 'Maybe not. Treat this message with care.' : 'There is a reason to look twice.', uniq(who.flatMap(x => x.src))), items: who }
      : blind ? { state: 'unknown', answer: say('unknown', 'No receiver\'s results are in these headers, so nothing here speaks for or against the author.', 'These headers can\'t say. They hold no check results from a receiving mail system.', []), items: [] }
        : { state: 'pass', answer: say('pass', 'No flag fired: DMARC ' + (status === 'forwarded' ? 'passed before the forward' : 'passed') + ' for ' + fd + ', and the display name, Reply-To, and From domain raise nothing.', 'Yes, as far as the headers show.', alignment.from.src), items: [] };

    const mine = decoded.filters.filter(g => g.side === 'receiver');
    const hits = mine.flatMap(g => {
      const hit = g.items.filter(i => (i.level === 'warn' || i.level === 'fail') && i.key !== 'compauth');
      return hit.map(i => {
        const s = say(LEVEL_STATE[i.level], g.name + ', ' + i.key + ' ' + i.raw + ': ' + i.technical, g.name + ': ' + i.plain, i.src);
        return SAID_BY.some(([is, by]) => is(i) && hit.some(by)) ? techOnly(s) : s;
      });
    });
    const names = joinList(Array.from(new Set(mine.filter(g => g.items.some(i => (i.level === 'warn' || i.level === 'fail') && i.key !== 'compauth')).map(g => g.name))));
    // The receiver's own DMARC disposition answers the question too. When
    // it quoted dis=quarantine, or Microsoft action=quarantine, for a
    // message that failed, the policy sent the message to spam, and
    // What the DMARC setting did says so. A Gmail message is then not
    // one the headers can't place.
    const disp = dm.disposition;
    const sent = quarantined(dm);
    const where = disp.source === 'action' ? 'junk or quarantine' : 'spam';
    const dmHit = sent ? say('fail', receiver + ' recorded ' + disp.raw + ': it applied the DMARC policy of quarantine to this message, which sent it to ' + where + '.', upFirst(plainReceiver(receiver)) + ' put this message in ' + where + ' because of the sender\'s DMARC setting.', disp.src) : null;
    // A filter that left only values this page gives no rating to has not
    // answered the question.
    const rated = mine.some(g => g.items.some(i => i.key !== 'compauth' && i.level !== 'info'));
    const gmail = chain.trust.operator === 'Google';
    const spam = dmHit && !hits.length
      ? { state: 'fail', answer: say('fail', dmHit.technical, 'Yes. ' + dmHit.plain, dmHit.src), items: [] }
      : dmHit ? { state: 'fail', answer: say('fail', names + ' recorded ' + numWord(hits.length) + ' result' + (hits.length === 1 ? '' : 's') + ' against this message, and the DMARC policy applied too.', 'Yes. The receiving system\'s filter rated it as spam or as a risk, and the sender\'s DMARC setting applied too.', uniq(dmHit.src.concat(hits.flatMap(x => x.src)))), items: [dmHit].concat(hits) }
      : hits.length
      ? { state: worst(hits), answer: say(worst(hits), names + ' recorded ' + numWord(hits.length) + ' result' + (hits.length === 1 ? '' : 's') + ' against this message.', hits.some(x => x.state === 'fail') ? 'Yes. The receiving system\'s filter rated it as spam or as a risk.' : 'Partly. The receiving system\'s filter marked it, but not as spam outright.', uniq(hits.flatMap(x => x.src))), items: hits }
      : gmail ? { state: 'unknown', answer: say('unknown', 'Gmail writes no spam, Promotions or inbox placement decision into headers.', 'These headers can\'t say. Gmail doesn\'t record in the headers whether it put a message in spam.', []), items: [] }
        : !rated ? { state: 'unknown', answer: say('unknown', 'No spam filter result that this page can read was written by the receiver.', 'These headers can\'t say. They carry no spam rating from the receiving system that this page can read.', []), items: [] }
          : { state: 'pass', answer: say('pass', joinList(mine.map(g => g.name)) + ' recorded no spam, bulk or phishing result against this message.', 'No. The receiving system\'s filter recorded nothing against it.', uniq(mine.flatMap(g => g.src))), items: [] };

    // Nothing fired: say so, and say how far that reaches.
    const quiet = !who.length && !hits.length && !dmHit && !blind;
    const scope = quiet ? say('unknown', 'Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.', 'Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn\'t judge the message text, links, or attachments.', []) : null;
    return { sender, spam, scope };
  }

  // The longest wait, raised into the finding when it reaches an hour, for
  // the reader who asks why a message came late. Only a stamp the receiver
  // wrote counts as the later end of a wait, so the hop that took the
  // message over from the sender is the earliest one read. A clock that
  // disagrees anywhere on the path, or a stamp with no usable zone at
  // either end, and nothing is said. The page cannot tell a sender's queue
  // from a receiver's deferral, so it names both and picks neither.
  const LONG_WAIT = 3600;
  function waitOf(chain) {
    if (!chain || !chain.trust || chain.trust.boundaryIdx < 0 || chain.clockSkew) return null;
    const R = HA.received;
    let h = null;
    for (const x of chain.hops) {
      if (x.index < chain.trust.boundaryIdx || x.delaySec === null || x.prevDated === null) continue;
      const p = chain.hops[x.prevDated];
      if (!x.tzKnown || !p.tzKnown) continue;
      if (!h || x.delaySec > h.delaySec) h = x;
    }
    if (!h || h.delaySec < LONG_WAIT) return null;
    const p = chain.hops[h.prevDated];
    const held = p.byHost || h.fromHost || h.fromIp || 'the server before it';
    const took = h.byHost || 'the next server';
    const at = (t) => new Date(t).toISOString().replace('.000Z', 'Z');
    const senderSide = h.index === chain.trust.boundaryIdx;
    return say('caveat',
      'Hop ' + (h.index + 1) + ' waited ' + R.fmtDur(h.delaySec) + ': ' + held + ' is stamped ' + at(p.time) + ' and ' + took + ' ' + at(h.time) + '. Either the earlier server queued the message or the later one deferred it (greylisting or throttling) until a retry; the Received fields do not say which.' + (senderSide ? ' The earlier stamp was written on the sender\'s side.' : ''),
      'The message waited ' + R.plainDur(h.delaySec) + ' at ' + held + ' before ' + took + ' took it. Either the first server was slow to pass it on, or the second turned it away for a while and it was sent again. The delivery stamps don\'t say which.',
      [p.src[0], h.src[0]]);
  }

  // A From domain registered less than NEW_DOMAIN_DAYS before the message
  // arrived (Neil, 2026-12-20: 90 days, the age in the words, a caveat and
  // never more). Only after the record check, from the registry's date via
  // dns-audit.com. Age is measured to the receiver's last stamp, else the
  // Date field, else the day of the check. An older domain, a date after
  // arrival, or no date at all says nothing: an old domain proves nothing.
  const NEW_DOMAIN_DAYS = 90;
  function newDomainOf(ctx) {
    const rec = ctx.recordCheck, age = rec && rec.age;
    if (!age) return null;
    const reg = Date.parse(age.registered + 'T00:00:00Z');
    if (isNaN(reg)) return null;
    const hops = ctx.chain ? ctx.chain.hops : [];
    const last = hops.length ? hops[hops.length - 1] : null;
    const date = ctx.message && ctx.message.date;
    const arrived = last && last.time !== null ? last.time : date && date.time !== null && date.time !== undefined ? date.time : null;
    const base = arrived !== null ? arrived : rec.at;
    const days = Math.floor((base - reg) / 86400000);
    if (!(days >= 0 && days < NEW_DOMAIN_DAYS)) return null;
    const n = days === 0 ? 'the same day' : (days < 10 ? ['', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'][days] : String(days)) + ' day' + (days === 1 ? '' : 's') + ' before';
    const when = arrived !== null ? (days === 0 ? 'the same day this message arrived' : n + ' this message arrived') : (days === 0 ? 'today' : n + ' today');
    const src = ctx.alignment.from.src;
    return say('caveat',
      'RDAP gives ' + age.registered + ' as the registration date of ' + age.domain + ', ' + (days === 0 ? 'the same day as ' : days + ' day' + (days === 1 ? '' : 's') + ' before ') + (arrived !== null ? 'the message arrived' : 'this check') + '. Domains under ' + NEW_DOMAIN_DAYS + ' days old are common in phishing; age alone does not make a message malicious.',
      'The sender\'s domain ' + age.domain + ' was registered ' + when + '. New domains are common in scams, and also in new businesses and sales campaigns. Check that you expected mail from it.',
      src);
  }

  function build(ctx) {
    const { message, chain, auth, alignment, decoded } = ctx;
    const from = alignment.from;
    const fd = from.domain;
    const receiver = receiverOf(auth, chain);
    const svc = serviceOf(decoded.platform);
    const dm = auth.dmarc;
    const fw = forwardOf(auth, chain, from);
    let preFail = null; // dropped when the cause says the same thing
    const list = listOf(ctx);
    // The list is blamed only when it re-sent the mail under its own domain
    // and its server did not record a failure before the list.
    // A list that ARC-seals what it forwards shows up as a forward too.
    // Unless the receiver vouched for that forward, the list explanation
    // wins, and the seal's record stands in for the list's own.
    const vouched = fw.yes && fw.preResult === 'pass' && fw.intact && (fw.receiverArc === 'pass' || !!(auth.compauth && auth.compauth.reason === '130'));
    if (list.yes && fw.yes && !list.pre.length && fw.pre.length) Object.assign(list, { pre: fw.pre.filter(x => ['spf', 'dkim', 'dmarc'].includes(x.method)), preResult: fw.preResult, writer: fw.writer, origName: 'ARC-Authentication-Results', preSrc: fw.aarSrc });
    // List-Id, the subject tag, and a pass for the list's domain are all the
    // sender's to write. With no record from before the list and no broken
    // signature from the From domain (what a list's changes leave behind),
    // the list is one possible reason, and a forgery that borrowed a list's
    // headers is the other (issue 32).
    const listClaim = list.yes && list.resent && !vouched && list.preResult !== 'fail';
    list.unproven = listClaim && !list.pre.length && !list.broken.some(k => k.relaxed);
    list.take = listClaim && !list.unproven;
    const kc = keyCheckOf({ auth, receiver, svc }, ctx.keyCheck);
    const rc = recordCheckOf({ auth, alignment, receiver, svc, fw, list, chain }, ctx.recordCheck);
    // A signature the receiver failed, with a cause this check found.
    const kcCause = (i) => { const x = kc && kc.results.find(r => r.signature === i); return x && x.cause && x.received === 'fail' ? Object.assign({ day: kc.day }, x) : null; };
    const c = Object.assign({}, ctx, { receiver, svc, fw, dm, list, kcCause, rc, kc });
    const out = { keyCheck: kc, recordCheck: rc, status: 'unknown', state: 'unknown', headline: null, cause: null, consequence: null, delivery: null, wait: waitOf(chain), details: [], fixes: [], flags: [], limits: [], forwarded: { yes: fw.yes, by: fw.by, preForward: fw.yes ? { writer: fw.writer, result: fw.preResult, derived: !!fw.derived, text: preText(fw), src: fw.aarSrc } : null, src: fw.src } };
    const finish = (status, headline, cause) => {
      out.status = status;
      out.state = status === 'pass' && dm.disagreement ? 'caveat' : STATE_OF[status];
      out.headline = headline; out.cause = withCompauth(cause, auth.compauth);
      out.details = out.details.filter(s => s.technical !== cause.technical && !(SPF_CAUSES.has(cause) && s === spfRow));
      out.consequence = consequenceOf(status, dm, fd, receiver, from.org);
      out.fixes = fixesOf(status, c);
      out.limits = from.defined && auth.primary >= 0 ? limitsOf(c) : [];
      out.flags = flagsOf(Object.assign({ status }, c));
      out.signals = signalsOf(c, status, out.flags);
      out.delivery = deliveryOf(status, c, out.flags);
      out.rules = rulesOf(status, c, out.flags);
      if (out.rules && out.delivery && BULK_LINES.has(out.delivery)) out.delivery = null;
      out.next = nextOf(c, out.flags);
      // A From domain that cannot exist has no owner to fix anything.
      const fake = out.flags.find(x => x.lookalike);
      if (fake) out.fixes = [say('fail', 'Treat the message as phishing: the From domain cannot be registered, so nobody owns it to set up DMARC. Report it to your mail provider and do not act on its links or requests.', 'Treat this as a scam. The sender\'s address is fake, so there is nothing to set up. Report it as phishing and don\'t click its links or reply.', fake.src)];
      const hid = !fake && out.flags.find(x => x.hidden && x.forged);
      // A domain that imitates another: its owner set up what passed.
      const twin = !fake && !hid && out.flags.find(x => x.homograph && x.reads);
      if (twin) out.fixes = [say('fail', 'Treat the message as phishing: ' + twin.shown + ' reads as ' + twin.reads + ' but is a different domain, and whoever registered it controls the checks it passed. Report it to your mail provider and do not act on its links or requests.', 'Treat this as a scam. The address only looks like ' + twin.reads + ', and passing the checks doesn\'t make it ' + twin.reads + '. Report it as phishing and don\'t click its links or reply.', twin.src)];
      // Nothing aligns because the From domain only looks like another one;
      // that, not a sending service, is the cause.
      if (hid && status === 'fail' && !out.forwarded.blamed) out.cause = say('fail', 'The From domain ' + fd + ' only looks like ' + hid.seen + ': it holds a hidden character, so nothing that passed, for ' + hid.seen + ' or any other domain, aligns with it.', 'The sender\'s address only looks like ' + hid.seen + '. It hides a character, so no check that passed counts for it.', uniq(hid.src.concat(out.cause ? out.cause.src : [])));
      if (hid) out.fixes = [say('fail', 'Treat the message as phishing: the From domain holds a hidden character, so it is not ' + hid.seen + ' and nobody can register it. If you copied these headers from a formatted view rather than the message source, copy the source and decode it again first.', 'Treat this as a scam. The sender\'s address hides a character so it looks like ' + hid.seen + '. Report it as phishing and don\'t click its links or reply. If you copied the headers from a formatted view, copy the original message source and check again first.', hid.src)];
      return out;
    };

    // Nothing to judge by.
    if (!from.defined) {
      c.why = from.why;
      const fdoms = message.from ? message.from.domains || [] : [];
      const T = { 'two-from': ['the message carries ' + numWord(message.fromCount) + ' From fields', 'the message names more than one sender'], 'multi-domain': ['the From field names addresses in ' + numWord(fdoms.length) + ' domains (' + joinList(fdoms) + ')', 'the sender line names addresses at more than one domain'], 'no-from': ['there is no usable From address', 'the sender\'s address is missing'] }[from.why];
      return finish('unknown', say(from.why === 'no-from' ? 'unknown' : 'fail', 'DMARC cannot be judged because ' + T[0] + ', so there is no single author domain to align with.', 'This page cannot check who sent the message, because ' + T[1] + '.', from.src),
        say('unknown', (from.why === 'no-from' ? 'DMARC aligns SPF and DKIM with the author domain, and without one there is nothing to align with. ' : 'DMARC checks one author domain. ') + (dm.reported ? receiver + ' still reported dmarc=' + dm.result + (dm.headerFrom ? ' for header.from=' + dm.headerFrom : '') + ', but which address it judged is not in the headers.' : 'Nothing is computed from any of the addresses.'), dm.reported ? 'The receiving system recorded a result, but the headers do not say which sender it checked.' : 'Without one clear sender there is nothing to check.', from.src.concat(dm.src)));
    }
    if (auth.primary < 0) {
      c.why = !chain.count ? 'no-received' : 'no-results';
      const sigs = auth.signatures.map(s => 'd=' + s.d + (HA.auth.alignRow('dkim', s.d, 'pass', from).relaxed ? ' (would align)' : ' (would not align)'));
      out.details = sigs.length ? [say('unknown', 'DKIM signatures present, not checked by any receiver here: ' + joinList(sigs) + '.', 'The message carries a signature, but no receiving system recorded checking it.', auth.signatures.flatMap(s => s.src))] : [];
      if (!chain.count) return finish('unknown', say('unknown', 'Nothing was checked because these headers have no Received fields: this is a sent or draft copy, and SPF, DKIM and DMARC are checked only by a receiving server.', 'This is the sender\'s own copy, so no mail system has checked it yet.', []),
        say('unknown', 'A receiver writes Authentication-Results when it accepts the message. This copy was not received, so it has none.', 'The checks happen when a message arrives, and this copy hasn\'t arrived anywhere.', []));
      const rcv = chain.trust.operator || 'the receiving server';
      return finish('unknown', say('unknown', auth.all.length ? 'Nothing can be judged because no Authentication-Results field here was written by ' + rcv + '; ' + (auth.all.length === 1 ? 'the one present was' : 'the ' + numWord(auth.all.length) + ' present were') + ' written before it took custody or cannot be tied to it.' : 'Nothing can be judged because there is no Authentication-Results field: ' + rcv + ' recorded no SPF, DKIM or DMARC result here.', 'The receiving mail system did not record its checks in these headers.', auth.all.flatMap(r => r.src)),
        say('unknown', 'Some servers skip Authentication-Results, and some mail programs strip it when exporting. Results written by anyone else could be forged, so they are not used.', 'Without the receiver\'s own record there is nothing trustworthy to read.', auth.all.flatMap(r => r.src)));
    }
    const primary = auth.all[auth.primary];
    if (!dm.reported && !auth.spf.result && auth.dkim.every(k => !k.result)) {
      c.why = 'no-results';
      return finish('unknown', say('unknown', receiver + ' wrote Authentication-Results but recorded no SPF, DKIM or DMARC result in it, so there is nothing to judge.', 'The receiving mail system recorded no checks for this message.', primary.src),
        say('unknown', 'The field is there, but it lists no method this page reads' + (primary.none ? ' (it reports none).' : '.'), 'There is nothing in the record to go on.', primary.src));
    }

    const via = list.take ? 'list' : fw.yes ? 'forward' : '';
    for (const k of auth.dkim) out.details.push(rowSentence(k, fd, via, kcCause(k.signature)));
    const spfRow = rowSentence(auth.spf, fd, via);
    out.details.push(spfRow);
    const ipRow = iprevSay(auth, receiver, via);
    if (ipRow) out.details.push(ipRow);
    const allSrc = uniq(dm.src.concat(auth.computed.src));

    // Reported result first; computed only when the receiver wrote none.
    const result = dm.reported ? dm.result : auth.computed.result;
    const computedOnly = !dm.reported;
    const lead = computedOnly ? receiver + ' recorded no DMARC result; worked out from the identifiers, DMARC ' : 'DMARC at ' + receiver + ' ';
    const plainLead = computedOnly ? 'The receiving system did not record the sender check, so this page worked it out. This message ' : 'This message ';

    if (dm.disagreement) out.details.push(say(dm.disagreement.state, dm.disagreement.technical, dm.disagreement.plain, dm.disagreement.src));
    for (const g of decoded.filters) if (g.outcome) out.details.push(say(LEVEL_STATE[g.outcome.level], g.name + ', ' + g.outcome.key + ' ' + g.outcome.raw + ': ' + g.outcome.technical, g.name + ': ' + g.outcome.plain, g.outcome.src));
    const listId = decoded.list.find(i => i.key === 'List-Id');

    if (result === 'pass') {
      const pp = passPieces(auth);
      if (pp.length) {
        const cl = passClause(pp, fd);
        // A pass that rests only on rsa-sha1 is the receiver's word against RFC 8301.
        const sha1Only = pp.every(x => x.sha1);
        const head = say(computedOnly || sha1Only ? 'caveat' : 'pass', lead + (computedOnly ? 'passes' : 'passed') + ' because ' + cl.t, plainLead + 'passed the sender check (DMARC). ' + upFirst(cl.p), uniq(pp.flatMap(x => x.src).concat(from.src)));
        const dkimCarries = auth.dkim.some(k => k.result === 'pass' && k.relaxed), spfCarries = auth.spf.result === 'pass' && auth.spf.relaxed;
        const lasts = dkimCarries && spfCarries ? 'For ' + fd + ', both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.' : dkimCarries ? 'For ' + fd + ', the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.' : 'For ' + fd + ', only SPF passes and aligns. A forward or a mailing list breaks it, because SPF checks whichever server hands the message over; aligned DKIM would still pass.';
        const sha1T = sha1Only ? ' The signature uses rsa-sha1, which RFC 8301 3.1 has verifiers treat as failed, so receivers that follow it would fail this message.' : '';
        const sha1P = sha1Only ? ' But the signature uses an outdated method (rsa-sha1), so mail systems that follow current rules would fail it.' : '';
        const cause = say(sha1Only ? 'caveat' : 'pass', lasts + (computedOnly ? ' Worked out here; the receiver recorded no DMARC result.' : '') + (fw.yes ? ' The message was forwarded by ' + joinList(fw.by) + ' and still passed.' : '') + sha1T, 'A message passes when it is signed by, or sent for, the domain in its From address, and this one was.' + sha1P, allSrc);
        const res = finish('pass', head, cause);
        if (sha1Only) res.state = 'caveat';
        return res;
      }
      // Reported pass with nothing aligned: say why the receiver passed it.
      const d = dm.disagreement;
      const why = d && d.reason === 'arc-override' ? 'because it trusted the ARC record from ' + joinList(fw.by.length ? fw.by : auth.arc.sealers.filter(Boolean)) + ', whose results before the forward show a pass' : 'for a reason these headers do not show';
      const fp = failPieces(auth);
      return finish('pass', say('caveat', 'DMARC passed at ' + receiver + ' ' + why + '; in these headers ' + joinList(fp.map(x => x.t)) + ', and nothing aligned with the From domain ' + fd + '.', 'This message passed the sender check (DMARC), but its own checks do not match ' + fd + '. ' + (d && d.reason === 'arc-override' ? 'The receiving system accepted the forwarder\'s word that they passed earlier.' : 'The receiving system passed it for a reason the headers don\'t show.'), uniq(fp.flatMap(x => x.src).concat(dm.src))),
        say('caveat', d ? d.technical : 'The receiver reported dmarc=pass with no aligned pass in these headers.', d ? d.plain : 'The receiving system passed the message for reasons the headers do not show.', allSrc));
    }

    if (result === 'none' || result === 'bestguesspass') {
      const comp = auth.computed;
      const would = comp.result === 'pass' ? 'pass, because ' + passClause(passPieces(auth), fd).t : 'fail, because ' + failClause(failPieces(auth), fd).t;
      const head = result === 'bestguesspass'
        ? say('caveat', 'DMARC did not apply: ' + receiver + ' reported dmarc=bestguesspass, meaning ' + fd + ' has no DMARC record but the message would pass if it had one.', fd + ' has no DMARC setting, so the sender check didn\'t apply. The message would pass if the domain had one.', dm.src)
        : say('caveat', 'DMARC did not apply because ' + receiver + ' found no DMARC record for ' + fd + '; with one, this message would ' + comp.result + '.', fd + ' has no DMARC setting, so the sender check didn\'t apply. With one, this message would ' + (comp.result === 'pass' ? 'pass.' : 'fail.'), allSrc);
      return finish('none', head, say('caveat', 'Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put ' + fd + ' in a From address without failing a policy. With a record this message would ' + would, 'Without a DMARC setting, nothing stops others from sending mail that claims to be from ' + fd + '. ' + (comp.result === 'pass' ? 'This message is set up to pass once there is one.' : 'This message wouldn\'t pass if one were added.'), allSrc));
    }

    if (result === 'permerror' || result === 'temperror') {
      const perm = result === 'permerror';
      return finish('error', say('caveat', 'DMARC could not be evaluated because ' + receiver + ' hit ' + (perm ? 'a permanent error reading the DMARC record' : 'a temporary DNS error looking up the DMARC record') + ' for ' + fd + ' (dmarc=' + result + ').', 'The sender check could not run because ' + (perm ? 'the DMARC record of ' + fd + ' is written wrong.' : 'looking up the DMARC record of ' + fd + ' failed for a temporary reason.'), dm.src),
        say('caveat', (perm ? 'A permanent error means the record exists but cannot be read: a syntax mistake, a missing v=DMARC1, or more than one record. ' : 'A temporary error says nothing about the record itself. ') + 'Computed from the identifiers, the message ' + (auth.computed.result === 'pass' ? 'would pass.' : 'would fail.'), perm ? 'The record is there but broken, so mail systems treat the domain as if it had none.' : 'The lookup failed this time. The next one may work.', allSrc));
    }

    if (result !== 'fail') {
      return finish('unknown', say('unknown', receiver + ' reported dmarc=' + result + ', a result RFC 9989 does not define, so it is shown as written.', 'The receiving system recorded a sender check result this page does not know.', dm.src),
        say('unknown', 'The identifiers are in the details below; the page does not guess what the receiver meant.', 'The details below show what was checked.', dm.src));
    }

    // Failed. Forwarded mail first: blame the forward when the forwarder's
    // record shows a pass on arrival, the chain holds together, and the
    // receiver vouched for the seals (arc=pass, or Microsoft compauth
    // reason 130). The page does not verify seals, and a sender can write
    // an i=1 set of its own.
    const fp = failPieces(auth);
    const fcl = failClause(fp, fd);
    if (fw.yes && !list.take) {
      const pre = preText(fw);
      const preSay = 'before the forward, ' + fw.writer + ' recorded ' + (pre || 'no results') + (fw.derived ? ', which aligns with ' + fd : '');
      const vouched = fw.receiverArc === 'pass' || !!(auth.compauth && auth.compauth.reason === '130');
      if (fw.preResult === 'pass' && fw.intact && vouched) {
        const after = joinList(fp.map(x => x.t));
        const head = say('caveat', lead + (computedOnly ? 'fails' : 'failed') + ' because the message was forwarded by ' + joinList(fw.by) + ': ' + preSay + ', and after it ' + after + '.', plainLead + 'failed the sender check (DMARC) because it was forwarded by ' + joinList(fw.by) + '. It passed before the forward, and the forward broke it.', uniq(fw.aarSrc.concat(fp.flatMap(x => x.src))));
        const broke = [];
        const spfBroke = fw.pre.some(x => x.method === 'spf' && x.result === 'pass') && !(auth.spf.result === 'pass' && auth.spf.relaxed);
        if (spfBroke) broke.push('The forward broke SPF: it sent the message on from ' + (auth.spf.ip || 'its own server') + (!auth.spf.domain ? '.' : auth.spf.result === 'pass' ? ', so SPF now checks ' + auth.spf.domain + ', which is not ' + fd + '.' : ', which the SPF record of ' + auth.spf.domain + ' does not authorize (spf=' + auth.spf.result + ').'));
        const dkBroke = auth.dkim.filter(k => k.result === 'fail' && fw.pre.some(x => x.method === 'dkim' && x.result === 'pass' && P.domainOf(x.ids['header.d'] || x.ids['header.i'] || '') === k.domain));
        if (dkBroke.length) broke.push('It also broke the DKIM signature from ' + joinList(dkBroke.map(k => k.domain)) + ' by changing the message.');
        const cause = say('caveat', 'The failure belongs to the forward, not to the sender. The message passed on arrival at ' + fw.writer + '. ' + (broke.length ? broke.join(' ').replace(/^It also broke/, 'The forward broke') : 'After the forward nothing aligned with ' + fd + '.'), 'The sender\'s setup is fine. The forward ' + (spfBroke && dkBroke.length ? 're-sent the message from a server the sender\'s list does not include and changed it on the way, which broke the signature.' : spfBroke ? 're-sent the message from a server the sender\'s list does not include.' : dkBroke.length ? 'changed the message on the way, which broke the signature.' : 'changed the message on the way.'), uniq(fw.aarSrc.concat(fp.flatMap(x => x.src))));
        out.forwarded.blamed = true;
        return finish('forwarded', head, cause);
      }
      if (fw.preResult === 'fail') {
        out.details.push(preFail = say('fail', 'The forward is not the cause: ' + preSay + ', so the message was already failing when it arrived there.', 'The message already failed the check before it was forwarded, so the problem is at the sender.', fw.aarSrc));
      } else if (fw.preResult === 'pass') {
        out.details.push(say('caveat', 'The forwarder\'s record says ' + preSay + ', but ' + (!fw.intact ? 'the ARC chain is broken' : fw.receiverArc === 'fail' ? receiver + ' reported arc=fail' : receiver + ' did not report arc=pass, and this page does not verify ARC seals') + ', so that record is not relied on and the failure is not blamed on the forward.', 'The forwarder claims the message passed before it was forwarded, but its record does not hold up, so this page does not rely on it.', fw.src.concat(auth.arcResult ? auth.arcResult.src : [])));
      }
    } else if (list.take) {
      const bd = Array.from(new Set(list.broken.map(k => k.domain)));
      const head = say('caveat', 'DMARC failed because the message came through the mailing list ' + list.id + ', which ' + (bd.length ? 'changed it, breaking the DKIM signature' + (bd.length > 1 ? 's' : '') + ' from ' + joinList(bd) + ', and ' : '') + 'sent it on as ' + list.org + ', which does not align with the From domain ' + fd + ' (RFC5322.From).',
        'This message failed the sender check (DMARC) because it came through the mailing list ' + list.id + '. The list ' + (bd.length ? 'changed the message, which broke the sender\'s signature, and ' : '') + 'sent it on under its own domain, ' + list.org + ', not ' + fd + '.', uniq(list.src.concat(list.broken.flatMap(k => k.src), auth.spf.src)));
      const how = list.tag ? ' The subject carries the list tag ' + list.tag + ', one such change; a footer added to the body is another.' : ' Lists break signatures by tagging the subject or adding a footer.';
      const howPlain = list.tag ? ', for example by adding ' + list.tag + ' to the subject.' : ', for example by adding a footer.';
      const cause = list.pre.length
        ? say('caveat', 'Before the list, ' + list.writer + ' recorded ' + preText(list) + ' in its ' + list.origName + ' field. The list\'s own server wrote that record and this page cannot verify it' + (list.preResult === 'pass' ? ', but it shows the message passed on arrival.' : '.') + how,
          list.preResult === 'pass' ? 'Before the list, the list\'s own server recorded that the message passed. The sender\'s setup looks fine. The list broke the checks by changing the message' + howPlain : 'The list\'s own server kept a record of the checks before the list, but it does not show a clear pass. The list changed the message' + howPlain, uniq(list.preSrc.concat(list.src)))
        : say('caveat', 'No record from before the list is in the headers, so this page cannot show that the message passed before the list changed it.' + how, 'The headers carry no record of how the message looked before the list, so this page cannot confirm the sender\'s own setup. Lists break these checks by changing the message' + howPlain, list.src);
      return finish('fail', head, cause);
    } else if (listId && !list.unproven) {
      out.details.push(say('caveat', 'List-Id ' + listId.raw + ' shows the message came through a mailing list, and lists often change the subject or body. With no ARC record there is no result from before the list to compare with.', 'The message came through a mailing list, which can break these checks. The headers carry no record of how it looked before the list.', listId.src));
    }

    const d = dm.disagreement;
    if (d && d.reason === 'strict-mode') {
      const pp = passPieces(auth);
      return finish('fail', say('fail', lead + (computedOnly ? 'fails' : 'failed') + ' even though ' + joinList(pp.map(x => x.t)) + ' and ' + (pp.length === 1 ? 'aligns' : 'both align') + ' with the From domain ' + fd + ' in relaxed mode, so the DMARC record most likely requires strict alignment (' + joinList(auth.computed.tags.map(t => t + '=s'), 'or') + '); the record itself is not in the headers.', plainLead + 'failed the sender check (DMARC) although it was signed by a domain in the same organization as ' + fd + '. The sender\'s DMARC setting probably demands an exact domain match.', uniq(pp.flatMap(x => x.src).concat(dm.src))),
        say('caveat', d.technical, d.plain, d.src));
    }
    if (d) {
      const pp = passPieces(auth);
      return finish('fail', say('fail', lead + 'failed even though ' + joinList(pp.map(x => x.t)) + ' and ' + (pp.length === 1 ? 'aligns' : 'both align') + ' with the From domain ' + fd + '.', plainLead + 'failed the sender check (DMARC) even though ' + joinList(pp.map(x => x.p)) + '. The receiving system reported a failure the headers do not explain.', uniq(pp.flatMap(x => x.src).concat(dm.src))),
        say('caveat', d.technical, d.plain, d.src));
    }
    const head = say('fail', lead + (computedOnly ? 'fails' : 'failed') + ' because ' + fcl.t, plainLead + (computedOnly ? 'fails' : 'failed') + ' the sender check (DMARC). ' + upFirst(fcl.p), uniq(fp.flatMap(x => x.src).concat(from.src, dm.src)));
    out.details = out.details.filter(s => s !== preFail);
    if (list.unproven) {
      const t = list.tag ? 'The List-Id, the subject tag ' + list.tag + ', and that pass' : 'The List-Id and that pass';
      return finish('fail', head, say('fail', 'The message names the mailing list ' + list.id + ' and passed only for ' + list.org + '. ' + t + ' are all the sender\'s to write, and no record from before the list is in the headers. So the list may have broken DMARC, or this is a forgery that borrowed a list\'s headers.',
        'The message says it came through the mailing list ' + list.id + '. Anyone can write that, and the headers carry no record of the message before the list. The list may have broken the check, or the message may be forged to look like list mail.', uniq(list.src.concat(auth.spf.src, auth.dkim.flatMap(k => k.src)))));
    }
    return finish('fail', head, fw.yes && fw.preResult === 'fail'
      ? say('fail', 'The message was already failing before the forward: ' + fw.writer + ' recorded ' + (preText(fw) || 'no passing result') + '. ' + (auth.spf.result === 'pass' && !auth.spf.relaxed && auth.spf.domain ? 'SPF now passes only for the forwarder\'s domain ' + auth.spf.domain + ', which does not count for ' + fd + '.' : 'Nothing after the forward aligns with ' + fd + ' either.'), 'The message failed the check before it was ever forwarded, so the problem is with the sender, not the forward.', uniq(fw.aarSrc.concat(auth.spf.src)))
      : causeOfFail(auth, fd, receiver, svc, kcCause));
  }

  // What the result means for mail sent this way from here on, where an
  // RFC or a mailbox provider's published sender rules say so. Where
  // neither covers it the page says nothing, so this returns null: a
  // temporary error, a result the headers do not explain, a message that
  // may be forged, or results the sender could have written. The sources
  // are RFC 9989, RFC 7960, RFC 8301, Google's Email sender guidelines,
  // Yahoo's Sender Best Practices, and Microsoft's Outlook.com
  // requirements for high volume senders (read 2026-11-13; listed with
  // their addresses in docs/sentences.md).
  const RULES_T = 'Google\'s Email sender guidelines, Yahoo\'s Sender Best Practices, and Microsoft\'s Outlook.com requirements for high volume senders all say so.';
  const LINE_T = 'Google and Microsoft draw the line at 5,000 messages a day, and mail that falls short may be rejected or marked as spam.';
  const LINE_P = 'Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam.';
  const BIG3 = 'Gmail, Yahoo, and Microsoft\'s Outlook.com';
  // Delivery lines that only restate the bulk sender rules. The rules card
  // says them row by row, so they are dropped wherever the card shows.
  const BULK_LINES = new WeakSet();
  const bulk = (s) => { BULK_LINES.add(s); return s; };

  // The policy a failure falls under, as far as the receiver quoted it.
  // Microsoft's pct.* and none actions name no policy this page can use.
  function askedOf(dm, from, org) {
    const pol = dm.policy, disp = dm.disposition;
    if (pol.action) {
      const pv = { quarantine: 'quarantine', reject: 'reject', oreject: 'reject' }[pol.action];
      return pv ? { pv, owner: from, t: 'Microsoft\'s action=' + pol.action + ' shows that ' + from + ' publishes a ' + pv + ' policy' } : null;
    }
    if (!pol.p) return null;
    const subOrg = !!pol.sp && !!org && org !== from;
    const sub = subOrg && !(!!disp.value && disp.value !== pol.sp && disp.value === pol.p);
    const pv = sub ? pol.sp : pol.p;
    if (pv !== 'reject' && pv !== 'quarantine') return null;
    return { pv, owner: sub ? org : from, t: 'the DMARC record of ' + (sub ? org : from) + ' carries ' + (sub ? 'sp=' : 'p=') + pv };
  }
  const ASK_T = { reject: 'reject', quarantine: 'treat as suspicious' };

  // The bulk sender rules, row by row. Google's Email sender guidelines,
  // Yahoo's Sender Best Practices, and Microsoft's Outlook.com
  // requirements for high volume senders (read 2026-12-20; listed in
  // docs/sentences.md) each publish a list, and this sets one message
  // beside it. Written only for direct mail from a domain the reader
  // could own: not for a forward or a list, whose last server is not the
  // sender's, not for a mailbox provider's own domain, and not where the
  // message may be forged or the results are the sender's to write. A
  // rule the headers cannot show is a row that says so. No score.
  const RULES_UI = { head: 'The bulk sender rules', question: 'Does this message meet the bulk sender rules?',
    spf: 'Allowed servers (SPF)', dkim: 'Digital signature (DKIM)', record: 'DMARC setting', match: 'From address matches',
    unsub: 'One-click unsubscribe', tls: 'Encrypted delivery', ptr: 'Server name (reverse DNS)', msgid: 'Message ID' };
  const ALL3_T = 'Google, Yahoo, and Microsoft\'s Outlook.com require it of bulk senders.';
  function rulesOf(status, c, flags) {
    const { auth, dm, list, fw, chain, decoded, message, receiver } = c;
    const from = c.alignment.from, fd = from.domain;
    if (status === 'unknown' || status === 'forwarded' || !from.defined || !fd) return null;
    if (flags.some(x => x.state === 'fail') || auth.unbackedDkim) return null;
    if (fw.yes || list.yes) return null;
    if (MAILBOX_OPERATORS.includes(HA.received.operatorOf(fd))) return null;
    const rcv = plainReceiver(receiver), Rcv = upFirst(rcv);
    const rows = [];
    const row = (key, state, word, t, p, src) => rows.push({ key, label: RULES_UI[key], state, word, line: say(state, t, p, src || []) });

    // SPF and DKIM must both pass, for any domain: alignment is its own row.
    const spf = auth.spf;
    if (spf.result === 'pass') row('spf', 'pass', 'Passes', 'SPF passed' + (spf.domain ? ' for ' + spf.domain : '') + '. ' + ALL3_T, 'The sending server is on the list of servers allowed to send' + (spf.domain ? ' for ' + spf.domain : '') + ' (SPF).', spf.src);
    else if (spf.result === 'temperror') row('spf', 'unknown', 'Not checked', 'SPF ended in a temporary error at ' + receiver + ', which says nothing about the record.', 'A temporary problem kept ' + rcv + ' from checking the list of allowed servers (SPF).', spf.src);
    else if (spf.result) row('spf', 'fail', 'Falls short', 'SPF did not pass (spf=' + spf.result + (spf.domain ? ' for ' + spf.domain : '') + '). Bulk senders need SPF to pass. ' + ALL3_T, 'The sending server is not on the list of servers allowed to send' + (spf.domain ? ' for ' + spf.domain : '') + ' (SPF). Bulk senders need that.', spf.src);
    else row('spf', 'unknown', 'Not recorded', receiver + ' recorded no SPF result.', Rcv + ' recorded no result for the list of allowed servers (SPF).', []);

    const passed = auth.dkim.filter(k => k.result === 'pass');
    const dkSrc = uniq(auth.dkim.flatMap(k => k.src));
    const doms = joinList(Array.from(new Set(passed.map(k => k.domain).filter(Boolean))));
    if (passed.length) row('dkim', 'pass', 'Passes', 'DKIM passed' + (doms ? ' for d=' + doms : '') + '. ' + ALL3_T, 'The message has a digital signature that checked out (DKIM)' + (doms ? ', signed by ' + doms : '') + '.', uniq(passed.flatMap(k => k.src)));
    else if (auth.dkim.length && auth.dkim.every(k => k.result === 'temperror')) row('dkim', 'unknown', 'Not checked', 'DKIM ended in a temporary error at ' + receiver + ', which says nothing about the signature.', 'A temporary problem kept ' + rcv + ' from checking the digital signature (DKIM).', dkSrc);
    else if (auth.dkim.some(k => k.result) || auth.signatures.length) row('dkim', 'fail', 'Falls short', 'No DKIM signature passed at ' + receiver + '. Bulk senders need DKIM to pass. ' + ALL3_T, 'The digital signature on this message (DKIM) did not check out. Bulk senders need one that does.', dkSrc);
    else row('dkim', 'fail', 'Falls short', 'The message carries no DKIM signature. Bulk senders need DKIM to pass. ' + ALL3_T, 'The message has no digital signature (DKIM). Bulk senders need one.', dkSrc);

    // A DMARC record, p=none or stronger.
    const pv = dm.policy && dm.policy.p ? ' (p=' + dm.policy.p + ')' : '';
    if (status === 'none') row('record', 'fail', 'Falls short', receiver + ' found no DMARC record for ' + fd + '. Bulk senders must publish one, and p=none is enough. ' + ALL3_T, fd + ' has no DMARC setting. Bulk senders need one, and watch only (p=none) is enough.', dm.src);
    else if (status === 'error' && dm.result === 'permerror') row('record', 'fail', 'Falls short', receiver + ' could not parse the DMARC record of ' + fd + ' (dmarc=permerror), so it stands as a domain with no record. ' + ALL3_T, 'The DMARC setting of ' + fd + ' is written wrong, so it counts as having none. Bulk senders need one.', dm.src);
    else if (status === 'error') row('record', 'unknown', 'Not checked', 'A temporary error kept ' + receiver + ' from reading the DMARC record of ' + fd + '.', 'A temporary problem kept ' + rcv + ' from reading the DMARC setting of ' + fd + '.', dm.src);
    else if (dm.reported) row('record', 'pass', 'Published', receiver + ' evaluated a DMARC record for ' + fd + pv + '. The rule asks for p=none or stronger. ' + ALL3_T, fd + ' has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.', dm.src);
    else row('record', 'unknown', 'Not recorded', receiver + ' recorded no DMARC result, so the headers do not show whether ' + fd + ' publishes a record.', Rcv + ' recorded no DMARC result, so the headers don\'t show whether ' + fd + ' has a DMARC setting.', []);

    // The From domain aligned with SPF or DKIM, which is DMARC passing.
    const pp = passPieces(auth);
    const alSrc = uniq(pp.flatMap(x => x.src).concat(from.src));
    const ALIGN_T = 'Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.';
    if (pp.length) row('match', 'pass', 'Matches', upFirst(passClause(pp, fd).t) + ' ' + ALIGN_T, 'The message is signed by, or sent for, ' + fd + ', the domain in its From address.', alSrc);
    else if (status === 'pass') row('match', 'caveat', 'Not shown', receiver + ' reported dmarc=pass, but nothing that passed in these headers aligns with ' + fd + '. ' + ALIGN_T, Rcv + ' passed the sender check (DMARC), but the headers don\'t show a check that belongs to ' + fd + '.', uniq(dm.src.concat(from.src)));
    else row('match', 'fail', 'Falls short', 'Nothing that passed aligns with the From domain ' + fd + ' (RFC5322.From), so DMARC cannot pass. ' + ALIGN_T, 'Nothing that passed belongs to ' + fd + ', the domain in the From address. Bulk senders need that match.', uniq(from.src.concat(spf.src, dkSrc)));

    // One-click unsubscribe, for marketing and subscribed messages only.
    const lu = decoded.list.find(i => i.key === 'List-Unsubscribe');
    const lup = decoded.list.find(i => i.key === 'List-Unsubscribe-Post');
    const UNSUB_T = ' Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto.';
    if (lup && lup.level === 'pass') row('unsub', 'pass', 'Works', lup.technical, lup.plain, lup.src);
    else if (lup) row('unsub', 'caveat', 'Falls short', lup.technical + UNSUB_T, lup.plain, lup.src);
    else if (lu) row('unsub', 'caveat', 'Falls short', 'List-Unsubscribe is present with no List-Unsubscribe-Post, so there is no one-click unsubscribe.' + UNSUB_T, 'The message has an unsubscribe option, but not one that works with one click. Gmail requires one click for marketing mail from bulk senders.', lu.src);
    else row('unsub', 'unknown', 'Not present', 'There is no List-Unsubscribe field.' + UNSUB_T + ' A personal or transactional message needs none, and the headers do not say which this is.', 'The headers offer no way to unsubscribe. Gmail and Yahoo require one for marketing mail and newsletters. A personal message or a receipt needs none.', []);

    // TLS on the handoff to the receiver. Google's rule alone.
    const hop = chain.hops[chain.trust.boundaryIdx] || null;
    const tls = hop && hop.tls;
    const TLS_T = ' Google requires TLS for transmitting email. Yahoo\'s and Microsoft\'s pages do not mention it.';
    if (tls && tls.state === 'pass') row('tls', 'pass', 'Encrypted', 'The handoff to ' + receiver + ' was encrypted (' + tls.evidence + ').' + TLS_T, 'The message reached ' + rcv + ' over an encrypted connection, which Gmail requires.', hop.src);
    else if (tls && tls.state === 'caveat' && tls.version) row('tls', 'caveat', 'Outdated', 'The handoff to ' + receiver + ' used ' + tls.version + ', which RFC 8996 deprecates.' + TLS_T, 'The message reached ' + rcv + ' over an old form of encryption that is no longer considered safe.', hop.src);
    else if (tls && tls.state === 'fail') row('tls', 'fail', 'Falls short', 'The handoff to ' + receiver + ' was recorded ' + tls.evidence + ', so it was not encrypted.' + TLS_T, 'The message reached ' + rcv + ' without encryption. Gmail requires an encrypted connection.', hop.src);
    else row('tls', 'unknown', 'Not recorded', receiver + '\'s Received stamp does not record whether the connection used TLS.' + TLS_T, Rcv + ' didn\'t record whether the connection was encrypted.', hop ? hop.src : []);

    // Forward and reverse DNS for the sending address: the receiver's own
    // iprev result first, else what the record check found today.
    const ipr = auth.iprev;
    const today = c.rc ? c.rc.results.find(x => x.key === 'ptr') : null;
    const PTR_T = ' Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft\'s page does not mention it.';
    if (ipr && ipr.result === 'pass') row('ptr', 'pass', 'Matches', receiver + ' recorded iprev=pass' + (ipr.ip ? ' for ' + ipr.ip : '') + ', forward confirmed reverse DNS.' + PTR_T, Rcv + ' found a name for the sending server that leads back to it (reverse DNS).', ipr.src);
    else if (ipr && ipr.result === 'fail') row('ptr', 'fail', 'Falls short', receiver + ' recorded iprev=fail' + (ipr.ip ? ' for ' + ipr.ip : '') + '.' + PTR_T, Rcv + ' found no name for the sending server that leads back to it (reverse DNS). Gmail and Yahoo require one.', ipr.src);
    else if (today && today.known && today.state !== 'unknown') row('ptr', today.state === 'pass' ? 'pass' : 'fail', today.state === 'pass' ? 'Matches' : 'Falls short', 'Looked up ' + c.rc.day + ': ' + today.line.technical + (today.state === 'pass' ? PTR_T : ''), 'Looked up today. ' + today.line.plain, today.src);
    else row('ptr', 'unknown', 'Not recorded', receiver + ' recorded no reverse DNS result (iprev)' + (hop && hop.rdns ? ', though its Received stamp names the client ' + hop.rdns : '') + '. The DNS settings lookup checks it as of today.' + PTR_T, Rcv + ' didn\'t record whether the sending server has a name that leads back to it (reverse DNS). The DNS settings lookup on this page checks that.', hop ? hop.src : []);

    // A valid Message-ID, the one RFC 5322 point Google spells out.
    const mid = message.messageId;
    const MID_T = ' Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.';
    if (!mid) row('msgid', 'fail', 'Missing', 'There is no Message-ID field.' + MID_T, 'The message has no ID of its own (Message-ID). Gmail asks every message to carry one.', []);
    else if (!/^[^@\s<>]+@[^@\s<>]+$/.test(mid.value)) row('msgid', 'caveat', 'Malformed', 'The Message-ID is not in the id-left@id-right form of RFC 5322 3.6.4.' + MID_T, 'The ID of the message (Message-ID) is not written the standard way. Gmail asks for a valid one.', mid.src);
    else row('msgid', 'pass', 'Present', 'The Message-ID has the id-left@id-right form of RFC 5322 3.6.4.' + MID_T, 'The message carries a proper ID of its own (Message-ID), which Gmail asks for.', mid.src);

    const count = (st) => rows.filter(r => r.state === st).length;
    const bad = count('fail'), soft = count('caveat'), blind = count('unknown');
    const n = bad + soft;
    const names = joinList(rows.filter(r => r.state === 'fail' || r.state === 'caveat').map(r => r.label));
    const src = uniq(rows.filter(r => r.state === 'fail' || r.state === 'caveat').flatMap(r => r.line.src));
    const rest = blind ? ' The headers do not show ' + numWord(blind) + ' of the ' + numWord(rows.length) + '.' : '';
    const restP = blind ? ' The headers can\'t show ' + numWord(blind) + ' of the ' + numWord(rows.length) + '.' : '';
    const state = bad ? 'fail' : soft ? 'caveat' : 'pass';
    const answer = n
      ? say(state, 'This message falls short of ' + numWord(n) + ' of ' + numWord(rows.length) + ' rules read here: ' + names + '.' + rest, (bad ? 'No. ' : 'Not fully. ') + 'Mail sent this way falls short on ' + numWord(n) + ' of ' + numWord(rows.length) + ' rules.' + restP, src)
      : say('pass', 'This message meets every rule the headers show.' + rest, 'Yes, as far as the headers show.' + restP, []);
    const scope = say('unknown',
      'Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.',
      'Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. ' + LINE_P + ' Smaller senders are held to fewer of them.', []);
    const outside = say('unknown',
      'Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).',
      'The rules also cover what the headers can\'t show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.', []);
    return { state, answer, rows, scope, outside };
  }

  function deliveryOf(status, c, flags) {
    const { auth, dm, list, fw } = c;
    const from = c.alignment.from, fd = from.domain;
    if (status === 'unknown' || !from.defined) return null;
    if (flags.some(x => x.state === 'fail') || auth.unbackedDkim) return null;
    const src = uniq(dm.src.concat(auth.spf.src, auth.dkim.flatMap(k => k.src)));
    const asked = askedOf(dm, fd, from.org);
    const dkimPass = auth.dkim.some(k => k.result === 'pass');
    const spfPass = auth.spf.result === 'pass';

    if (status === 'none') return bulk(say('caveat',
      'Bulk senders must publish a DMARC record, at least p=none. ' + RULES_T + ' ' + LINE_T,
      BIG3 + ' require a DMARC setting from anyone who sends them mail in bulk. ' + LINE_P, dm.src));

    if (status === 'error') {
      if (dm.result !== 'permerror') return null;
      return say('caveat',
        'A receiver applies no DMARC processing when the record cannot be parsed (RFC 9989), so ' + fd + ' stands as a domain with no record until it is repaired. Bulk senders must publish one. ' + RULES_T + ' ' + LINE_T,
        'Until the record is fixed, ' + fd + ' counts as having no DMARC setting. ' + BIG3 + ' require one from anyone who sends them mail in bulk. ' + LINE_P, dm.src);
    }

    if (status === 'pass') {
      const pp = passPieces(auth);
      if (!pp.length) return null;
      if (pp.every(x => x.sha1)) return say('caveat',
        'A verifier that follows RFC 8301 3.1 does not count this signature. Nothing else aligns with ' + fd + ', so DMARC fails there' + (asked ? ', and ' + asked.t + ', which asks receivers to ' + ASK_T[asked.pv] + ' failing mail (RFC 9989 4.7).' : '.'),
        'At mail providers that no longer accept the old method, this mail fails the sender check (DMARC).' + (asked ? ' ' + asked.owner + '\'s DMARC setting then asks them to ' + (asked.pv === 'reject' ? 'refuse it.' : 'send it to spam.') : ''), src);
      const record = dm.reported;
      if (dkimPass && spfPass) return bulk(say('pass',
        'SPF and DKIM both pass, and ' + (pp.length === 1 ? 'one aligns' : 'both align') + ' with the From domain ' + fd + (record ? ', which publishes a DMARC record' : '') + '. That meets the authentication requirements for bulk senders. ' + RULES_T + (record ? '' : ' They also require a DMARC record, which these headers do not show.') + ' Their spam rate and unsubscribe requirements are outside the headers.',
        'Mail sent this way meets the rules ' + BIG3 + ' set for proving who sent a message.' + (record ? '' : ' They also require a DMARC setting, which these headers don\'t show.') + ' Those rules also cover spam complaints and unsubscribe links, which the headers don\'t show.', src));
      return bulk(say('caveat',
        'Only ' + (dkimPass ? 'DKIM' : 'SPF') + ' passes here. That meets the requirement for all senders, SPF or DKIM, but bulk senders need both to pass. ' + RULES_T + ' ' + LINE_T,
        'Mail sent this way meets the basic rule at Gmail and Yahoo, but not the rule for bulk senders. Anyone sending in bulk must also ' + (dkimPass ? 'send from a server on the domain\'s list of allowed servers (SPF). ' : 'add a digital signature (DKIM). ') + LINE_P, src));
    }

    const again = asked ? ' ' + asked.owner + '\'s DMARC setting asks ' : '';
    if (status === 'forwarded') return say('caveat',
      'Copies that go through this forward keep failing DMARC wherever the forwarder\'s ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF.' + (asked ? ' ' + upFirst(asked.t) + ', which asks those receivers to ' + ASK_T[asked.pv] + ' them (RFC 9989 4.7).' : '') + ' Mail sent straight from ' + fd + ' is not affected.',
      'Copies that go through this forward can keep failing at mail providers that don\'t accept the forwarding service\'s record.' + (asked ? again + 'those providers to ' + (asked.pv === 'reject' ? 'refuse them.' : 'send them to spam.') : '') + ' Mail sent straight from ' + fd + ' isn\'t affected.', uniq(fw.src.concat(dm.src)));

    // Failed.
    if (list.take) {
      const ok = list.preResult === 'pass';
      return say('caveat',
        'Posts through a list that modifies messages keep failing DMARC (RFC 7960 3.2.3).' + (asked ? ' ' + upFirst(asked.t) + ', which asks receivers to ' + ASK_T[asked.pv] + ' them (RFC 9989 4.7).' : '') + (ok ? ' The list\'s record shows a pass on arrival, so nothing here counts against mail sent straight from ' + fd + '.' : ''),
        'Messages from ' + fd + ' that go through a list like this keep failing.' + (asked ? again + 'mail providers to ' + (asked.pv === 'reject' ? 'refuse them.' : 'send them to spam.') : '') + (ok ? ' Nothing here points to a problem with mail sent straight to people.' : ''), uniq(list.src.concat(dm.src)));
    }
    if (list.unproven || (fw.yes && fw.preResult === 'pass')) return null;
    if (auth.spf.result === 'temperror' || auth.dkim.some(k => k.result === 'temperror')) return null;
    if (dm.disagreement && dm.disagreement.reason !== 'strict-mode') return null;
    if (asked && asked.pv === 'reject') return say('fail',
      upFirst(asked.t) + ', which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.',
      asked.owner + '\'s DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.', src);
    if (asked) return say('fail',
      upFirst(asked.t) + ', which asks receivers to treat mail that fails DMARC as suspicious (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request.',
      asked.owner + '\'s DMARC setting asks mail providers to send mail that fails this way to spam. Expect that for every message with this problem, at the ones that follow it.', src);
    if (!dkimPass && !spfPass) return say('caveat',
      'This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.',
      'Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.', src);
    return bulk(say('caveat',
      'Bulk senders must pass DMARC with SPF or DKIM aligned, and nothing that passes here aligns with ' + fd + '. ' + RULES_T + ' ' + LINE_T,
      BIG3 + ' require bulk senders to pass the sender check (DMARC), and mail with this problem doesn\'t. ' + LINE_P, src));
  }

  // Microsoft's composite authentication is its own stated reason, so the
  // cause quotes it when the receiver wrote one.
  function withCompauth(cause, c) {
    if (!cause || !c) return cause;
    const m = HA.providers.compauthMeaning(c.reason);
    const t = 'Microsoft recorded compauth=' + c.result + (c.reason ? ' reason=' + c.reason : '') + (m ? ', meaning ' + m + '.' : c.reason ? ', a code not in its published table.' : '.');
    return say(cause.state, cause.technical + ' ' + t, cause.plain + ({ fail: ' Microsoft\'s own sender check failed it too.', pass: ' Microsoft\'s own sender check still passed it.', softpass: ' Microsoft\'s own sender check gave it a soft pass.' }[c.result] || ''), uniq(cause.src.concat(c.src)));
  }

  // The mechanism behind a failure, in a sentence or two.
  function causeOfFail(auth, fd, receiver, svc, kcCause) {
    const src = uniq(auth.dkim.flatMap(k => k.src).concat(auth.spf.src));
    const passedElsewhere = auth.dkim.filter(k => k.result === 'pass' && !k.relaxed).map(k => k.domain).concat(auth.spf.result === 'pass' && !auth.spf.relaxed && auth.spf.domain ? [auth.spf.domain] : []);
    const failedSig = auth.dkim.find(k => k.result === 'fail');
    const dkimErr = auth.dkim.find(k => k.result && !['pass', 'fail'].includes(k.result));
    const spf = auth.spf;
    const spfFailed = ['fail', 'softfail'].includes(spf.result);
    const spfErr = ['none', 'neutral', 'permerror', 'temperror'].includes(spf.result) && spf.domain;
    const heloOnly = spf.result === 'pass' && !spf.relaxed && /helo/i.test(spf.identity) && !auth.dkim.some(k => k.result === 'pass');
    if (heloOnly && !failedSig && !dkimErr) return say('fail', 'SPF passed only for the server name ' + spf.domain + ', which is not ' + fd + '. The bounce address was empty, so SPF checked the name the sending server gave itself (HELO) instead of a sender domain, and nothing else passed for ' + fd + '.', 'The message had no hidden return address (Return-Path), so the only check that passed was on the sending server\'s own name, which does not belong to ' + fd + '.', src);
    if (passedElsewhere.length && !failedSig && !dkimErr && !spfFailed && !spfErr) {
      const own = svc.t === 'the sending service' ? 'the sending service\'s own' : svc.t + '\'s own';
      return say('fail', 'The checks passed, but for ' + joinList(Array.from(new Set(passedElsewhere))) + ', ' + (passedElsewhere.length === 1 ? 'a domain' : 'domains') + ' that ' + (passedElsewhere.length === 1 ? 'is' : 'are') + ' not ' + fd + '. That is what happens when ' + own + ' domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.', 'The service sending this mail is using its own domain instead of ' + fd + ', so the checks pass for the service but not for the sender.', src);
    }
    const parts = [];
    const ip = spf.ip ? ', ' + spf.ip + ',' : '';
    if (!auth.dkim.length) parts.push('There is no DKIM signature, so DMARC depends on SPF alone.');
    const elsewhere = auth.dkim.filter(k => k.result === 'pass' && !k.relaxed).map(k => k.domain);
    if (elsewhere.length) parts.push('DKIM passed only for ' + joinList(elsewhere) + ', which is not ' + fd + '.');
    const kc = failedSig && kcCause ? kcCause(failedSig.signature) : null;
    if (kc) parts.push('The DKIM signature from ' + failedSig.domain + ' did not verify at ' + receiver + (failedSig.comments && failedSig.comments[0] ? ' (' + failedSig.comments[0] + ')' : '') + '. Checked today (' + kc.day + '): ' + kc.line.technical);
    else if (failedSig) parts.push('The DKIM signature from ' + failedSig.domain + ' did not verify at ' + receiver + (failedSig.comments && failedSig.comments[0] ? ' (' + failedSig.comments[0] + ')' : '') + ': something changed the signed part of the message after signing, or the key in DNS does not match.');
    if (dkimErr) parts.push({ permerror: 'The DKIM signature from ' + dkimErr.domain + ' could not be checked at ' + receiver + ' (dkim=permerror): the key at ' + (dkimErr.selector || '<selector>') + '._domainkey.' + dkimErr.domain + ' is missing or unreadable, or the signature itself is malformed.', temperror: 'The DKIM signature from ' + dkimErr.domain + ' could not be checked at ' + receiver + ' (dkim=temperror): a temporary DNS error kept it from fetching the key.' }[dkimErr.result] || 'DKIM for ' + dkimErr.domain + ' returned ' + dkimErr.result + ' at ' + receiver + ', which is not a pass.');
    if (spf.result === 'fail') parts.push('The server that handed the message over' + ip + ' is not authorized by the SPF record of ' + spf.domain + ', as ' + receiver + ' reported.');
    if (spf.result === 'softfail') parts.push('The SPF record of ' + spf.domain + ' does not authorize the server that handed the message over' + ip + ' and asks receivers to treat it as suspicious rather than fail it outright (softfail), as ' + receiver + ' reported.');
    if (spfErr) parts.push({ none: spf.domain + ' publishes no SPF record, so SPF could not pass.', neutral: 'The SPF record of ' + spf.domain + ' makes no statement about the server that handed the message over (neutral), so SPF did not pass.', permerror: 'The SPF record of ' + spf.domain + ' could not be evaluated (permerror): it has a syntax error or needs more than 10 DNS lookups.', temperror: 'A temporary DNS error kept ' + receiver + ' from evaluating the SPF record of ' + spf.domain + ' (temperror).' }[spf.result]);
    if (spf.result === 'pass' && !spf.relaxed && spf.domain) parts.push('SPF passed only for ' + (/helo/i.test(spf.identity) ? 'the server name ' : '') + spf.domain + ', which is not ' + fd + '.');
    if (!parts.length) parts.push('Neither SPF nor DKIM produced a pass on a domain that aligns with ' + fd + '.');
    const plain = kc ? 'The signature from ' + failedSig.domain + ' did not check out when the message arrived. Checked today (' + kc.day + '): ' + kc.line.plain
      : failedSig ? 'The message was changed after it was signed, or the signature does not match the sender\'s published key.'
      : dkimErr ? 'The signature on the message could not be checked, and nothing else proves it came from ' + fd + '.'
        : spf.result === 'softfail' ? 'The server that sent this is not on the sender\'s list of approved servers (SPF), and the list asks receivers to treat that as suspicious rather than refuse it.'
        : spfFailed ? 'The server that sent this is not on the sender\'s list of approved servers (SPF).'
          : spf.result === 'neutral' && spfErr ? 'The sender\'s list of approved servers (SPF) makes no statement about the server that sent this, and nothing else proves the mail came from ' + fd + '.'
          : spf.result === 'none' && spfErr ? 'The sender\'s domain publishes no list of approved servers, and nothing else proves the mail came from ' + fd + '.'
            : spfErr ? 'The sender\'s list of approved servers (SPF) could not be read, and nothing else proves the mail came from ' + fd + '.'
              : 'Nothing in the message proves it came from ' + fd + '.';
    const cause = say('fail', parts.join(' '), plain, src);
    if (!failedSig && !dkimErr && (spfFailed || spfErr)) SPF_CAUSES.add(cause);
    return cause;
  }

  HA.finding = { build, forwardOf, joinList, keyCheckOf, recordCheckOf, STATUS_WORD, KEY_UI, REC_UI, SAMPLE_UI, SIGNAL_UI, NEXT_UI, RULES_UI };
  // Node: require() returns this layer; the browser reads HA instead.
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.finding;
})(typeof globalThis !== 'undefined' ? globalThis : this);
