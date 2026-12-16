// bounce.js: a returned message. Reads the refusals out of a delivery
// status notification (RFC 3464) or out of pasted notice text, and says
// what each one means, who fixes it, and what to do.
// Pure functions, no DOM, no network. It reads only the text parse.js
// found outside the header block, plus the field list.
//
// Every reading rests on a published source: the IANA registry of
// enhanced status codes (RFC 3463 and the RFCs that add to it), RFC 5321
// for the three digit codes, Google's list of Gmail SMTP errors,
// Microsoft's list of Exchange Online nondelivery report codes with its
// Outlook.com sender requirements, and Yahoo's SMTP error page. A rule
// marked text reads a word the reply itself carries, and says so. A
// reply nothing covers is shown as written with no meaning attached.
// The sources, with their addresses and the day they were read, are in
// docs/sentences.md.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const P = HA.parse;
  const say = (state, t, p) => P.sentence(state, t, p, []);

  const SOURCES = {
    google: 'Google, Gmail SMTP errors and codes',
    microsoft: 'Microsoft, Email nondelivery reports and SMTP errors in Exchange Online',
    outlook: 'Microsoft, Outlook\'s New Requirements for High Volume Senders',
    yahoo: 'Yahoo Sender Hub, SMTP Error Codes',
    iana: 'IANA, SMTP Enhanced Status Codes registry',
    rfc5321: 'RFC 5321, section 4.2.3',
    rfc6647: 'RFC 6647, Email Greylisting',
    text: 'the words of the reply itself',
  };

  // The registry's name for each subject and detail (X.subject.detail).
  const REGISTRY = {
    '0.0': 'Other undefined status', '1.0': 'Other address status', '1.1': 'Bad destination mailbox address', '1.2': 'Bad destination system address',
    '1.3': 'Bad destination mailbox address syntax', '1.4': 'Destination mailbox address ambiguous', '1.5': 'Destination address valid',
    '1.6': 'Destination mailbox has moved, no forwarding address', '1.7': 'Bad sender\'s mailbox address syntax', '1.8': 'Bad sender\'s system address',
    '1.9': 'Message relayed to non-compliant mailer', '1.10': 'Recipient address has null MX', '2.0': 'Other or undefined mailbox status',
    '2.1': 'Mailbox disabled, not accepting messages', '2.2': 'Mailbox full', '2.3': 'Message length exceeds administrative limit',
    '2.4': 'Mailing list expansion problem', '3.0': 'Other or undefined mail system status', '3.1': 'Mail system full',
    '3.2': 'System not accepting network messages', '3.3': 'System not capable of selected features', '3.4': 'Message too big for system',
    '3.5': 'System incorrectly configured', '4.0': 'Other or undefined network or routing status', '4.1': 'No answer from host', '4.2': 'Bad connection',
    '4.3': 'Directory server failure', '4.4': 'Unable to route', '4.5': 'Mail system congestion', '4.6': 'Routing loop detected', '4.7': 'Delivery time expired',
    '5.0': 'Other or undefined protocol status', '5.1': 'Invalid command', '5.2': 'Syntax error', '5.3': 'Too many recipients', '5.4': 'Invalid command arguments',
    '5.5': 'Wrong protocol version', '6.0': 'Other or undefined media error', '6.1': 'Media not supported', '6.2': 'Conversion required and prohibited',
    '6.3': 'Conversion required but not supported', '6.4': 'Conversion with loss performed', '6.5': 'Conversion failed', '6.6': 'Message content not available',
    '6.7': 'Non-ASCII addresses not permitted for that sender or recipient', '7.0': 'Other or undefined security status',
    '7.1': 'Delivery not authorized, message refused', '7.2': 'Mailing list expansion prohibited', '7.3': 'Security conversion required but not possible',
    '7.4': 'Security features not supported', '7.5': 'Cryptographic failure', '7.6': 'Cryptographic algorithm not supported', '7.7': 'Message integrity failure',
    '7.8': 'Authentication credentials invalid', '7.9': 'Authentication mechanism is too weak', '7.10': 'Encryption needed',
    '7.11': 'Encryption required for requested authentication mechanism', '7.12': 'A password transition is needed', '7.13': 'User account disabled',
    '7.14': 'Trust relationship required', '7.15': 'Priority level is too low', '7.16': 'Message is too big for the specified priority',
    '7.17': 'Mailbox owner has changed', '7.18': 'Domain owner has changed', '7.19': 'RRVS test cannot be completed', '7.20': 'No passing DKIM signature found',
    '7.21': 'No acceptable DKIM signature found', '7.22': 'No valid author-matched DKIM signature found', '7.23': 'SPF validation failed',
    '7.24': 'SPF validation error', '7.25': 'Reverse DNS validation failed', '7.26': 'Multiple authentication checks failed',
    '7.27': 'Sender address has null MX', '7.28': 'Mail flood detected', '7.29': 'ARC validation failure', '7.30': 'REQUIRETLS support required',
  };
  // RFC 5321 4.2.3, with 556 from RFC 7504.
  const BASIC = {
    421: 'Service not available, closing transmission channel', 450: 'Requested mail action not taken: mailbox unavailable',
    451: 'Requested action aborted: local error in processing', 452: 'Requested action not taken: insufficient system storage',
    455: 'Server unable to accommodate parameters', 500: 'Syntax error, command unrecognized', 501: 'Syntax error in parameters or arguments',
    502: 'Command not implemented', 503: 'Bad sequence of commands', 504: 'Command parameter not implemented',
    550: 'Requested action not taken: mailbox unavailable', 551: 'User not local', 552: 'Requested mail action aborted: exceeded storage allocation',
    553: 'Requested action not taken: mailbox name not allowed', 554: 'Transaction failed', 555: 'MAIL FROM or RCPT TO parameters not recognized or not implemented',
    556: 'Domain does not accept mail',
  };
  // Three digit codes a line may open with and still be read as a reply.
  const REPLY_CODES = new Set(['421', '450', '451', '452', '454', '455', '500', '501', '502', '503', '504', '521', '523', '530', '534', '535', '550', '551', '552', '553', '554', '555', '556']);

  const UI = {
    head: 'Why the message came back', said: 'What the server said', todo: 'What to do', who: 'Who fixes it', to: 'Sent to', tech: 'Technical details',
    refused: 'Refused', temporary: 'Temporary', delayed: 'Delayed', next: 'Check the sending domain', more: 'more not shown',
  };

  // Who fixes it and what to do, by the kind of refusal. generic is the
  // plain reading used when only the registry names the code.
  const F = (generic, who, steps) => ({ generic, who, steps });
  const FAMILY = {
    address: F('{R} says the address does not exist.',
      ['The sender. The address is wrong, or the mailbox behind it is gone.', 'Whoever sent the message. The address is wrong, or it no longer exists.'],
      [['Check the address for typos, and confirm it with the recipient some other way.', 'Check the address for typing mistakes, and confirm it with the recipient some other way.'],
        ['On a mailing list, remove the address. Yahoo\'s error page asks senders to remove addresses that return permanent errors.', 'If the address is on a mailing list, take it off. Sending again to an address that does not exist counts against the sender.']]),
    domain: F('{R} says the domain in the address takes no mail.',
      ['The sender first. If the domain is spelled correctly, its owner has to fix its MX records.', 'Whoever sent the message first. If the address is right, the owner of that domain has a DNS problem to fix.'],
      [['Check the domain of the address, the part after the @, for typos.', 'Check the part of the address after the @ for typing mistakes.'],
        ['If it is correct, the domain has no usable MX record or publishes a null MX (RFC 7505). Reach the recipient another way.', 'If it is right, that domain has no mail server on record. Reach the recipient another way and tell them.']]),
    mailbox: F('{R} says the mailbox is not taking mail right now.',
      ['The recipient. The mailbox is full or switched off.', 'Only the recipient can fix this. Their mailbox is full or switched off.'],
      [['Reach the recipient another way. Nothing on the sending side changes this.', 'Reach the recipient another way and let them know their mailbox is not taking mail.']]),
    rcptrate: F('{R} says the recipient is getting mail faster than the mailbox allows.',
      ['Nobody on the sending side. The limit belongs to the recipient\'s mailbox.', 'Nobody on the sending side. The limit is on the recipient\'s mailbox.'],
      [['Send again later. The reply describes a limit on what this recipient may receive.', 'Wait and send the message again later.']]),
    size: F('{R} says the message is too large.',
      ['The sender. The message is over a size limit the receiving system sets.', 'Whoever sent the message. It is larger than the receiving system allows.'],
      [['Send a smaller message: remove or shrink the attachments, or share a link to the file.', 'Send a smaller message. Remove or shrink the attachments, or share a link to the file.']]),
    recipients: F('{R} says the message names too many recipients.',
      ['The sender. The message exceeds a limit on recipients for one message.', 'Whoever sent the message. It went to more addresses at once than the server allows.'],
      [['Send to fewer recipients in one message.', 'Send the message to fewer addresses at a time.']]),
    auth: F('{R} turned the message away because it could not prove who sent it.',
      ['The owner of the sending domain, with the service that sends its mail. SPF, DKIM, and DMARC are DNS records of that domain.', 'Whoever manages email for the sending domain. The fix is in the domain\'s DNS settings and at the service that sends its mail.'],
      [['Send a test from the same system to a mailbox you can open, and decode its headers here. The receiver\'s Authentication-Results name the check that fails and the domain it fails for.', 'Send a test from the same system to a mailbox you can open. Paste its headers here to see which check fails.'],
        ['Have the sending service sign with DKIM for the From domain, and list it in the SPF record of a Return-Path domain that aligns with the From domain.', 'Set up the sending service to sign mail as your own domain, and add it to your domain\'s list of servers allowed to send.'],
        ['A forward or a mailing list can break SPF and DKIM for a domain that is set up correctly (RFC 7960), so check whether this message was forwarded.', 'If the message was forwarded on its way, the forward may have broken the check, not your setup.']]),
    sendhost: F('{R} turned the message away because of how the sending server presents itself.',
      ['Whoever runs the sending server. Reverse DNS belongs to the owner of the IP address, usually the hosting or internet provider.', 'Whoever runs the sending server, with the company that provides its internet address.'],
      [['Give the sending IP a PTR record whose name resolves back to the same IP, and have the server use that name when it connects.', 'Ask the hosting or internet provider to give the server\'s address a name (reverse DNS) that leads back to the same address.'],
        ['Or send through your email provider\'s outgoing server and not straight from this address.', 'Or send through your email provider\'s outgoing server and not straight from this machine.']]),
    reputation: F('{R} turned the message away because of the sender\'s reputation.',
      ['The sender. Reputation follows the sending IP and domain, and the mail sent from them.', 'The sender. The receiving system judges the sending server and domain by the mail they have sent.'],
      [['Find the cause before sending more: a compromised account or web form, a new or old list, or a jump in volume.', 'Find the cause before sending more. Look for a hacked account or website form, a list people did not sign up for, or a sudden jump in volume.'],
        ['Confirm SPF, DKIM, and DMARC pass for this mail by decoding a delivered test message here.', 'Check that this mail proves who sent it. Paste the headers of a delivered test message here.'],
        ['Where the reply names a blocklist or a removal form, use it once the cause is fixed.', 'If the reply names a blocklist or a removal form, use it once the cause is fixed.']]),
    rate: F('{R} is holding mail from this sender back for now.',
      ['The sending server or service. It is sending faster than the receiving system accepts.', 'Whoever runs the sending server or service. It is sending faster than the receiving system accepts.'],
      [['Let the sending server retry, and lower the sending rate to this provider.', 'Let the sending server try again by itself, and slow down sending to this provider.'],
        ['If the refusals continue, review what is being sent and to whom, as for a reputation problem.', 'If it keeps happening, look at what is being sent and to whom.']]),
    content: F('{R} turned the message away because of what is in it.',
      ['The sender. The receiving system objected to the content of the message.', 'Whoever sent the message. The receiving system objected to something in it.'],
      [['Check the message for attachment types the receiver blocks and for links to sites with a poor reputation, then send it without them.', 'Check the message for attachments the receiving system blocks and for links to doubtful sites, then send it without them.'],
        ['If you did not send it, an account or a web form on your domain may be sending unwanted mail.', 'If you did not send it, an account or a form on your website may be sending unwanted mail.']]),
    rcptpolicy: F('{R} turned the message away under a rule on the receiving side.',
      ['The recipient\'s email administrator. The rule that refused the message is on the receiving side.', 'Only the recipient\'s email administrator can change this. The rule is on their side.'],
      [['Reach the recipient another way and ask their administrator to allow your address, domain, or sending IP.', 'Reach the recipient another way, and ask their email administrator to allow your address or domain.']]),
    senderorg: F('The sender\'s own mail system stopped the message.',
      ['The sender\'s own email administrator. The message was stopped before it left the sending organization.', 'The email administrator of the organization that sent the message. It was stopped before it left.'],
      [['Ask your organization\'s email administrator. The setting that stopped the message is in your own mail system.', 'Ask your organization\'s email administrator. The setting that stopped this message is in your own mail system.']]),
    senderblocked: F('The sender\'s own mail system has blocked the sending account.',
      ['The sender\'s email administrator. The provider restricted the sending account or tenant.', 'The email administrator of the organization that sent the message. The email provider has blocked the sending account.'],
      [['Reset the account\'s password and review its rules and sign-ins. Microsoft says this block usually follows a compromised account.', 'Change the account\'s password and check it for rules or sign-ins you do not recognize. Microsoft says this block usually follows a hacked account.'],
        ['Then have the administrator lift the restriction with the provider.', 'Then ask the administrator to have the block lifted.']]),
    senderlimit: F('The sender\'s own mail system stopped the message at a sending limit.',
      ['The sender. The account or organization reached a sending limit at its own provider.', 'Whoever sent the message. The account reached a sending limit at its own email provider.'],
      [['Wait for the limit to reset, then send again. The published limits count over 24 hours.', 'Wait a day for the limit to reset, then send again.'],
        ['If the account did not send that much mail, check it for misuse.', 'If you did not send that much mail, check the account for misuse.']]),
    tlsin: F('{R} accepts only encrypted connections, and the sending server did not use one.',
      ['Whoever runs the sending server. It has to offer STARTTLS when it sends.', 'Whoever runs the sending server. It has to send over an encrypted connection.'],
      [['Turn on STARTTLS for outgoing mail on the sending server.', 'Ask whoever runs the sending server to turn on encrypted sending (STARTTLS).']]),
    tlsout: F('The sending system could not verify the security of the recipient\'s mail server.',
      ['The recipient\'s domain. Its MTA-STS policy, DANE records, or mail server certificate do not match, so a sender that enforces them cannot deliver.', 'The recipient\'s email administrator. The security settings of their mail server do not match what their domain publishes.'],
      [['Tell the recipient another way. Their administrator has to fix the certificate, the MTA-STS policy, or the TLSA and DNSSEC records.', 'Reach the recipient another way. Their email administrator has to fix the security settings of their mail server.']]),
    format: F('{R} turned the message away because it is not built the way email standards require.',
      ['Whoever runs the software that built the message.', 'Whoever runs the system that created the message.'],
      [['Check the message carries exactly one From field with one valid address, one Date, and one Message-ID, and no malformed header fields (RFC 5322 3.6).', 'Ask whoever runs the sending system to check the message has one From line with one valid address, one date, and one message ID.']]),
    relay: F('The server would not pass the message along for this sender.',
      ['The sending side first. The message reached a server that does not accept mail for that recipient from this client.', 'Whoever set up the sending program or device first. The server it used would not pass the message along.'],
      [['Check the outgoing server settings of the program or device that sent it. A submission server wants a sign-in before it relays.', 'Check the outgoing mail settings of the program or device that sent it. It has to sign in before sending.'],
        ['If the recipient\'s domain moved its email recently, its MX records may still point at a server that no longer accepts its mail.', 'If the recipient moved their email recently, their domain may still point at the old mail server. Only they can fix that.']]),
    loop: F('The message went around in a circle between mail servers.',
      ['The administrators of the systems the reply names. A forwarding rule or connector sends the message in a loop.', 'The email administrators on the receiving side, most often. A forwarding rule sends the message in a circle.'],
      [['Tell the recipient another way. The forwarding rule or connector that loops has to be changed.', 'Reach the recipient another way. A forwarding rule on their side has to be changed.']]),
    network: F('The sending server could not reach the recipient\'s mail server in time.',
      ['Usually the receiving side. Its server did not answer, or its DNS does not lead to a working one.', 'Usually the receiving side. Their mail server did not answer.'],
      [['Send again later.', 'Send the message again later.'],
        ['If it keeps failing, check the recipient domain\'s MX records and whether its server answers on port 25.', 'If it keeps failing, reach the recipient another way. Their mail server may be down.']]),
    wait: F('{R} put the message off for now.',
      ['Nobody. The condition is temporary and on the receiving side.', 'Nobody needs to do anything yet.'],
      [['Nothing to do. The sending server retries by itself.', 'Nothing to do. The sending server tries again by itself.']]),
    login: F('The outgoing mail server did not accept the sign-in.',
      ['Whoever set up the program or device that sends the mail.', 'Whoever set up the program or device that sends the mail.'],
      [['Check the user name and password in its outgoing server settings. Many providers want an app password or OAuth, not the account password.', 'Check the user name and password in its outgoing mail settings. Many email providers need a separate app password there.']]),
    refused: F('{R} refused the message and its code does not say why.',
      ['The reply does not say whose rule refused the message.', 'The reply does not say whose rule turned the message away.'],
      [['Read the server\'s own words for a reason or a link, then ask the recipient\'s email administrator.', 'Read the server\'s own words for a reason or a link. Then ask the recipient\'s email administrator.']]),
    unknown: F('This page has no reading for this reply. The server\'s own words are the best guide.', null, []),
  };

  // The rules, first match wins: a provider's own list first, then words
  // the reply carries, then the registry by code. Each holds a sample
  // reply the tests decode, so no rule can sit unreachable behind another.
  const G = (r) => r.provider === 'google', M = (r) => r.provider === 'microsoft', Y = (r) => r.provider === 'yahoo';
  const d = (r, ...ds) => !!r.enh && ds.includes(r.enh.slice(2));
  const has = (r, re) => re.test(r.lower);
  const between = (r, subject, lo, hi) => { if (!r.enh) return false; const [, s, n] = r.enh.split('.').map(Number); return s === subject && n >= lo && n <= hi; };
  const rule = (id, family, source, when, eg, t, p) => ({ id, family, source, when, eg, t, p });
  const NOT = '{R} did not accept the message because ';
  const AWAY = '{R} turned the message away because ';
  const RULES = [
    // Google
    rule('g-custom-rule', 'rcptpolicy', 'google', (r) => G(r) && (has(r, /\bgcdp\b/) || has(r, /policy that prohibits/)),
      '550 5.7.1 This message violates shop.example email policy. - gcdp abc123 - gsmtp',
      '{R} applied an administrator\'s rule. The gcdp tag marks a custom policy a Google Workspace administrator created, and it can sit on the sending or the receiving side.',
      '{R} turned the message away under a rule a Google Workspace administrator made. The rule may be at the recipient\'s organization or at the sender\'s.'),
    rule('g-dmarc-dns', 'auth', 'google', (r) => G(r) && d(r, '7.26') && has(r, /temporary dns/),
      '451 4.7.26 Unauthenticated email from shop.example is not accepted due to domain\'s DMARC policy, but temporary DNS failures prevent authentication. - gsmtp',
      '{R} could not complete authentication because of temporary DNS failures, and the From domain\'s DMARC policy does not accept unauthenticated mail.',
      '{R} could not finish the sender check (DMARC) because a DNS lookup failed for now. The sender\'s domain asks for unproven mail to be turned away.'),
    rule('g-dmarc', 'auth', 'google', (r) => G(r) && d(r, '7.26') && has(r, /dmarc policy/),
      '550-5.7.26 Unauthenticated email from shop.example is not accepted due to domain\'s 550-5.7.26 DMARC policy. Please contact the administrator of shop.example domain. 550 5.7.26 abc123 - gsmtp',
      NOT + 'it failed DMARC, and the From domain\'s DMARC policy asks receivers not to accept unauthenticated mail.',
      AWAY + 'it failed the sender check (DMARC). The sender\'s own domain asks for failures to be refused.'),
    rule('g-spf-hardfail', 'auth', 'google', (r) => G(r) && d(r, '7.26') && has(r, /hard fail|\(-all\)/),
      '550 5.7.26 The MAIL FROM domain [bounce.shop.example] has an SPF record with a hard fail policy (-all) but it fails to pass SPF checks with the ip: [203.0.113.9]. - gsmtp',
      NOT + 'the MAIL FROM domain publishes an SPF record ending in -all, and the sending IP does not pass it.',
      AWAY + 'the sending server is not on the list of servers allowed to send for the domain. That list tells receivers to refuse all others.'),
    rule('g-unauthenticated', 'auth', 'google', (r) => G(r) && d(r, '7.26'),
      '550 5.7.26 This mail has been blocked because the sender is unauthenticated. Gmail requires all senders to authenticate with either SPF or DKIM. Authentication results: DKIM = did not pass SPF [shop.example] with ip: [203.0.113.9] = did not pass. - gsmtp',
      NOT + 'neither SPF nor DKIM passed. Gmail requires every sender to authenticate with one of them.',
      AWAY + 'nothing proved who sent it. Gmail wants every message signed, or sent from a server on the sending domain\'s allowed list.'),
    rule('g-spf', 'auth', 'google', (r) => G(r) && d(r, '7.27'),
      '550 5.7.27 This message was blocked because it didn\'t pass SPF authentication. Gmail requires bulk email senders to authenticate their email with SPF. - gsmtp',
      NOT + 'SPF did not pass. Gmail requires bulk senders to authenticate with SPF.',
      AWAY + 'the sending server is not on the list of servers allowed to send for the domain. Gmail requires that of bulk senders.'),
    rule('g-dkim', 'auth', 'google', (r) => G(r) && d(r, '7.30'),
      '550 5.7.30 This message was blocked because it didn\'t pass DKIM authentication. Gmail requires bulk email senders to authenticate their email with DKIM. - gsmtp',
      NOT + 'DKIM did not pass. Gmail requires bulk senders to sign with DKIM.',
      AWAY + 'its digital signature did not check out. Gmail requires bulk senders to sign their mail.'),
    rule('g-no-dmarc', 'auth', 'google', (r) => G(r) && d(r, '7.40') && has(r, /dmarc/),
      '550 5.7.40 Your message was blocked because the sending domain doesn\'t have a DMARC record or the DMARC record doesn\'t specify a DMARC policy. - gsmtp',
      NOT + 'the sending domain has no DMARC record, or its record names no policy. Gmail requires one of bulk senders.',
      AWAY + 'the sending domain has no DMARC setting. Gmail requires one of bulk senders.'),
    rule('g-not-aligned', 'auth', 'google', (r) => G(r) && d(r, '7.32'),
      '550 5.7.32 Your email was blocked because the From: header (RFC5322) in this message isn\'t aligned with either the authenticated SPF or DKIM organizational domain. - gsmtp',
      NOT + 'the From domain (RFC5322.From) is not aligned with the authenticated SPF or DKIM organizational domain.',
      AWAY + 'the domain in the From address does not match the domain that signed the message, or the one its server sent for.'),
    rule('g-spf-record', 'auth', 'google', (r) => G(r) && d(r, '7.24'),
      '550 5.7.24 The SPF record of the sending domain has one or more suspicious entries. - gsmtp',
      NOT + 'the SPF record of the sending domain has one or more entries Gmail calls suspicious.',
      AWAY + 'the sending domain\'s list of allowed servers holds entries Gmail finds suspicious.'),
    rule('g-ipv6', 'sendhost', 'google', (r) => G(r) && has(r, /ipv6 sending guidelines/),
      '550 5.7.1 This message does not meet IPv6 sending guidelines regarding PTR records and authentication. - gsmtp',
      NOT + 'it does not meet Gmail\'s IPv6 guidelines on PTR records and authentication.',
      AWAY + 'the sending server\'s IPv6 address has no name on record (reverse DNS), or the message did not prove who sent it.'),
    rule('g-ptr', 'sendhost', 'google', (r) => G(r) && (d(r, '7.25', '7.23') || has(r, /ptr record/)),
      '550 5.7.25 This message was blocked because the sending IP address doesn\'t have a PTR record, or the forwarding DNS entry doesn\'t reference the sending IP address. - gsmtp',
      NOT + 'the sending IP has no PTR record, or the PTR name\'s forward DNS does not point back to that IP.',
      AWAY + 'the sending server\'s address has no name on record (reverse DNS), or the name does not lead back to it.'),
    rule('g-tls-recipient', 'tlsin', 'google', (r) => G(r) && has(r, /tls required for rcpt domain/),
      '421 4.7.0 TLS required for RCPT domain, closing connection. - gsmtp',
      '{R} closed the connection because the recipient\'s domain requires TLS and the sending server did not use it.',
      AWAY + 'the recipient\'s domain accepts only encrypted connections, and the sending server did not use one.'),
    rule('g-tls', 'tlsin', 'google', (r) => G(r) && d(r, '7.29'),
      '550 5.7.29 This message was blocked because it wasn\'t sent over a TLS connection. Gmail requires all bulk email senders to use TLS/SSL for SMTP connections. - gsmtp',
      NOT + 'it was not sent over TLS. Gmail requires TLS of bulk senders.',
      AWAY + 'the sending server did not use an encrypted connection. Gmail requires one of bulk senders.'),
    rule('g-rate', 'reputation', 'google', (r) => G(r) && d(r, '7.28'),
      '421 4.7.28 Gmail has detected an unusual rate of unsolicited email originating from your DKIM domain shop.example. To protect our users from spam, email sent from your domain has been temporarily rate limited. - gsmtp',
      '{R} detected an unusual rate of mail, or of unsolicited mail, tied to this sender\'s IP, netblock, SPF or DKIM domain, or a URL domain, and limited it.',
      '{R} saw an unusual amount of mail, or of unwanted mail, from this sender and is holding it back.'),
    rule('g-reputation-ip', 'reputation', 'google', (r) => G(r) && has(r, /reputation of the sending ip/),
      '550 5.7.1 This message is likely suspicious due to the very low reputation of the sending IP address. - gsmtp',
      NOT + 'of the very low reputation of the sending IP address.',
      AWAY + 'the sending server\'s address has a very poor reputation with Gmail.'),
    rule('g-reputation-domain', 'reputation', 'google', (r) => G(r) && has(r, /reputation of the sending domain/),
      '550 5.7.1 This message is likely suspicious due to the very low reputation of the sending domain. - gsmtp',
      NOT + 'of the very low reputation of the sending domain.',
      AWAY + 'the sending domain has a very poor reputation with Gmail.'),
    rule('g-content', 'content', 'google', (r) => G(r) && has(r, /nature of the content or the links/),
      '421 4.7.0 This message is suspicious due to the nature of the content or the links within. - gsmtp',
      NOT + 'of the nature of its content or of the links in it.',
      AWAY + 'of its content or the links in it.'),
    rule('g-security', 'content', 'google', (r) => G(r) && has(r, /potential security issue/),
      '552 5.7.0 This message was blocked because its content presents a potential security issue. - gsmtp',
      '{R} blocked the message because its content presents a potential security issue. Google points to its list of blocked file types.',
      '{R} blocked the message because something in it, usually an attachment, looks unsafe.'),
    rule('g-unsolicited', 'reputation', 'google', (r) => G(r) && has(r, /likely unsolicited/),
      '550 5.7.1 This message is likely unsolicited email. To reduce the amount of spam sent to Gmail, this message has been blocked. - gsmtp',
      NOT + 'it judged it likely unsolicited mail.',
      AWAY + 'it looks like unwanted mail.'),
    rule('g-format', 'format', 'google', (r) => G(r) && (has(r, /rfc 5322 compliant|missing a valid|multiple addresses in the from|malformed|encoded-word syntax|unicode character in a disallowed/)),
      '550 5.7.1 This message is not RFC 5322 compliant because it has multiple From: headers. - gsmtp',
      NOT + 'its header fields break RFC 5322: a missing, repeated, or malformed From, Message-ID, or other field.',
      AWAY + 'it is not built the way email standards require, for example a missing or doubled From line.'),
    rule('g-direct', 'sendhost', 'google', (r) => G(r) && has(r, /not authorized to send email directly/),
      '550 5.7.1 The IP you\'re using to send email is not authorized to send email directly to our servers. Use the SMTP relay at your service provider instead. - gsmtp',
      NOT + 'the sending IP is not authorized to send directly to Google\'s servers. Google says to use the service provider\'s SMTP relay.',
      AWAY + 'this kind of internet address may not send straight to Gmail. Google says to send through the email provider\'s outgoing server.'),
    rule('g-relay', 'relay', 'google', (r) => G(r) && has(r, /relay denied|credentials for relay|sending denied/),
      '550 5.7.0 Mail relay denied [203.0.113.9]. Invalid credentials for relay for one of the domains in: shop.example - gsmtp',
      'Google\'s SMTP relay service refused the message: the sending IP or domain is not registered for relay in the Workspace account, or the account is suspended.',
      'Google\'s outgoing mail service would not send this message on. The sending device or domain is not set up in the Google Workspace account.'),
    rule('g-no-user', 'address', 'google', (r) => G(r) && d(r, '1.1'),
      '550-5.1.1 The email account that you tried to reach does not exist. Please try double-checking the recipient\'s email address for typos. 550 5.1.1 abc123 - gsmtp',
      '{R} says the email account does not exist.',
      '{R} says the address does not exist.'),
    rule('g-no-domain', 'domain', 'google', (r) => G(r) && d(r, '1.2'),
      '553 5.1.2 We weren\'t able to find the recipient domain. Please check for any spelling errors. - gsmtp',
      'Google could not find the recipient domain.',
      'Google could not find the domain in the address, the part after the @.'),
    rule('g-inactive', 'mailbox', 'google', (r) => G(r) && d(r, '2.1') && has(r, /inactive|disabled/),
      '550 5.2.1 The email account that you tried to reach is inactive. - gsmtp',
      '{R} says the email account is inactive.',
      '{R} says the mailbox is switched off.'),
    rule('g-recipient-rate', 'rcptrate', 'google', (r) => G(r) && d(r, '2.1'),
      '450 4.2.1 The user you are trying to contact is receiving mail at a rate that prevents additional messages from being delivered. - gsmtp',
      '{R} says the recipient is receiving mail at a rate that prevents more from being delivered.',
      '{R} says the recipient is getting mail faster than the mailbox allows.'),
    rule('g-full', 'mailbox', 'google', (r) => G(r) && d(r, '2.2'),
      '552 5.2.2 The recipient\'s inbox is out of storage space and inactive. - gsmtp',
      '{R} says the recipient\'s inbox is out of storage space.',
      '{R} says the recipient\'s mailbox is full.'),
    rule('g-header-size', 'format', 'google', (r) => G(r) && d(r, '3.4') && has(r, /header/),
      '552 5.3.4 Your message exceeded Google\'s message header size limits. - gsmtp',
      NOT + 'its header exceeds Google\'s limits on total header size, on the number of fields, or on one field.',
      AWAY + 'the hidden technical lines at the top of the message are larger than Gmail allows.'),
    rule('g-size', 'size', 'google', (r) => G(r) && d(r, '3.4'),
      '552 5.3.4 Your message exceeded Google\'s message size limits. - gsmtp',
      NOT + 'it exceeds Google\'s limits on message size or on the number of attachments.',
      AWAY + 'it is larger than Gmail allows, or has too many attachments.'),
    rule('g-sending-limit', 'senderlimit', 'google', (r) => G(r) && d(r, '4.5') && has(r, /limit exceeded/),
      '550 5.4.5 Daily user sending limit exceeded. - gsmtp',
      'Google stopped the message at the sender\'s own account: the daily sending limit, or the SMTP relay limit, was exceeded.',
      'Google stopped the message at the sender\'s own account. The account reached its daily sending limit.'),
    rule('g-loop', 'loop', 'google', (r) => G(r) && d(r, '4.6'),
      '554 5.4.6 Message exceeded 50 hops, this may indicate a mail loop. - gsmtp',
      'Google stopped the message after more than 50 Received hops, which may show a mail loop.',
      'Google stopped the message after it passed through more than 50 servers, which usually means it was going in a circle.'),
    rule('g-too-many', 'recipients', 'google', (r) => G(r) && d(r, '5.3'),
      '550 5.5.3 Too many recipients for this sender. - gsmtp',
      '{R} says the message, or the sender, names too many recipients.',
      '{R} says the message went to too many addresses at once.'),
    rule('g-login', 'login', 'google', (r) => G(r) && (d(r, '7.8', '7.80', '7.90', '7.14') || has(r, /authentication required|password/)),
      '535 5.7.8 Username and Password not accepted. - gsmtp',
      'Google\'s submission server did not accept the sign-in: the credentials were refused, or an application-specific password is required.',
      'Google\'s outgoing mail server did not accept the user name and password.'),
    rule('g-busy', 'wait', 'google', (r) => G(r) && r.temp && (d(r, '3.0', '4.2', '4.5', '7.0') && has(r, /temporary system problem|server busy|timeout|try again later|connection expired|temporarily rejected/)),
      '421 4.3.0 Temporary System Problem. Try again later. - gsmtp',
      '{R} reported a temporary problem on its own side and asked the sender to try again later.',
      '{R} had a temporary problem on its own side and asked for the message to be sent again later.'),

    // Microsoft
    rule('m-auth-level', 'auth', 'outlook', (r) => d(r, '7.515'),
      '550 5.7.515 Access denied, sending domain SHOP.EXAMPLE does not meet the required authentication level. The sender\'s domain in the 5322.From address doesn\'t meet the authentication requirements defined for the sender. Spf= Fail , Dkim= Pass , DMARC= Fail [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft did not accept the message because the From domain does not meet its required authentication level. Outlook.com requires SPF and DKIM to pass, and an aligned DMARC record, of domains sending over 5,000 messages a day.',
      'Microsoft turned the message away because the sending domain does not prove its mail the way Outlook.com requires. Large senders must sign their mail, list their servers, and publish a DMARC setting.'),
    rule('m-dmarc-reject', 'auth', 'microsoft', (r) => d(r, '7.509'),
      '550 5.7.509 Access denied, sending domain shop.example does not pass DMARC verification and has a DMARC policy of reject. [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft did not accept the message because the From domain (RFC5322.From) does not pass DMARC and its DMARC record carries p=reject.',
      'Microsoft turned the message away because it failed the sender check (DMARC), and the sender\'s own domain asks for failures to be refused.'),
    rule('m-spf', 'auth', 'microsoft', (r) => M(r) && d(r, '7.23'),
      '550 5.7.23 The message was rejected because of Sender Policy Framework violation [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft did not accept the message because of an SPF violation: the sending IP is not authorized by the MAIL FROM domain\'s SPF record.',
      'Microsoft turned the message away because the sending server is not on the list of servers allowed to send for the domain.'),
    rule('m-ipv6-auth', 'auth', 'microsoft', (r) => d(r, '7.26') && has(r, /ipv6/),
      '450 4.7.26 Access denied, a message sent over IPv6 [2001:db8::25] must pass either SPF or DKIM validation, this message is not signed [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft did not accept the message because mail sent to it over IPv6 must pass SPF or DKIM, and this message passed neither.',
      'Microsoft turned the message away because nothing proved who sent it, which Microsoft requires of mail arriving over IPv6.'),
    rule('m-ipv6-ptr', 'sendhost', 'microsoft', (r) => M(r) && d(r, '7.25'),
      '550 5.7.25 Access denied, the sending IPv6 address [2001:db8::25] must have a reverse DNS record [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft did not accept the message because the sending IPv6 address has no reverse DNS record.',
      'Microsoft turned the message away because the sending server\'s IPv6 address has no name on record (reverse DNS).'),
    rule('m-no-recipient', 'address', 'microsoft', (r) => (d(r, '1.10') && has(r, /recipient ?not ?found/)) || (M(r) && d(r, '1.1')) || (d(r, '5.0') && has(r, /mailbox unavailable/)) || (d(r, '4.1') && has(r, /recipient address rejected: access denied/)) || d(r, '7.504', '7.505'),
      '550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient pat@receiver.example not found by SMTP address lookup',
      'Microsoft\'s SMTP address lookup did not find the recipient: the address does not exist in the receiving organization.',
      'Microsoft says the address does not exist at the recipient\'s organization.'),
    rule('m-relay', 'relay', 'microsoft', (r) => (d(r, '4.1') && has(r, /relay access denied/)) || d(r, '7.64') || (M(r) && has(r, /unable to relay/)),
      '550 5.4.1 Relay Access Denied [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'The server that answered does not accept mail for the recipient\'s domain. Microsoft names a mail server or DNS misconfiguration as the cause.',
      'The mail server that answered does not handle mail for the recipient\'s domain. Microsoft says a server or DNS setup mistake causes this.'),
    rule('m-internal-only', 'rcptpolicy', 'microsoft', (r) => d(r, '7.12', '7.133', '7.134', '7.135', '7.136') || (M(r) && d(r, '7.13')),
      '550 5.7.133 RESOLVER.RST.SenderNotAuthenticatedForGroup; authentication required; Delivery restriction check failed because the sender was not authenticated when sending to this group',
      'The recipient address, a mailbox, group, or public folder, is set up to reject messages sent from outside its organization.',
      'The recipient\'s address is set to take mail only from inside their own organization.'),
    rule('m-group', 'rcptpolicy', 'microsoft', (r) => d(r, '7.124'),
      '550 5.7.124 RESOLVER.RST.RestrictedToRecipientsPermission; not authorized to send to recipient because the sender isn\'t on the recipient\'s list of senders to accept mail from',
      'The sender is not on the allowed-senders list of the distribution group the message went to.',
      'The message went to a group address that only accepts mail from senders on its own list, and the sender is not on it.'),
    rule('m-account-blocked', 'senderblocked', 'microsoft', (r) => d(r, '1.8', '7.501', '7.502', '7.503'),
      '550 5.1.8 Access denied, bad outbound sender AS(42004)',
      'Microsoft blocked the sending account for sending too much spam. Microsoft says this typically means the account was compromised.',
      'Microsoft blocked the sending account for sending too much unwanted mail. Microsoft says this usually means the account was hacked.'),
    rule('m-tenant-blocked', 'senderblocked', 'microsoft', (r) => d(r, '7.705', '7.708', '7.750'),
      '550 5.7.708 Service unavailable. Access denied, traffic not accepted from this IP.',
      'Microsoft restricted the sending tenant: most of its traffic was detected as suspicious, or it sent from unregistered domains.',
      'Microsoft restricted the whole sending organization because much of its mail looked suspicious.'),
    rule('m-ip-banned', 'reputation', 'microsoft', (r) => d(r, '7.511') || between(r, 7, 606, 649),
      '550 5.7.606 Access denied, banned sending IP [203.0.113.9]. To request removal from this list please visit the delist portal.',
      'Microsoft banned the sending IP address. Its list of codes points to the delist portal for removal.',
      'Microsoft has banned the sending server\'s address. Microsoft has a removal form called the delist portal.'),
    rule('m-recipient-block', 'rcptpolicy', 'microsoft', (r) => d(r, '7.507', '7.513'),
      '550 5.7.513 Service unavailable, Client host [203.0.113.9] blocked by receiver.example using Customer Block list (AS16012607)',
      'The recipient\'s organization blocked the sending IP address, by its own block list.',
      'The recipient\'s organization has blocked the sending server\'s address.'),
    rule('m-sending-limit', 'senderlimit', 'microsoft', (r) => d(r, '1.90', '7.232', '7.233', '7.236') || (d(r, '2.2') && has(r, /submission quota/)),
      '550 5.1.90 Your message can\'t be sent because you\'ve reached your daily limit for message recipients',
      'Microsoft stopped the message at the sender\'s own account or tenant: a recipient rate limit, a message rate limit, or the tenant\'s external recipient limit was exceeded.',
      'Microsoft stopped the message at the sender\'s own account. The account or organization reached a sending limit.'),
    rule('m-recipient-limit', 'rcptrate', 'microsoft', (r) => d(r, '2.121', '2.122') || (d(r, '3.2') && has(r, /thread limit/)),
      '550 5.2.122 RESOLVER.RST.RecipientRecvLimitExceeded; Recipient\'s per hour message receive limit exceeded',
      'The recipient exceeded the number of messages a Microsoft 365 mailbox may receive in an hour, from this sender or from all senders.',
      'The recipient\'s Microsoft mailbox has received more mail in the last hour than it allows.'),
    rule('m-forwarding', 'senderorg', 'microsoft', (r) => d(r, '7.520'),
      '550 5.7.520 Access denied, Your organization does not allow external forwarding. Please contact your administrator for further assistance. AS(7555)',
      'The sending organization\'s outbound spam filter policy blocked an automatic forward to an outside address.',
      'The message was an automatic forward to an outside address, and the sending organization\'s settings do not allow those.'),
    rule('m-block-list', 'senderorg', 'microsoft', (r) => d(r, '7.703'),
      '550 5.7.703 Your message can\'t be delivered because messages to pat@receiver.example are blocked by your organization using Tenant Allow Block List.',
      'The sending organization blocks that address or domain in its own Tenant Allow/Block List.',
      'The sending organization has that address or domain on its own block list.'),
    rule('m-helo', 'sendhost', 'microsoft', (r) => d(r, '7.506'),
      '550 5.7.506 Access Denied, Bad HELO',
      'Microsoft refused the connection because the sending server introduced itself (HELO) with the receiving server\'s name and not its own.',
      'Microsoft turned the message away because the sending server gave the wrong name for itself when it connected.'),
    rule('m-from', 'format', 'microsoft', (r) => d(r, '7.512', '1.20', '6.241'),
      '550 5.7.512 Access denied, message must be RFC 5322 section 3.6.2 compliant',
      'Microsoft did not accept the message because its From field is missing, invalid, or lists several addresses with no Sender field (RFC 5322 3.6.2).',
      'Microsoft turned the message away because its From line is missing, broken, or names several senders.'),
    rule('m-mta-sts', 'tlsout', 'microsoft', (r) => d(r, '4.8', '7.5') && has(r, /sts/),
      '550 5.4.8 MX hosts of receiver.example failed MTA-STS validation',
      'Microsoft, as the sending system, could not validate the recipient domain against its MTA-STS policy: the MX host or its certificate is not what the policy names.',
      'Microsoft, sending the message, could not confirm the recipient\'s mail server is the one their domain says to trust.'),
    rule('m-dane', 'tlsout', 'microsoft', (r) => between(r, 7, 321, 325),
      '550 5.7.323 tlsa-invalid: The domain failed DANE validation',
      'Microsoft, as the sending system, could not validate the recipient domain with DANE: STARTTLS, the certificate, the TLSA record, or DNSSEC failed.',
      'Microsoft, sending the message, could not confirm the security settings the recipient\'s domain publishes for its mail server.'),
    rule('m-expired', 'network', 'microsoft', (r) => d(r, '4.300') || (d(r, '4.7') && has(r, /expired/)),
      '550 4.4.7 QUEUE.Expired; message expired',
      'The message expired in the sending server\'s queue: it kept trying, and delivery did not complete in time.',
      'The sending server kept trying for a while and then gave up.'),
    rule('m-loop', 'loop', 'microsoft', (r) => d(r, '4.14') || (M(r) && d(r, '4.6')),
      '554 5.4.14 Hop count exceeded - possible mail loop ATTR34 [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft detected a routing loop, which a configuration error causes.',
      'Microsoft stopped the message because it was going around in a circle between mail servers.'),
    rule('m-throttled', 'reputation', 'microsoft', (r) => r.temp && (between(r, 7, 500, 699) || between(r, 7, 850, 899)),
      '451 4.7.650 The mail server [203.0.113.9] has been temporarily rate limited due to IP reputation. (S775) [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com]',
      'Microsoft detected suspicious activity and temporarily restricted the sender while it evaluates further.',
      'Microsoft saw activity it finds suspicious and is holding this sender\'s mail back for now.'),
    rule('m-forwarded-auth', 'auth', 'microsoft', (r) => d(r, '7.367'),
      '550 5.7.367 Remote server returned not permitted to relay',
      'Microsoft ties this reply to SPF or DKIM failures in forwarded or relayed mail, most often in mail flows with gateways that are not Microsoft\'s.',
      'Microsoft links this reply to mail that was forwarded or passed through another service and could no longer prove who sent it.'),

    // Yahoo
    rule('y-no-user', 'address', 'yahoo', (r) => Y(r) && has(r, /(doesn't|does not) have a .{0,40}account|delivery error: dd|user (doesn't|does not) exist/),
      '554 delivery error: dd This user doesn\'t have a yahoo.com account (pat@yahoo.com) [-5] - mta123.mail.mud.yahoo.com',
      '{R} says the account does not exist.',
      '{R} says the address does not exist.'),
    rule('y-deferred', 'reputation', 'yahoo', (r) => has(r, /\[ts[s]?\d+\]/),
      '421 4.7.0 [TSS04] Messages from 203.0.113.9 temporarily deferred due to unexpected volume or user complaints',
      'Yahoo temporarily deferred the message (a TS code). Yahoo gives user complaints, spam-like content, a poor IP reputation, and unusual traffic as the reasons.',
      'Yahoo put the message off for now. Yahoo gives complaints from its users, content that looks like spam, a poor sender reputation, or unusual traffic as the reasons.'),
    rule('y-content', 'content', 'yahoo', (r) => has(r, /\[ph\d+\]/),
      '554 Message not allowed - [PH01] Email not accepted for policy reasons.',
      'Yahoo did not accept the message for its content (a PH code). Yahoo lists viruses, phishing, ransomware, other malicious software, and links to them.',
      'Yahoo turned the message away for what is in it. Yahoo lists viruses, scams, harmful software, and links to them.'),

    // Words the reply itself carries
    rule('t-greylist', 'wait', 'rfc6647', (r) => has(r, /gr[ae]y-?list/),
      '451 4.7.1 Greylisted, please try again in 300 seconds',
      '{R} greylisted the message: it puts off a first attempt from a sender it has not seen and accepts a later one (RFC 6647).',
      '{R} put the message off on purpose. It does that to senders it has not seen before, and takes the message on a later try.'),
    rule('t-blocklist', 'reputation', 'text', (r) => has(r, /blocked using|block ?list|black ?list|spamhaus|spamcop|barracudacentral|\b(dns)?rbl\b|\bdnsbl\b|listed (in|on|at|by)\b/),
      '554 5.7.1 Service unavailable; Client host [203.0.113.9] blocked using zen.spamhaus.example',
      '{R}\'s reply names a blocklist: the sending IP or domain is listed, and the server refuses listed senders.',
      '{R} turned the message away because the sending server or domain is on a blocklist. The server\'s reply names the list.'),
    rule('t-relay', 'relay', 'text', (r) => has(r, /relay(ing)? (access )?(denied|not permitted|not allowed|prohibited)|not permitted to relay|unable to relay|relaying denied/),
      '554 5.7.1 <pat@receiver.example>: Relay access denied',
      '{R} refused to relay: it does not accept mail for that recipient domain from this client.',
      '{R} would not pass the message along. It does not handle mail for that address from this sender.'),
    rule('t-dmarc', 'auth', 'text', (r) => has(r, /dmarc/),
      '550 5.7.1 Email rejected per DMARC policy for shop.example',
      '{R}\'s reply names DMARC: the message failed it, and the server did not accept the failure.',
      '{R} turned the message away because it failed the sender check (DMARC).'),
    rule('t-spf', 'auth', 'text', (r) => has(r, /\bspf\b|sender policy framework/),
      '550 5.7.1 SPF check failed for bounce.shop.example',
      '{R}\'s reply names SPF: the sending IP did not pass for the MAIL FROM domain, and the server did not accept that.',
      '{R} turned the message away because the sending server is not on the list of servers allowed to send for the domain.'),
    rule('t-dkim', 'auth', 'text', (r) => has(r, /dkim|domainkeys/),
      '550 5.7.1 Message rejected: DKIM signature invalid',
      '{R}\'s reply names DKIM: the signature did not verify, or none was acceptable, and the server did not accept that.',
      '{R} turned the message away because its digital signature did not check out.'),
    rule('t-rdns', 'sendhost', 'text', (r) => has(r, /reverse dns|ptr record|\brdns\b|reverse (lookup|hostname)|no ptr\b/),
      '550 5.7.1 Client host rejected: cannot find your reverse hostname, [203.0.113.9]',
      '{R}\'s reply names reverse DNS: the sending IP has no PTR record the server accepts.',
      '{R} turned the message away because the sending server\'s address has no name on record (reverse DNS).'),
    rule('t-no-user', 'address', 'text', (r) => has(r, /user unknown|unknown user|no such (user|recipient|mailbox|address|person)|(recipient|mailbox|address|account|user) (does not|doesn't) exist|mailbox not found|unknown recipient|invalid recipient|recipient (address )?rejected: user|not a valid mailbox|unknown address|no mailbox here/),
      '550 5.1.1 <pat@receiver.example>: Recipient address rejected: User unknown in virtual mailbox table',
      '{R}\'s reply says the recipient is unknown: no such mailbox exists there.',
      '{R} says the address does not exist.'),
    rule('t-full', 'mailbox', 'text', (r) => has(r, /mailbox (is )?full|over ?quota|quota exceeded|exceeded (its |their |the )?(storage|quota)|out of storage/),
      '552 5.2.2 Mailbox full: user is over quota',
      '{R}\'s reply says the recipient\'s mailbox is full or over its quota.',
      '{R} says the recipient\'s mailbox is full.'),
    rule('t-disabled', 'mailbox', 'text', (r) => has(r, /(mailbox|account|user|address) (is |has been )?(disabled|inactive|suspended|deactivated|locked)/),
      '550 5.2.1 This mailbox has been disabled',
      '{R}\'s reply says the mailbox is disabled or inactive.',
      '{R} says the mailbox is switched off.'),
    rule('t-size', 'size', 'text', (r) => has(r, /message (size|is too (large|big)|too (large|big))|size limit|exceeds? (the )?(maximum|fixed|max)? ?(message )?size/),
      '552 5.3.4 Message size exceeds fixed maximum message size',
      '{R}\'s reply says the message exceeds its size limit.',
      '{R} says the message is too large.'),
    rule('t-rate', 'rate', 'text', (r) => has(r, /rate limit|too many (messages|connections|emails|mails)|throttl|temporarily deferred/),
      '421 4.7.0 Too many connections from your host, slow down',
      '{R}\'s reply describes a rate limit: too many messages or connections from this sender in a short time.',
      '{R} is holding mail from this sender back because too much arrived in a short time.'),
    rule('t-spam', 'reputation', 'text', (r) => has(r, /\bspam\b|unsolicited|\bjunk\b/),
      '550 5.7.1 Message rejected as spam by Content Filtering',
      '{R}\'s reply says it classed the message as spam.',
      '{R} turned the message away as spam.'),

    // The registry, by code
    rule('r-address', 'address', 'iana', (r) => d(r, '1.1', '1.3', '1.6'), '550 5.1.1 Requested action not taken', null, null),
    rule('r-domain', 'domain', 'iana', (r) => d(r, '1.2', '1.10') || r.code === '556', '550 5.1.2 Requested action not taken', null, null),
    rule('r-mailbox', 'mailbox', 'iana', (r) => d(r, '2.1', '2.2'), '452 4.2.2 Requested action not taken', null, null),
    rule('r-size', 'size', 'iana', (r) => d(r, '2.3', '3.4'), '552 5.2.3 Requested action not taken', null, null),
    rule('r-recipients', 'recipients', 'iana', (r) => d(r, '5.3'), '452 4.5.3 Requested action not taken', null, null),
    rule('r-auth', 'auth', 'iana', (r) => d(r, '7.20', '7.21', '7.22', '7.23', '7.24', '7.26'), '550 5.7.20 Requested action not taken', null, null),
    rule('r-rdns', 'sendhost', 'iana', (r) => d(r, '7.25'), '550 5.7.25 Requested action not taken', null, null),
    rule('r-tls', 'tlsin', 'iana', (r) => d(r, '7.10', '7.30'), '550 5.7.10 Requested action not taken', null, null),
    rule('r-login', 'login', 'iana', (r) => d(r, '7.8') || r.code === '535', '535 5.7.8 Requested action not taken', null, null),
    rule('r-flood', 'rate', 'iana', (r) => d(r, '7.28'), '451 4.7.28 Requested action not taken', null, null),
    rule('r-loop', 'loop', 'iana', (r) => d(r, '4.6'), '554 5.4.6 Requested action not taken', null, null),
    rule('r-network', 'network', 'iana', (r) => d(r, '4.1', '4.2', '4.4', '4.7'), '451 4.4.1 Requested action not taken', null, null),
    rule('r-busy', 'wait', 'iana', (r) => r.temp && (d(r, '3.1', '3.2', '4.5') || (!r.enh && r.code === '421')), '451 4.4.5 Requested action not taken', null, null),
    rule('r-refused', 'refused', 'iana', (r) => d(r, '7.1'), '550 5.7.1 Requested action not taken', null, null),
  ];

  // Who answered, from the reply's own markers or the remote host's name.
  function providerOf(text, remote) {
    const t = String(text || '').toLowerCase(), h = String(remote || '').toLowerCase();
    if (/\bgsmtp\b|\bgcdp\b/.test(t) || /(^|\.)google(mail)?\.com$/.test(h)) return 'google';
    if (/\.outlook\.com\b|\.prod\.exchangelabs\.com\b/.test(t) || /(^|\.)(outlook|hotmail|office365)\.com$/.test(h)) return 'microsoft';
    if (/\.yahoo\.com\b|\.yahoodns\.net\b/.test(t) || /(^|\.)(yahoo\.com|yahoodns\.net|aol\.com)$/.test(h)) return 'yahoo';
    return '';
  }
  const NAMES = { google: 'Gmail', microsoft: 'Microsoft', yahoo: 'Yahoo' };

  // One reply into its reading. r needs code, enh, and text.
  function decode(r0) {
    const r = Object.assign({ code: '', enh: '', text: '', remote: '', action: '' }, r0);
    r.lower = r.text.toLowerCase();
    r.provider = r.provider || providerOf(r.text, r.remote);
    r.temp = (r.code || r.enh).charAt(0) === '4';
    const hit = RULES.find(x => x.when(r)) || null;
    const fam = FAMILY[hit ? hit.family : 'unknown'];
    const name = NAMES[r.provider] || 'The receiving server';
    const fill = (s) => s.replace(/\{R\}/g, name);
    const state = r.temp ? 'caveat' : 'fail';
    const key = r.enh ? r.enh.slice(2) : '';
    const shown = [r.code, r.enh].filter(Boolean).join(' ');
    let registry = null;
    if (key && REGISTRY[key]) registry = say('unknown', 'The IANA registry of enhanced status codes lists X.' + key + ' as: ' + REGISTRY[key] + '.', 'The technical details give the standard name of this code.');
    else if (!r.enh && BASIC[r.code]) registry = say('unknown', 'RFC 5321 defines ' + r.code + ' as: ' + BASIC[r.code] + '. The reply carries no enhanced status code.', 'The technical details give the standard name of this code.');
    else if (r.enh) registry = say('unknown', 'The IANA registry holds no entry for X.' + key + ', so the code is the answering system\'s own.', 'This code is the answering system\'s own, not a standard one.');
    let says;
    if (!hit) says = say('unknown', 'This page has no reading for ' + (shown || 'this reply') + '. The reply is shown as the server wrote it.', FAMILY.unknown.generic);
    else if (hit.t) says = say(state, fill(hit.t), fill(hit.p));
    else says = say(state, name + ' returned ' + shown + ', which the registry lists as ' + (REGISTRY[key] || BASIC[r.code] || 'a failure') + '.', fill(fam.generic));
    // Temporary or permanent, from the class of the code (RFC 3463 3.1).
    let kind;
    if (/^delayed$/i.test(r.action)) kind = say('caveat', 'Action: delayed. This is a warning, not a failure: the reporting server still holds the message and keeps trying (RFC 3464 2.3.3).', 'This is a delay notice. The sending server is still trying, so there is no need to send the message again yet.');
    else if (r.temp && /^failed$/i.test(r.action)) kind = say('fail', 'A class 4 code with Action: failed. The condition was temporary, and the reporting server gave up after its retry period.', 'The problem was temporary, but the sending server gave up after trying for a while. Send the message again.');
    else if (r.temp) kind = say('caveat', 'A class 4 reply is a persistent transient failure (RFC 3463 3.1): the message as sent is valid, and a later attempt may succeed.', 'This refusal is temporary. The sending server normally tries again by itself.');
    else kind = say('fail', 'A class 5 reply is a permanent failure (RFC 3463 3.1): resending the message in its current form is not likely to work.', 'This refusal is permanent. Sending the same message again will not work until something changes.');
    return {
      code: r.code, enh: r.enh, text: r.text, provider: r.provider, temp: r.temp, delayed: /^delayed$/i.test(r.action),
      rule: hit ? hit.id : '', family: hit ? hit.family : 'unknown', known: !!hit, source: hit ? SOURCES[hit.source] : '',
      state: hit ? state : 'unknown', says, kind, registry,
      who: fam.who ? say('unknown', fam.who[0], fam.who[1]) : null,
      steps: fam.steps.map(s => say(state, s[0], s[1])),
    };
  }

  // Every character a regular expression treats specially, escaped.
  const reEsc = (v) => String(v).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // "550-5.7.26 first 550-5.7.26 second 550 5.7.26 third" as one reply.
  function parseReply(s) {
    const str = String(s || '').replace(/\s+/g, ' ').trim().replace(/^(smtp|x-[a-z0-9-]+)\s*;\s*/i, '').replace(/^['"(\[<#\s]+/, '');
    let m = /^([245]\d\d)(?:[ -]+#?([245]\.\d{1,3}\.\d{1,3})(?![\d.]))?[ :-]*(.*)$/.exec(str);
    let code = '', enh = '', text = '';
    if (m) { code = m[1]; enh = m[2] || ''; text = m[3]; }
    else if ((m = /^#?([245]\.\d{1,3}\.\d{1,3})(?![\d.])[ :-]*(.*)$/.exec(str))) { enh = m[1]; text = m[2]; }
    else return null;
    // Later lines of a multiline reply repeat the code; drop the repeats.
    if (code) text = text.replace(new RegExp('(^|\\s)' + code + '[ -]+(?:' + (enh ? reEsc(enh) + '(?![\\d.])' : '(?=[A-Za-z<\\[])') + ')?\\s*', 'g'), '$1');
    return { code, enh, text: text.replace(/\s+/g, ' ').replace(/['")\]]+$/, '').trim().slice(0, 700) };
  }

  const DSN_FIELD = /^(Reporting-MTA|Received-From-MTA|Arrival-Date|Original-Envelope-Id|DSN-Gateway|Original-Recipient|Final-Recipient|Action|Status|Remote-MTA|Diagnostic-Code|Last-Attempt-Date|Will-Retry-Until|Final-Log-ID|X-[A-Za-z0-9-]+):[ \t]*(.*)$/i;
  const typed = (v) => String(v || '').replace(/^[a-z0-9-]+\s*;\s*/i, '').trim();
  const ADDRESS = /[^\s<>()\[\]"';:,@]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]{2,}/;
  // Where the copy of the original message starts. Nothing below it is a reply.
  const ORIGINAL = /^-{2,} ?(original message|forwarded message|below this line is a copy)|^content-type:\s*(message\/rfc822|text\/rfc822-headers)|^(return-path|received|dkim-signature):/i;
  const LEAD_IN = /(said|says|returned|response|responded|replied|error|rejected|refused|answer(ed)?|reason|diagnostic|remote (server|host|mta)|smtp)[^.]{0,80}$/i;
  const MAX_ITEMS = 12;

  // The per-recipient groups of a message/delivery-status part (RFC 3464
  // 2.3), wherever they sit in the text. Returns the groups and the lines
  // they took, so the free text pass leaves those alone.
  function dsnGroups(lines) {
    const groups = [], used = new Set();
    let cur = null, last = null, reporter = '';
    const close = () => { if (cur && (cur['final-recipient'] || cur['original-recipient']) && (cur.status || cur['diagnostic-code'])) groups.push(cur); cur = null; last = null; };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.trim() === '') { close(); continue; }
      const m = DSN_FIELD.exec(line);
      if (m) {
        const k = m[1].toLowerCase();
        if (k === 'reporting-mta') { reporter = typed(m[2]); used.add(i); close(); continue; }
        if ((k === 'final-recipient' || k === 'original-recipient') && cur && cur['final-recipient'] && k === 'final-recipient') close();
        if (!cur) cur = { lines: [] };
        cur[k] = m[2]; last = k; cur.lines.push(i); used.add(i);
        continue;
      }
      // A folded line, or one that lost its indentation, under Diagnostic-Code.
      if (cur && last && (/^[ \t]/.test(line) || (last === 'diagnostic-code' && !/^[A-Za-z][A-Za-z0-9-]*:/.test(line) && !/^--/.test(line)))) { cur[last] += ' ' + line.trim(); cur.lines.push(i); used.add(i); continue; }
      close();
    }
    close();
    return { groups, used, reporter };
  }

  // Replies quoted in the readable part of a notice: after a lead-in such
  // as said: or returned, or with an enhanced status code beside the code.
  function freeReplies(lines, used) {
    const out = [];
    const RE = /(^|[\s'"(\[<>;:])([245]\d\d)(?:[ -]+#?([245]\.\d{1,3}\.\d{1,3})(?![\d.])|[ -]+(?=[A-Za-z<\[#]))/g;
    for (let i = 0; i < lines.length && out.length < MAX_ITEMS * 3; i++) {
      if (used.has(i)) continue;
      const line = lines[i];
      if (ORIGINAL.test(line)) break;
      RE.lastIndex = 0;
      let m;
      while ((m = RE.exec(line))) {
        const at = m.index + m[1].length, before = line.slice(0, at);
        let prev = ''; for (let j = i - 1; j >= 0 && j >= i - 3; j--) if (lines[j].trim()) { prev = lines[j]; break; }
        const led = LEAD_IN.test(before) || (before.trim() === '' && (/:\s*$/.test(prev) || LEAD_IN.test(prev)));
        if (!m[3] && !(REPLY_CODES.has(m[2]) && led)) continue;
        if (!m[3] && /^\s*$/.test(before) && !led) continue;
        // The reply runs to the end of its paragraph.
        let text = line.slice(at), n = 0;
        for (let j = i + 1; j < lines.length && n < 8 && lines[j].trim() !== '' && !used.has(j) && !ORIGINAL.test(lines[j]) && !/^[A-Za-z][A-Za-z0-9-]*:\s/.test(lines[j]); j++, n++) text += ' ' + lines[j].trim();
        const r = parseReply(text);
        if (!r) continue;
        const a = ADDRESS.exec(before) || ADDRESS.exec(prev);
        out.push(Object.assign(r, { recipient: a ? a[0] : '', free: true }));
        i += n;
        break;
      }
    }
    return out;
  }

  // The From domain of the returned copy inside the notice, when it has one.
  function originalFrom(lines) {
    let start = lines.findIndex(l => ORIGINAL.test(l));
    for (let tries = 0; start >= 0 && tries < 6; tries++) {
      const parsed = P.parseHeaders(lines.slice(start).join('\n'));
      if (!parsed.blockFound) return '';
      const f = parsed.fields.find(x => x.lower === 'from');
      if (f) { const a = P.parseAddresses(f.value); return a.length === 1 && a[0].domain ? a[0].domain : ''; }
      start += parsed.block[1] + 1;
    }
    return '';
  }

  const NEXT_NAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
  const MAILBOX_OPERATORS = ['Google', 'Microsoft', 'Apple', 'Yahoo'];
  function nextOf(domain) {
    if (!domain) return null;
    const key = HA.psl.lookup(domain).key;
    if (!NEXT_NAME.test(key) || HA.psl.homograph(key) || MAILBOX_OPERATORS.includes(HA.received.operatorOf(key))) return null;
    const q = encodeURIComponent(key);
    return { domain: key,
      intro: say('unknown', 'The returned copy names the From domain ' + key + '. Its audit reads the SPF, DKIM, and DMARC records a receiver checks, and Sendermap lists the services those records authorize.', 'The message that came back was sent as ' + key + '. A domain check reads the email settings a receiving system looks at.'),
      audit: 'https://dns-audit.com/?d=' + q, map: 'https://sendermap.dns-audit.com/?d=' + q };
  }

  // Is the header block the notice's own? RFC 3464 gives the type, and
  // RFC 3834 the Auto-Submitted field. A null reverse-path and a
  // postmaster style author are how notices without either look.
  function noticeOf(fields, message) {
    const ct = fields.find(f => f.lower === 'content-type');
    if (ct && /multipart\/report/i.test(ct.value) && /delivery-status/i.test(ct.value)) return true;
    const auto = fields.some(f => (f.lower === 'auto-submitted' && !/^no\b/i.test(f.value)) || f.lower === 'x-failed-recipients');
    const daemon = !!(message.from && /^(mailer-daemon|postmaster|mail-daemon|bounce)[^@]*@/i.test(message.from.address || ''));
    const nullPath = !!(message.returnPath && message.returnPath.empty);
    return daemon && (auto || nullPath) || (auto && nullPath);
  }

  // read(parsed, fields, message): null when the paste is not a returned
  // message, else what it says.
  function read(parsed, fields, message) {
    const outside = parsed.outside || { lead: [], body: [] };
    const lines = outside.lead.concat([''], outside.body);
    const bodyAt = outside.lead.length + 1;
    const { groups, used, reporter } = dsnGroups(lines);
    const free = freeReplies(lines, used);
    const isNotice = parsed.blockFound && noticeOf(fields, message);
    const raw = [];
    for (const g of groups) {
      const diag = parseReply(typed(g['diagnostic-code'])) || { code: '', enh: '', text: typed(g['diagnostic-code']) };
      const st = /([245]\.\d{1,3}\.\d{1,3})/.exec(g.status || '');
      if (!diag.enh && st && (!diag.code || diag.code.charAt(0) === st[1].charAt(0))) diag.enh = st[1];
      if (!diag.code && !diag.enh) continue;
      if ((diag.code || diag.enh).charAt(0) === '2') continue;
      raw.push(Object.assign(diag, { recipient: typed(g['final-recipient'] || g['original-recipient']).replace(/^<|>$/g, ''), remote: typed(g['remote-mta']), action: String(g.action || '').trim().toLowerCase().split(/\s/)[0], at: g.lines[0], dsn: true }));
    }
    for (const r of free) if ((r.code || r.enh).charAt(0) !== '2') raw.push(Object.assign(r, { remote: '', action: '', dsn: false }));
    // A normal message whose text mentions a code is not a notice: outside
    // one, the reply has to sit in a status part or ahead of the headers.
    const kept = raw.filter(r => r.dsn || isNotice || !parsed.blockFound || r.at === undefined);
    const lead = free.length && !groups.length && parsed.blockFound && !isNotice;
    if (lead && !outside.lead.some(l => l.trim())) return null;
    if (!kept.length) return null;
    // The same refusal for several recipients is one item.
    const items = [];
    for (const r of kept) {
      const key = [r.code, r.enh, r.text.toLowerCase().replace(ADDRESS, '').replace(/[^a-z]+/g, ' ').trim().slice(0, 60)].join('|');
      const twin = items.find(x => x.key === key || (x.code === r.code && x.enh === r.enh && r.enh && (!x.dsn || !r.dsn) && x.dsn !== r.dsn));
      if (twin) { if (r.recipient && !twin.recipients.includes(r.recipient)) twin.recipients.push(r.recipient); if (!twin.remote && r.remote) twin.remote = r.remote; continue; }
      items.push({ key, code: r.code, enh: r.enh, text: r.text, remote: r.remote, action: r.action, dsn: r.dsn, recipients: r.recipient ? [r.recipient] : [] });
    }
    const shown = items.slice(0, MAX_ITEMS).map(x => Object.assign(decode(x), { recipients: x.recipients.slice(0, 20), remote: x.remote, dsn: x.dsn }));
    const perm = shown.filter(x => !x.temp).length, temp = shown.length - perm;
    const where = groups.length ? 'the delivery status notification (RFC 3464)' : 'the pasted text';
    const count = (n, w) => (['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'][n] || String(n)) + ' ' + w + (n === 1 ? '' : 's');
    const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
    const intro = say(perm ? 'fail' : 'caveat',
      cap(count(shown.length, 'SMTP reply').replace('replys', 'replies')) + ' read from ' + where + ': ' + count(perm, 'permanent failure') + ' and ' + count(temp, 'temporary one') + '.' + (reporter ? ' The reporting MTA is ' + reporter + '.' : ''),
      shown.length === 1 ? (perm ? 'A mail server refused this message.' : 'A mail server put this message off for now.') : 'This notice reports ' + count(shown.length, 'refusal') + '.');
    const headersOf = !parsed.blockFound ? 'none' : isNotice ? 'notice' : 'original';
    const scope = headersOf === 'notice'
      ? say('unknown', 'The header block read below is the notification\'s own, written by the system that reported the failure. A message refused in the SMTP session reached no mailbox, so no copy of it carries the receiver\'s Authentication-Results.', 'The rest of this page reads the notice itself, not the message that came back. A refused message never reached a mailbox, so no copy of it holds the receiving system\'s results.')
      : headersOf === 'original'
        ? say('unknown', 'The header block read below is the returned copy of the message as it left the sender. It carries no trace or authentication results from the system that refused it.', 'The rest of this page reads the copy of your message that came back. It shows how the message left, not what the receiving system made of it.')
        : null;
    const wantsNext = shown.some(x => ['auth', 'reputation', 'sendhost'].includes(x.family));
    return { headersOf, reporter, intro, scope, items: shown, dropped: Math.max(0, items.length - shown.length), next: wantsNext && headersOf === 'notice' ? nextOf(originalFrom(lines.slice(bodyAt))) : null };
  }

  // The same reading as lines of plain text, for Copy report.
  function lines(b) {
    const L = [UI.head + ': ' + b.intro.plain];
    for (const x of b.items) {
      L.push('', (x.delayed ? UI.delayed : x.temp ? UI.temporary : UI.refused) + ': ' + x.says.plain);
      L.push(UI.said + ': ' + [x.code, x.enh, x.text].filter(Boolean).join(' '));
      if (x.recipients.length) L.push(UI.to + ': ' + x.recipients.join(', '));
      L.push(x.kind.plain);
      if (x.who) L.push(UI.who + ': ' + x.who.plain);
      x.steps.forEach(s => L.push('- ' + s.plain));
      L.push('Technical: ' + x.says.technical + (x.registry ? ' ' + x.registry.technical : ''));
    }
    if (b.dropped) L.push('', b.dropped + ' ' + UI.more + '.');
    if (b.scope) L.push('', b.scope.plain);
    return L;
  }

  HA.bounce = { read, decode, parseReply, providerOf, lines, UI, RULES, FAMILY, SOURCES, REGISTRY, BASIC };
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.bounce;
})(typeof globalThis !== 'undefined' ? globalThis : this);
