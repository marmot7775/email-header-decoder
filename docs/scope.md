Email Header Decoder, scope

Written 2026-10-15 as the Header Analyzer scope; brought up to date
2026-10-25. The repo docs are the only copy.

Purpose
A page where you paste raw email headers and the first thing you
read is what failed and why. Built first for Neil's own tickets,
then for clients and visitors. It is also a portfolio piece: it
should earn a technical reader's respect and still make sense to
the business owner who owns the domain.

Decision: it runs entirely in the browser
No backend. One static page. Reasons: no rate limiting and no load on
the droplet. The finding needs no DNS. The page makes two kinds of
network call. Usage notes go to dns-audit.com/api/usage: one when the
page opens (tool and linking host), and one after each read, with four
fields: the tool, the finding status, whether a
built-in sample was read, and the host name of the linking site.
The signature check (2026-11-13) looks up a DKIM key at
cloudflare-dns.com when the reader presses its button, and sends
only the name selector._domainkey.domain. The record check
(2026-12-14) asks the same host for DMARC and SPF records when the
reader presses its button, and sends DNS names and record types.
Since 2026-12-16 it also asks for the BIMI record and the reverse
DNS of the sending server's IP address, whose PTR name is the one
query that carries an address.

Where it lives
headers.dns-audit.com, a static site on Cloudflare, with the same
shared header and footer as dns-audit.com so the two read as one family.
Its own repo, its own hosting; the droplet never serves it. A link
in the dns-audit.com nav points to it. A subdomain rather than a
path was chosen for simplicity; dns-audit.com/headers through a
Cloudflare route stays possible if search traffic becomes a goal.

First release
1. Paste box, and an .eml read from a Choose a file button or
   dropped on the box. Headers unfolded, encoded words decoded,
   duplicates kept in order.
2. Finding first. One sentence naming the cause, for example:
   DMARC failed because DKIM signed as mailer.example and SPF
   checked bounce.mailer.example, so neither aligned with the
   From domain. Then the fix in plain words, as numbered steps.
   Under the cause, what the DMARC setting did to this message,
   then what the result means for mail from here on, written only
   where an RFC or a provider's published sender rules say so.
3. Four check tiles under the finding: SPF, DKIM, DMARC, and
   delivery time, each with the question it answers. A forward the
   finding blames shows as failed after the forward, passed before.
4. Alignment picture. From domain, Return-Path domain, every DKIM
   d= with its selector and result, each marked aligned or not.
   Relaxed alignment, the DMARC default, decides the computed
   result, with strict beside it: adkim and aspf live in the DMARC
   record, which is not in the headers.
5. Authentication-Results and ARC per RFC 8601, broken out per
   method with the host that wrote them, and the ARC chain with
   cv= so forwarded mail reads correctly.
6. Hop timeline. Each Received hop with from, by, protocol, TLS,
   and delay. The slowest hop flagged, total transit time, and
   forwarders named when the chain shows one.
7. Provider decode in one place regardless of who wrote it:
   Microsoft, Google, Proofpoint, Mimecast, Cisco, Barracuda,
   SpamAssassin, and Rspamd.
8. Raw headers collapsed under everything, searchable, drawn 200
   fields at a time with long fields clipped until expanded.
9. Plain and technical wording in one output, with no switch
   (since 2026-10-28). The finding speaks plainly; Technical
   details and the Full analysis carry the technical wording. Copy
   report carries both headlines.
10. Copy report: the finding, the tiles, and the fixes as plain
    text for a ticket or a client email. Copy without addresses
    gives the same text with the subject left out and the part of
    each address before the @ hidden; domains stay.
11. (Dropped 2026-10-28.) A line on the page saying nothing you
    paste leaves your browser; Neil does not want it advertised.
12. Static text below the tool for readers and search engines:
    what it reads, how to copy headers in Gmail, Outlook, classic
    Outlook, and Apple Mail, and an FAQ. The JSON-LD FAQ is built
    from the page's own FAQ.
13. Beta label on the page and in the README, with a line asking
    for messages it reads wrong.
14. (Added 2026-11-13.) The signature check. One button under the
    check tiles: Find out why the signature failed, or Check the
    signature when DKIM did not fail. It looks up each DKIM key,
    verifies each signature again in the browser, and names the
    cause in plain words with who fixes it and numbered steps: no
    key, revoked key, key written wrong, key too short, text
    changed, signed detail changed, wrong key. The result is marked
    as checked today and set beside what the receiver recorded. A
    failure from pasted text is could not confirm; a message file
    gives a firm answer. rsa-sha1 is not verified. Since 2026-12-14
    the same button verifies the ARC chain: every ARC-Seal and the
    newest ARC-Message-Signature (RFC 8617 5.2), shown as one result,
    the forwarding record.

15. (Added 2026-11-13.) Two questions under the headline: is the
    sender who it appears to be, and did the receiving system treat
    it as spam. Answered from the DMARC status, the flags, and the
    receiver's own filter results, each signal with its reason and
    no score. When nothing fires it says so, and that it covers
    the headers only.

16. (Added 2026-12-14.) The record check. One button, Look up the
    DNS settings. It reads the DMARC record that covers the From
    domain by the RFC 9989 tree walk, with adkim, aspf, and the
    organizational domain, and says whether the results the receiver
    recorded align under them today. It evaluates the SPF record for
    the address the receiver saw and names the term that matched, or
    why the record is an error: two records, a term that does not
    parse, more than 10 lookups, void lookups, an include with no
    record. Each result stands beside what the receiver recorded. A
    macro or ptr term is not evaluated. Since 2026-12-16 it also reads
    BIMI (logo and certificate named, never fetched, and whether
    DMARC is at quarantine or reject) and forward confirmed reverse
    DNS for the sending server.
17. (Added 2026-12-14.) Check the whole domain. Two links under
    the finding open the From domain's audit at dns-audit.com and
    its sender map at sendermap.dns-audit.com. Not for a sample, a
    mailbox provider's domain, or a From domain that cannot exist.
18. (Added 2026-12-14.) Compare two messages. A second paste box
    lists what differs between the message on screen and another,
    in nine rows. It names the differences and gives no cause.

19. (Added 2026-12-16.) Returned messages. A bounce notice, a
    nondelivery report, or a refusal pasted on its own is read: what
    the server said, what it means, who fixes it, and what to do. It
    came off the parked list, as part of this page, not a separate
    tool.

20. (Added 2026-12-16.) DKIM replay signs under the sender question,
    and SRS return paths decoded to the original sender and the
    forwarder. Neither changes the finding.

21. (Added 2026-12-20.) The bulk sender rules card. One message set
    beside the sender rules Google, Yahoo, and Microsoft's Outlook.com
    publish, in eight rows, with what falls short named. Direct mail
    only. Volume, spam rate, and the message body are outside it.

22. (Added 2026-12-20.) The analysis from a terminal
    (bin/header-decoder.js) and as an MCP server for an AI assistant
    (bin/header-decoder-mcp.js). Same readings, no usage note, no
    lookup unless asked.

23. (Added 2026-12-20.) Fixes name the sending service's own setting
    and where to find it, for 17 services, read from each vendor's
    documentation.

24. (Added 2026-12-20.) Outlook .msg files. Drop or choose one and
    the page reads the headers it holds. A sent copy has none, and
    the page says so.

25. (Added 2026-12-20.) Several messages at once. Choose or drop up to
    50 files for a table with one row each, which copies into a
    spreadsheet. Select a row to read that message in full.

Parked
Shareable result links (a link would have to carry the headers to
a server; Copy report covers the need without one).

Testing
Node test suite. Synthetic fixtures for every RFC 8601 result and
ARC state. Real headers Neil pastes from his own mailboxes, Gmail,
Outlook, iCloud, and forwarded mail, are used for checking and
never committed. Hostile input: folded garbage, missing Received,
no Authentication-Results, two From headers. The signature check is
tested with RSA and Ed25519 keys made inside the tests, synthetic
signed messages, the RFC 8463 Appendix A example, and a stand-in for
fetch, so no test makes a DNS query. The record check is tested the
same way, over a table of made-up DNS answers. Browser check with
Playwright at desktop and phone widths, dark and light.

Build plan
Four steps, each a page Neil can try that day: parser and hop
timeline; Authentication-Results, ARC, and alignment; finding
sentence and provider decode; copy pass, design, mobile, and
hosting. Neil's part: paste real headers and say what reads wrong.
