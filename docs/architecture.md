Email Header Decoder, architecture

Shape
One static page with no server of its own. Pasted headers are
parsed in the visitor's browser. The only thing
stored is the theme choice, in localStorage. There are two kinds of
network call. Usage notes go to dns-audit.com/api/usage: a visit note
when the page opens (tool and linking host only), and after each read the tool
name, the finding status, whether a sample was read, and the host name
of the linking site (ref), with no header text, addresses or domains.
The signature check, when the reader presses its button, sends a TXT
query for each DKIM key name (selector._domainkey.domain) to
cloudflare-dns.com over DNS over HTTPS. The record check, from its
own button, asks the same host for the DMARC records of the tree
walk and the SPF records an evaluation reads (TXT, A, AAAA, MX),
the BIMI record, and reverse DNS for the origin IP (PTR, then A or
AAAA to confirm it).
Nothing is looked up on paste, on page load, or for a built-in
sample.
The same files run under Node for tests. This is the plan for the
product, not a prototype shortcut.

Modules, each one file, each a pure function layer over the one
below it, all under the HA namespace:

src/parse.js     Text in, field list out. Finds the header block
                 inside a bare paste, a full .eml, or a copy of a
                 whole Show original page. Unfolds, repairs lost
                 indentation, decodes RFC 2047, parses addresses,
                 dates (RFC 5322 plus the obsolete zones), comments,
                 and tag=value lists. Adjacent encoded words in one
                 charset decode as one byte string. Soft hyphens and
                 zero width characters are removed only when they sit
                 inside field names (a rich text copy); otherwise they
                 are kept, so a From domain holding one is read as
                 written. Nothing downstream re-reads raw text.
src/psl.js       Organizational domain from an abbreviated public
                 suffix list (RFC 7489 style). The RFC 9989 tree
                 walk needs DNS, so this is the first release
                 approximation and the page says so. lookup() also
                 gives the A-label forms (key, orgKey) that
                 alignment compares, through the URL parser's IDNA;
                 names with hidden characters or NFKC compatibility
                 forms stay as written. unicode() decodes xn--
                 labels (RFC 3492), and homograph() names a domain
                 that mixes Latin with Cyrillic, Greek, or Armenian
                 letters, or is written wholly in Latin twins of
                 one of them, with the Latin it reads as.
src/received.js  Received fields into a chronological hop chain
                 with per hop delay, slowest hop, clock skew, TLS
                 evidence, and internal relay detection (two hosts
                 of one operator, mapi, private IPs).
src/auth.js      Authentication-Results per RFC 8601 (Google form
                 with authserv-id, Exchange Online form without),
                 Received-SPF, DKIM-Signature, the ARC set per RFC
                 8617 with chain checks (at most 50 sets), and
                 identifier alignment. SPF is the MAIL FROM result;
                 a HELO result stands in only for a null reverse
                 path. A DKIM result known only by i= has strict
                 alignment null (unknown). Produces reported results
                 and a computed DMARC result side by side. DKIM2
                 fields are counted and their d= named (auth.dkim2),
                 never verified.
                 auth.iprev is the receiver's own iprev result
                 (RFC 8601 2.7.3) with its address and name.
src/providers.js Decodes filter results (Microsoft SCL, BCL, CAT,
                 SFV, IPV, SFS, PCL, AuthAs, AuthSource,
                 compauth, with Mailbox-Delivery shown as written
                 and its dest I or J read, marked undocumented; Google;
                 Proofpoint; Mimecast; Cisco; Barracuda;
                 SpamAssassin; Rspamd) into plain statements with a
                 level, fingerprints the sending platform from
                 headers, DKIM d=, Return-Path and first relay, and
                 reads list and sending headers (RFC 8058 one-click,
                 Message-ID domain).
                 Unknown codes are shown raw, never guessed.
src/dkimverify.js  Verifies one DKIM signature given its key. Pure,
                 no DOM, no network, no dependencies. SHA-256 written
                 out, base64, simple and relaxed canonicalization of
                 headers and body (RFC 6376 3.4), the hash inputs of
                 RFC 6376 3.7 with l= and with h= names listed more
                 often than they appear (5.4.2), and the RSA public
                 key operation on BigInt. rsaCheck looks inside the
                 PKCS #1 v1.5 padding (RFC 8017 9.2): valid padding
                 around this hash is a pass, valid padding around
                 another hash means the key signed and a signed field
                 changed, and invalid padding means the key in DNS is
                 not the key that signed. Ed25519 (RFC 8463) goes
                 through a WebCrypto object passed in and cannot
                 separate those causes. Hashing reads each field
                 byte for byte as given, from parse.exactLines, not
                 the unfolded and repaired value.
src/platform-catalog.js  Generated data, loaded before
                 providers.js: 89 sending services and their
                 domains from Sendermap's catalog. providers.js
                 merges it into PLATFORMS, keeping its own names and
                 header evidence first.
src/compare.js   Loaded last. compare.of(A, B) takes two analyze()
                 results and returns a summary Sentence and nine
                 rows, each with a label and a value in both voices
                 and a differs flag. Pure: no lookups, no state.
                 compare.lines(c) is the same comparison as lines
                 of plain text, which Copy report appends.
src/dkimkey.js   The signature check. lookup() asks
                 cloudflare-dns.com/dns-query for name and type=TXT
                 with accept: application/dns-json, through a fetch
                 passed in, and reads NXDOMAIN, an empty answer, a
                 CNAME chain with its target, joined TXT strings,
                 SERVFAIL, an HTTP error, and a timeout. parseKey()
                 reads v, k, p, t, h, and s (RFC 6376 3.6.1), an
                 empty p= as revoked, and the RSA size in bits.
                 checkAll(text, fetch, opts) checks every
                 DKIM-Signature and returns one outcome each: pass,
                 no-body, body-mismatch, header-changed,
                 key-mismatch, ed25519-fail, no-key, revoked,
                 malformed, too-short, dns-failed, sha1, unknown-alg,
                 incomplete, or unsupported, with whether the text
                 came from a file or a paste. One query per name. A
                 name that is not DNS labels is never sent. It also
                 returns arc: null with no ARC sets, { complete:
                 false } for a chain with a part missing, repeated or
                 out of order, else one entry per set with the
                 outcome for its ARC-Seal and its
                 ARC-Message-Signature. sealHash() builds what a
                 seal signs (RFC 8617 5.1.1): every set up to its
                 own as AAR, AMS, AS in relaxed form, the last b=
                 emptied. finding.js arcCheckOf turns it into one
                 result under keyCheck.arc.
src/finding.js   The finding, the one sentence result. Reads
                 everything above and writes status, headline,
                 cause, policy consequence, delivery, details, fixes,
                 flags, and limits. delivery (deliveryOf) says what
                 the result means for mail from here on, only where
                 an RFC or a mailbox provider's published sender
                 rules cover it, and is null otherwise. rules
                 (rulesOf) is the bulk sender rules card: eight rows
                 (spf, dkim, record, match, unsub, tls, ptr, msgid),
                 each { key, label, state, word, line }, with an
                 answer, a scope sentence, and what lies outside the
                 headers. It is null for a forward, a list, a mailbox
                 provider's own domain, a forgery flag, or a status
                 of unknown. Where it shows, a delivery line that
                 only restates the bulk rules is dropped. RULES_UI
                 holds its labels. wait
                 (waitOf) is the longest wait on the way in once it
                 reaches an hour, read only from stamps the receiver
                 wrote, and null otherwise. Forwarded mail is
                 recognised from ARC and the pre-forward results are
                 quoted, so the failure is blamed on the forward
                 when the receiver vouched for the ARC seals. A list
                 claim with nothing from before the list and no
                 broken author signature is one possible reason,
                 beside a forgery. STATUS_WORD, the status chip
                 words, lives here so the Simple word test reads it.
                 keyCheckOf turns a signature check into sentences:
                 what the receiver recorded and what the check found
                 as two facts, who fixes it, the steps, and the key
                 size caveat. A verification failure on pasted text
                 becomes could not confirm, and a recorded pass that
                 fails today becomes unknown. When the receiver
                 recorded dkim=fail and a cause was found, the DKIM
                 detail, the cause, and the fix use it, marked as
                 checked today. KEY_UI holds the button's words.
                 signalsOf builds finding.signals, the block under
                 the headline: sender (the DMARC status and the
                 flags) and spam (warn and fail items from filter
                 groups on the receiver's side, without compauth),
                 each with a state, an answer, and its items, plus
                 a scope sentence when nothing fired. A quarantine
                 the receiver quoted for a DMARC failure (dis= or
                 Microsoft action=) answers the spam question yes.
                 An item marked technicalOnly repeats the headline
                 or another item and shows only in Technical details.
                 SAMPLE_UI holds the one line a sample shows in
                 place of the two lookups.
                 nextOf builds finding.next, the two links from the
                 From domain to its audit and its sender map.
                 recordCheckOf turns a record check into up to
                 four blocks, DMARC, SPF, BIMI, and reverse DNS, each with what the receiver
                 recorded, what the lookup found today, who fixes
                 it, notes, and facts. REC_UI holds its words.
src/dnsrecords.js  The record check. bimiSelector and bimiCheck read
                 BIMI at selector._bimi of the From domain, then its
                 organizational domain. reverseName and ptrCheck do
                 forward confirmed reverse DNS for the origin IP,
                 skipped for a private address. domainAge asks
                 dns-audit.com/api/domain-age for the From domain's
                 registration date (RDAP there), null on anything but
                 a clean date; finding.js newDomainOf turns under 90
                 days into a sender caveat. walkNames and walk follow RFC
                 9989 4.10: the domain, then seven labels when it
                 has eight or more, then each parent, at most eight
                 names, stopping at a psd tag. walkRead gives the
                 organizational domain (psd=n, one below psd=y, or
                 the fewest labels) and policyOf the record and tag
                 that apply. spfParse and spfEval are check_host()
                 of RFC 7208 for one address: ip4, ip6, a, mx,
                 exists, include, redirect, the 10 lookup and two
                 void lookup limits, and unknown at a macro or ptr.
                 ipParse reads IPv4, IPv6, and mapped addresses as
                 BigInt. checkAll(R, fetch, opts) takes an analysis
                 result and returns { dmarc, orgs, spf, queries }.
                 lookup() in dkimkey.js takes the record type.
                 auth.replay (auth.js replayOf): DKIM replay facts
                 per passing, aligned signature: age at arrival, To
                 and Cc signed, fields present more often than h=
                 lists, From oversigned. finding.js replayFlags words
                 them as sender flags. parse.srsOf decodes an SRS0
                 or SRS1 Return-Path into message.returnPath.srs.
src/bounce.js    Returned messages. read(parsed, fields, message)
                 takes the text parse.js found outside the header
                 block and returns null for ordinary mail, or
                 { headersOf, reporter, intro, scope, items, dropped,
                 next }. dsnGroups reads RFC 3464 status parts,
                 freeReplies the replies quoted in readable text,
                 parseReply one reply with its continuation lines,
                 and decode() a reply into its reading by RULES
                 (first match wins), FAMILY (who fixes it and what to
                 do), and the IANA registry. lines() is the Copy
                 report text. No network.
src/analyze.js   analyze(text, opts) returns one plain result object.
                 The page renders it; the tests assert on it.
                 opts.keyCheck is a signature check to state, and
                 opts.recordCheck a record check.

ui/page.html     Markup and tokens. The shared site header,
                 the paste box, then the results: finding (headline,
                 the sender and spam questions, what to do, why,
                 what the DMARC setting did, what it means from here
                 on, the four check tiles, the two lookups,
                 evidence), message, alignment,
                 authentication, path, filter headers, raw headers
                 collapsed. Below the tool, static text for readers
                 and search engines: what it reads, how to copy the
                 headers, and the FAQ. Then the site footer.
ui/app.js        Rendering only. No parsing logic lives here. The
                 tiles and the copied report read values already
                 in the result; they decide nothing new. Invisible
                 and direction control characters print as <U+XXXX>.
                 A dropped or chosen .eml goes through one reader:
                 the box shows the first 2 MB, and the file's own
                 bytes (up to 25 MB, one character per byte) are
                 kept for the signature check while the box still
                 holds what the file put there. The signature check
                 button calls dkimkey.checkAll, then analyze again
                 with the result. It is the only caller, and it does
                 nothing for a built-in sample. Each result is
                 announced in the polite live region. The raw
                 header list is drawn when opened, 200 fields at a
                 time, and a field over 2,000 characters shows
                 clipped with a button to show all of it.
ui/og-card.png   The share card, 1200 by 630.
build.js         Inlines src and ui into dist/index.html (full
                 document: head with CSP, title, description,
                 canonical, share tags, and JSON-LD whose FAQ is
                 read from the page's own FAQ) and dist/artifact.html
                 (body only, for the claude.ai preview). Also writes
                 what the static host serves beside the page:
                 _headers (the CSP as a real header, with
                 frame-ancestors), robots.txt, sitemap.xml, and the
                 share card.
test/            node:test suite over analyze() with synthetic
                 fixtures and hostile input. Run: node --test test/
scripts/sentences.js  The sentence inventory: drives finding.js
                 through every status and cause with synthetic
                 headers built in the script, adds every filter code
                 meaning, and writes docs/sentences.md. Run: npm run
                 sentences. A test fails when the file is stale, a
                 case throws, a sentence breaks the copy rules, or
                 two cases share a cause.

Rules that keep it honest
No guessing. Every sentence in the finding is built from
identifiers in the headers. Where the page cannot know
(adkim/aspf, the organizational domain, Gmail's spam decision) it
says so in the output rather than defaulting silently. The signature
check is the one thing that reaches past the headers, and only when
asked: its result is dated, kept apart from the receiver's, and
never turned into a reason when the two disagree. Only a message
file supports a failure. The DMARC and SPF records are not looked
up.

Result object (what the page renders)
input, message, finding (with keyCheck: null, or the signature check
as intro and per signature results, and recordCheck the same way for
the DMARC and SPF blocks), alignment (rows per identifier with
aligned, strict, mode), auth (all A-R, primary, spf, dkim, dmarc,
computed, arc, arcResult, compauth, unbackedDkim), chain (hops, totalSec,
slowestIdx, clockSkew, originIp), decoded (filters, platform,
list, notes), bounce (null, or a returned message read), fields,
flags (hidden-characters and bounce among them).

Outlook files
src/msg.js read(bytes) returns { ok, headers } or { ok: false, why }
with why not-msg, damaged, or no-headers. ui/app.js loadFile calls it
when a file starts with the compound file magic number, then runs the
headers as pasted text. bin/header-decoder.js does the same.

Several messages
src/batch.js row(R, name) gives { name, read, status, state, result,
from, spf, dkim, dmarc, service, rules, rulesState }, summary(rows) a
Sentence that counts the results, and tsv(rows) the table as text.
ui/app.js loadFiles reads each file's headers, renders the table, and
keeps the File objects so a selected row goes through loadFile.

Setup names
src/platform-setup.js maps a platform name to { dkim, where, rp },
where rp is null or { kind: same | separate | support | addon | none,
term, where }. finding.js fixesOf reads it at high platform
confidence. It holds no links; the pages read are SETUP_SOURCES in
scripts/sentences.js.

Outside the page
bin/header-decoder.js and bin/header-decoder-mcp.js load the src
list from build.js and call analyze() the way the page does: a
terminal tool (text, --json, --table, --lookup) and an MCP server
with one tool, decode_headers. Neither holds reading logic, and
neither sends a usage note.

Parked for later releases
Full public suffix list. (The RFC 9989 tree walk, the link to the
dns-audit.com audit, comparing two messages, and bounce decoding
have shipped; see docs/plan.md.)
