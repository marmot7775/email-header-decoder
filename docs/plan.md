Email Header Decoder, plan

Fourteen steps. Each ends with a report and a commit, and the next prompt
is handed out only after that. Status as of 2026-12-14.

1  Repo, parser, hop timeline, page skeleton, tests, build.    DONE
   parse.js (header block in a bare paste, a full .eml, a Show
   original copy, or Outlook's box; unfolding and lost indentation
   repair; RFC 2047; addresses; RFC 5322 dates), psl.js, received.js
   (hop chain, delays, slowest hop, clock skew, internal groups, TLS
   evidence, trust line, stated origin), analyze.js, the page with
   Message, Path and Headers cards, build.js with a CSP that has no
   connect-src. Commits f54c7bc and 30058f5, then 3535036, the
   step 1 gap fill against Cowork prompt 1.

2  Authentication-Results, ARC, alignment table, computed DMARC. DONE
   auth.js: RFC 8601 per method with the host that wrote each field
   and whether the Received chain backs it; ARC sets per RFC 8617
   with chain checks; alignment per identifier in relaxed and strict
   mode; a DMARC result computed here beside the reported one, and a
   named reason when they disagree. Commits 594feac and 8cf9fa1,
   then the Step 2 check commit against the 2026-10-23 spec: primary
   and untrusted Authentication-Results, Received-SPF as SPF source,
   DKIM matching by s= or b=, HELO identity for a null reverse path,
   computed DMARC as pass, fail or none, two From fields.

3  Finding sentence and provider decode.                    DONE
   finding.js (status pass, fail, forwarded, none, error or unknown;
   headline, cause, policy consequence, details, fixes, flags, and
   limits; forwarded mail from the ARC chain with the pre-forward
   results quoted) and providers.js (Microsoft, Google, Proofpoint,
   Mimecast, Cisco, Barracuda, SpamAssassin, Rspamd; platform with
   a confidence; list and sending headers with RFC 8058), both in
   the build. The product name is Email Header Decoder and the repo
   is email-header-decoder (renamed 24 Oct). wip/step3 and the
   15 Oct module under the old name are gone. Gap check 2026-10-27 against the
   original step 3 prompt, commit bc8930f: Microsoft PCL, AuthSource,
   SFS, AuthAs External and Partner, and the Message-ID domain.

4  Copy pass, design, mobile, hosting.                      DONE
   Design pass done 2026-10-25: dns-audit.com site bar and footer,
   Beta label, check tiles, plain first with the technical line
   under it, numbered fixes, evidence folded, quieter line chips,
   filter headers after the path, Copy report, samples labelled,
   static guide and FAQ, head with JSON-LD, share card, host files.
   Published 2026-10-25: public repo marmot7775/email-header-decoder,
   live at headers.dns-audit.com (Workers static assets from dist/,
   wrangler.jsonc, workers.dev off). Nav link on dns-audit.com live
   2026-10-28 (dns-audit #234, 52dbbf5).
   Sentence inventory 2026-10-27, commit 986d7de:
   scripts/sentences.js drives finding.js through 51 synthetic
   cases (every status and cause) and every filter code meaning,
   and writes docs/sentences.md; npm run sentences regenerates it
   and test/sentences.test.js fails on a stale file, a throwing
   case, a dash as punctuation, the word CLAUDE.md bans, a double space,
   or two cases with the same cause. Commit 12dc5c8: the
   HELO only and forwarded causes reworded.
   First real headers 2026-10-28 (an IETF mailing list message in
   Outlook, pasted twice): the page called it a two From forgery.
   Fixed: a doubled paste reads once, mailing list mail gets its own
   finding, the full analysis starts closed, the box opens empty.
   Large paste stall 2026-10-28, commit 6a577af. Five synthetic
   pastes (2 MB with 400 Received, a 500 KB value with no spaces,
   a DKIM b= of 100 KB, Outlook rich text with no break spaces and
   soft hyphens, 5000 fields) stayed under 400 ms to the finding,
   so none of them was the stall. A probe of every field name the
   code reads with 25 and 50 KB unbroken runs found three regular
   expressions that rescanned a run from every character: PROP_RE
   in auth.js (Received-SPF and Authentication-Results properties),
   the Proofpoint key=value scan in providers.js, and the List-Id
   angle bracket match in finding.js. 100 KB in Received-SPF took
   38.8 seconds to the finding in Chromium, Proofpoint 13.2, List-Id
   5.7. Each now starts a match only at a token boundary and runs in
   linear time. The Outlook paste was also misread: soft hyphens
   inside field names hid 64 of 67 fields, so parse.js drops soft
   hyphens and zero width characters. The raw header list was drawn
   in full on every read (20,707 nodes for 2 MB, 620 ms to open,
   650 ms per search keystroke); app.js now draws it when opened,
   200 fields at a time, with fields over 2,000 characters clipped
   behind a Show all button. test/large-input.test.js fails if
   analyze() takes 500 ms on any of the five pastes or the three
   runs. Neil's original paste was not available, so the cause is
   the likeliest match, not a confirmed one.
   Copy pass 2026-10-28 over docs/sentences.md: compauth meanings
   now carry the result Microsoft writes with each code (the table
   had paired every code with fail), with a plain line per result
   and the meaning alone on the technical line; a test fails if a
   pass code renders the word fail. A detail that restates the
   cause is dropped. SPF details get one sentence per result. No
   never, no Technical view, fewer metaphors. Commit f03d76b; follow-up a35d376 (no pointer
   line, no SPF detail that repeats the cause).
   Second half the same day: the receiver judging differently and
   strict alignment headlines read passed and aligns with the From
   domain; strict alignment now offers the adkim=s fix (sign with
   the From domain or relax the record) instead of the custom
   return path; DKIM temperror gets its own fix; forwarded and
   mailing list wording cut down; the CAT versus SCL and BCL
   threshold sentences moved off every item into one note on the
   Microsoft card. Commit 2120673.
   Shared site chrome 2026-11-01 (Doc 106): the header and footer
   are dns-audit.com's canonical copy, with Header Decoder active
   and the repo links pointing here. PR #9, main b3fd9a3, live
   2026-11-01 as Worker version 30b82e79.
   Still to do: more real headers from Neil and the copy pass they
   drive.

5  Say why DKIM failed: key lookup and signature check.     DONE
   One button under the check tiles, Find out why the signature
   failed (Check the signature when DKIM did not fail). It looks up
   each DKIM key and verifies each signature again in the browser.
   src/dkimverify.js: SHA-256, simple and relaxed canonicalization,
   the RFC 6376 3.7 hashes with l= and repeated h= names, rsa-sha256
   on BigInt with a look inside the PKCS #1 v1.5 padding, and
   ed25519-sha256 through WebCrypto. src/dkimkey.js: the lookup at
   cloudflare-dns.com/dns-query with fetch passed in (NXDOMAIN, no
   TXT, CNAME chain, joined strings, SERVFAIL, HTTP error, timeout),
   the key record per RFC 6376 3.6.1, and checkAll. parse.js keeps
   the lines as given (exactLines) and where the body starts.
   finding.js writes every outcome as a sentence in both voices with
   who fixes it and numbered steps, states the receiver's record and
   the check as two facts, and uses a found cause in the DKIM
   detail, the cause, and the fix, marked as checked today. Copy
   report carries it. The CSP connect-src adds cloudflare-dns.com.
   Outcomes: no key found, key revoked, key written wrong, key too
   short, key shorter than recommended, no answer, checks out,
   checks out now but failed on arrival, text changed, text not
   included, signed detail changed, wrong key, cannot tell which
   (Ed25519), pasted text, passed on arrival but fails today, and
   not checked (rsa-sha1, unknown method, incomplete signature,
   browser without Ed25519). An earlier session had left
   dkimverify.js, dkimkey.js, the parse.js change, and the RFC 8463
   fixture uncommitted on main; this step read them, kept them, and
   fixed two faults (a paste ending after the headers read as an
   empty body, and a CNAME chain ending in NXDOMAIN lost its target).
   Tests 243 to 266: keys made in the tests, an independent signer,
   both canonicalizations, l=, h= listed more often than present, a
   folded DKIM-Signature, file against paste, every lookup result,
   and the RFC 8463 Appendix A message, which verifies under both
   published keys. Run locally and not committed: 11 signatures on
   public kernel.org list messages verified against live keys.
   Browser check in Chromium at 1280 and 375px, light and dark:
   no lookup before the button or for a sample, one query per press
   with no Referer, no sideways scroll, no page or CSP errors. PR 52,
   main bcbda03, live 2026-11-13 as Worker version b3656417; the
   live page matched the build byte for byte and made one real
   lookup per press.

6  Warnings under the headline.                             DONE
   From the next steps doc of 2026-11-13, its step 1. A message
   with a forged display name and a reply address at another
   company read Passed and Nothing to fix, with the warnings five
   headings down, and a spam rating sat inside two closed folds.
   finding.signals now answers two questions right under the
   headline: is the sender who it appears to be, and did the
   receiving system treat it as spam. Copy report and Technical
   details carry it, and docs/sentences.md lists it under every
   case, with three new cases. Tests 266 to 269. Not done, by the
   doc's own order: its step 2 (a delivery sentence per case, for
   Neil to read) and step 3 (counting unread fields and hops over
   the two real mail sets). PR 54, main 49e6b7b, live 2026-11-13
   as Worker version 2d813aba.

7  The delivery sentence.                                   DONE
   From the next steps doc of 2026-11-13, its step 2. What the
   DMARC setting did covers one message. finding.delivery now says
   what the result means for mail from here on, in both voices,
   under the heading What this means from here on, in Technical
   details, and in Copy report. docs/sentences.md carries a
   Delivery line under every case, 63 written and 20 marked none
   written, and a Delivery sources section with each source, its
   address, and what it was read for. Neil's part: read the
   Delivery lines in that file and mark what reads wrong. Tests 269
   to 276. Browser check in Chromium at 1280 and 375px, light and
   dark: no page errors, no sideways scroll, no new requests. Not
   done: the doc's step 3 (counting unread fields and hops over the
   two real mail sets). PR 55, main 336c3dd, live 2026-11-13 as
   Worker version fb13a7ac. The live page matched the build byte
   for byte.

8  Unread fields and hop counts.                            DONE
   From the next steps doc of 2026-11-13, its step 3.
   scripts/corpus-count.js counts, over an mbox or a folder of
   .eml files, the field names nothing in the result reads and the
   hops each message takes. Run 2026-12-13 over 25,265 public list
   messages (lore.kernel.org, 1 to 7 December) and the 12,864
   phishing_pot messages received at Outlook.com: no crashes. Hops:
   10 or fewer covers 99.1% of the list set and 99.2% of the
   phishing set, so a path of more than 10 hops now gets a note.
   Fields picked: X-MS-Exchange-Transport-EndToEndLatency (unread
   in 98% of the phishing set; a warning from ten minutes, 7
   messages), CFBL-Address (RFC 9477, 5%), and the CrossTenant
   AuthAs and AuthSource pair when the Organization pair is gone
   (48 messages). Left unread on purpose: MIME and threading
   fields, list housekeeping (List-Post, List-Help and the like),
   and the Microsoft fields that hold only ids, timestamps or
   undocumented blobs. Tests 294 to 300.

9  The record check: live DMARC and SPF lookup.            DONE
   Picked by Neil on 2026-12-14 from a list of seven possible
   improvements. A second button under the signature check, Look up
   the DNS settings. src/dnsrecords.js: the DMARC tree walk of RFC
   9989 4.10 from the From domain (at most eight names, stopping at
   a psd tag), the organizational domain by psd=n, one below psd=y,
   or the fewest labels, the record and tag that set the policy
   (p, sp, np), the same walk for the SPF domain and up to six DKIM
   d= domains, and check_host() of RFC 7208 for the address the
   receiver saw: ip4, ip6, a, mx, exists, include, redirect, the 10
   lookup and two void lookup limits, an include with no record, and
   two records. dkimkey.lookup takes a record type. finding.js
   writes two blocks, DMARC and SPF, each with what the receiver
   recorded and what the lookup found today, who fixes it, notes
   (policy changed since delivery, p= written wrong, t=y, pct, no
   rua, a tree walk that disagrees with the suffix list), and facts.
   Alignment today uses the record's adkim and aspf over the results
   the receiver recorded, so adkim=s on a relaxed pass reads Fails
   today. When the DMARC part answers, the adkim and aspf limit and
   the suffix list limit leave the limits list, and the advice to
   move off p=none is dropped if the record already moved. Copy
   report carries both blocks. docs/sentences.md gains 24 cases.
   Tests 300 to 320: addresses and networks, every SPF mechanism and
   error, the walk's names and the three organizational domain
   rules, the record parser, each sentence in both voices, the
   button while a lookup is in flight, one call site, nothing for a
   sample, and a check that a macro never reaches a query. Browser
   check in Chromium at 1280 light and 375 dark with live lookups
   for three public domains: no lookup before the button, four to
   six queries a press, no button on a sample, no sideways scroll,
   no page or CSP errors, and no host but cloudflare-dns.com and
   dns-audit.com. Not done: the real mail sets were not rerun, since
   nothing changes without a record check; ARC seal verification;
   SPF macros and ptr. PR 61, main af18ad6, live 2026-12-14 as
   Worker version 2a464cb4. The live page matched the build byte for
   byte and made four queries on a press, none before it.

10 ARC seals verified.                                     DONE
   The signature check now verifies the ARC chain as RFC 8617 5.2
   has a validator do it: every ARC-Seal over the sets up to its
   own, and the ARC-Message-Signature of the newest set, against
   the key at each selector._domainkey.d. dkimkey.js: sealHash, and
   checkAll returns arc. finding.js: arcCheckOf writes one result,
   the forwarding record, beside the receiver's arc= result: checks
   out, checks out today after a recorded failure, partly checked
   with no body, does not check out (naming the seal or signature
   and the sealer), a sealer key that is gone, could not confirm
   from pasted text, a recorded pass that fails today, no answer,
   not checked. An older ARC-Message-Signature that no longer
   verifies is a note. When the chain verifies, the limit that said
   seals are not verified becomes what a seal proves. Blame, status
   and headline never change. Tests 320 to 331: a signer written
   apart from the code seals one and two set chains, then a changed
   body, an edited ARC-Authentication-Results, a retagged subject, a
   wrong key, a missing key, headers alone, a missing part, and a
   sender that seals its own forged chain. Run locally and not
   committed: 24 public gcc-patches list messages from
   inbox.sourceware.org, with Google, Microsoft and sourceware
   seals, all 24 verified against live keys. PR 63, main ab44e9b,
   live 2026-12-14 as Worker version 303e613e; the live page matched
   the build byte for byte.

11 Check the whole domain.                                 DONE
   Two links under the finding, from the From domain to its audit
   at dns-audit.com/?d= and its sender map at
   sendermap.dns-audit.com/?d=. finding.next (nextOf) holds the
   ASCII domain, a sentence in both voices, and the two addresses.
   None for a sample, a mailbox provider's own domain, a look-alike
   or hidden character From domain, or no single From domain.
   build.js allows the sendermap host. The scope had parked this;
   it came off the parked list. Tests 331 to 336. PR 64, main
   8fd83dd, live 2026-12-14 as Worker version fe8b5946.

12 Sending platforms from Sendermap's catalog.             DONE
   scripts/platforms-import.js reads Sendermap's vendors.json and
   writes src/platform-catalog.js: 89 services and 105 domains from
   release 0.1.16, by the registrable domain of each SPF include and
   return path host. providers.js merges it into PLATFORMS, which
   goes from 21 names to 93. Left out: mailbox providers, security
   gateways, DMARC reporting and SPF hosting services, any domain
   two vendors share, and adobe.com and oraclecloud.com, general
   company domains the catalog lists under one product. The
   confidence rules are unchanged. Tests 336 to 341. PR 65, main
   4923a6d, live 2026-12-14 as Worker version f4b3019f. CodeQL
   flagged two lines of the new test as URL substring checks; they
   were exact matches on a list, and PR 66 rewrote them (main
   d0f11ec, Worker version 8cf650aa).

13 Compare two messages.                                   DONE
   src/compare.js: compare.of(A, B) returns a summary and nine
   rows (DMARC result, From domain, SPF, DKIM signatures,
   Return-Path domain, sending platform, first relay, receiver,
   forwarding), each in both voices with a differs flag. The page
   adds a closed section under the finding with a second paste
   box; the comparison follows the first message when it changes.
   On a phone each row stacks. Tests 341 to 349, one of them over
   every pair of fixtures for wording. Chromium at 1280 light, 375
   and 320 dark: no sideways scroll, no errors, no request but the
   usage note. PR 69, main 6bd859c, live 2026-12-14 as Worker
   version 300bd496.

14 Deploy on merge.                                        DONE
   A deploy job in .github/workflows/test.yml runs after the tests
   on a push to main: build, wrangler deploy, then a check that
   headers.dns-audit.com serves the page just built, byte for byte.
   It never runs for a pull request, and without the secret it
   warns and deploys nothing. Same shape as the onboarding form's.

12 Look-alike From domains in other alphabets.             DONE
   Picked by Neil on 2026-12-14. A From domain such as
   xn--pypal-4ve.com (paypal.com with a Cyrillic a) passed DMARC,
   since its owner set it up, and the page read Passed with the
   sender question answered yes. psl.js: unicode() decodes A-labels
   per RFC 3492, and homograph() finds a label that mixes Latin
   with Cyrillic, Greek, or Armenian letters, or two of those, which
   the Highly Restrictive profile of UTS 39 does not allow, and a
   label written wholly in one of them when every letter has a Latin
   twin and the top level label is Latin. A table of twins from the
   Unicode confusables data gives the Latin it reads as. finding.js:
   a fail flag that names the name as shown, the Latin it reads as,
   and that its results speak for it alone; the fix becomes treat
   it as phishing; no delivery line; no audit link. Mixed alphabets
   with no Latin reading are a caveat with no fix change. The status
   and the headline are unchanged, as for the other flags.
   docs/sentences.md gains three cases. Tests 336 to 345. Browser
   check in headless Chrome at 1280 and 375px. Not done: ASCII look
   alikes such as paypa1.com or rnicrosoft.com, which need a list of
   brands to compare against; Reply-To, Return-Path, and DKIM d=
   domains are not checked.

15 The comparison in Copy report.                          DONE
   Copy report and Copy without addresses left the comparison out.
   compare.lines(c) in src/compare.js writes it as plain text: the
   summary, each of the nine facts with both values under it and
   (differs) where they differ, then the summary in technical
   words. The report carries it after everything about the first
   message, and only while a second message that could be read is
   in the box. Tests 358 to 361. Chromium at 1280 light and 375
   dark: copied with and without a comparison, and after Clear.

16 Readability of the finding.                             DONE
   Seven fixes from running the samples on the live page. The spam
   question answers yes when the receiver quoted a quarantine for a
   DMARC failure, Gmail's dis=quarantine or Microsoft's
   action=quarantine, so it no longer says the headers can't tell
   while What the DMARC setting did says spam; the Gmail limit goes
   too in that case. A sample shows one line about both lookups
   near the end of the finding (SAMPLE_UI) instead of two sections
   that said only that. Why, What the DMARC setting did, and What
   this means from here on now come before The checks, on the page
   and in Copy report. The DMARC status item under the sender
   question, and Microsoft SCL 5 or 6 beside SFV:SPM and SRV:BULK
   beside CAT:BULK, are marked technicalOnly: Technical details
   keeps them, the plain list and the report leave them out. The
   forward sample is named Unproven forward, since the receiver did
   not vouch for it; the trust rule is unchanged. Tile domains break
   after a dot on a phone. The line under the paste box is a link to
   How to copy the headers. docs/sentences.md gains one case and
   marks the items shown in Technical details only. Tests 361 to
   369.

17 Returned messages.                                      DONE
   src/bounce.js reads a bounce: a delivery status notification
   (RFC 3464), an Exchange Online nondelivery report, or a refusal
   pasted on its own. Each refusal gets what the server said, what it
   means, temporary or permanent, who fixes it, and what to do, above
   the finding in a card of its own. 90 rules, first match wins:
   Gmail's, Microsoft's and Yahoo's own lists, then words the reply
   carries, then the IANA registry by code. Each rule holds a sample
   reply, and a test decodes every sample to its own rule. The same
   refusal reported in the readable part and the status part is one
   item. parse.js keeps the text outside the header block
   (outside.lead, outside.body), so bounce.js never re-reads the
   paste. A notice whose refusal is about authentication, reputation
   or the sending host links to the audit and sender map of the From
   domain of the returned copy. New sample: Bounce notice. Sources in
   docs/sentences.md. Tests 370 to 380.

18 DKIM replay signs and SRS return paths.                 DONE
   auth.replay lists, for each DKIM signature that passed and aligns,
   its age at arrival, whether To and Cc are in h=, which of From,
   Subject, To, Cc, Date, Reply-To, Sender and Message-ID appear more
   often than h= lists them, and whether From is oversigned.
   finding.js turns those into one caveat per signature under the
   sender question when a sign counts. parse.srsOf decodes SRS0 and
   SRS1 return paths; the Message card shows Forwarded for, and a
   note says why SPF checked the forwarder. Tests 381 to 390.

19 BIMI and reverse DNS on the record check.               DONE
   The Look up the DNS settings button also reads the BIMI record
   (selector from BIMI-Selector, else default, then the
   organizational domain) and the PTR of the origin IP with a forward
   A or AAAA check. Two new blocks under The DNS settings today. No
   blocklists: Spamhaus refuses queries from public resolvers.

20 The receiver's iprev result.                            DONE
   auth.iprev reads iprev from the receiver's own
   Authentication-Results (RFC 8601 2.7.3): the result, the address
   from policy.iprev or smtp.remote-ip, and a host name comment. The
   finding lists it as a detail with no button. On the record check
   it is what the receiver recorded for reverse DNS, and today's line
   says so when the two disagree. Tests 400 to 403.

21 The bulk sender rules card.                             DONE
   finding.rules (rulesOf) sets one message beside the published
   sender rules of Google, Yahoo, and Microsoft's Outlook.com in
   eight rows: SPF, DKIM, a DMARC record, the From domain aligned,
   one-click unsubscribe, TLS on the handoff to the receiver,
   reverse DNS, and a valid Message-ID. Each row has a state, a word,
   and a sentence in both voices, and an answer above them counts
   what falls short. It shows under What this means from here on, in
   Technical details, and in both copied reports. The delivery lines
   that only restated those rules are dropped where the card shows.
   Tests 404 to 413.

22 A terminal tool and an MCP server.                      DONE
   bin/header-decoder.js reads files or standard input and prints the
   finding as text (plain, or --technical), the whole analysis as
   JSON, or one line per message with --table. --lookup runs the two
   lookups with Node's fetch. bin/header-decoder-mcp.js serves one
   tool, decode_headers, over standard input and output. Both load
   the src list from build.js. Tests 414 to 423.

23 Fixes in the sending service's own words.               DONE
   src/platform-setup.js holds, for 17 services, the name of the
   setting that signs with the customer's domain, where it lives, and
   how the return path is set: by the same setup, by a separate
   setting, by the vendor's support, only with a paid extra, or not at
   all. fixesOf adds it to the DKIM fixes and the return path fixes at
   high platform confidence. Tests 424 to 429.

24 Outlook .msg files.                                     DONE
   src/msg.js reads a Compound File Binary file (MS-CFB): the DIFAT
   and FAT, the directory, the mini stream, and from the root storage
   the stream __substg1.0_007D001F or 001E, which holds the headers
   the message arrived with. The page's file reader and the terminal
   tool route a .msg through it. Every walk is bounded, and a file it
   cannot follow ends as damaged. Tests 430 to 438.

25 Several messages at once.                               DONE
   src/batch.js turns each analyzed message into a row and counts
   how they ended. The page takes several files from the picker or a
   drop, shows the table above the results with a Copy table button
   (tab separated, for a spreadsheet), and opens a row in full when
   its file name is selected. The terminal tool's --table prints the
   same rows. Tests 439 to 444.

Decisions

2026-10-15  Runs entirely in the browser. No server, no network
            calls, no DNS, no signature verification. (Network
            calls changed 2026-10-28; DNS and signature
            verification changed 2026-11-13.)
2026-10-28  One network call after all: a usage note with the
            finding status, posted to dns-audit.com/api/usage, so
            Neil can see the tool is used. Headers still never leave,
            but the page no longer says so: the policy panel and the
            "leave my browser" FAQ are gone.
2026-10-30  The last three browser only lines are gone: the JSON-LD
            browserRequirements, the error screen's Nothing was
            sent anywhere, and the copied report's closing line,
            which now says Decoded at headers.dns-audit.com.
2026-10-23  Step 2 check rules, as listed in CLAUDE.md under
            Settled by the step 2 check.
2026-10-24  Renamed the project from its previous name to Email
            Header Decoder; the one sentence result is the finding.
2026-10-25  Hosted at headers.dns-audit.com as a static site on
            Cloudflare, styled as part of the dns-audit.com family.
            A subdomain, not a path, for simplicity; neither harms
            search.
2026-10-25  Public repo with a Beta label; version stays under 1.0.
2026-10-25  Plain wording first. The plain headline leads and the
            technical one sits under it; the switch changes the rest.
            The voice choice is no longer kept in localStorage, so
            the no storage rule holds.
2026-10-25  Links to dns-audit.com, Neil's LinkedIn, and the GitHub
            repo are allowed on the page. A link sends nothing until
            followed; the CSP still blocks every request the page
            itself could make. The build refuses any other host.
2026-10-25  Static guide and FAQ under the tool, for readers and for
            search and AI crawlers. The JSON-LD FAQ is generated
            from the page's FAQ so the two match; a test checks it.
2026-10-25  The page opens on the forwarded sample, labelled as a
            sample. Reversed 2026-10-28: the box opens empty, as Neil
            found headers already in it that he had to delete first.
            The sample buttons stay.
2026-10-25  Check tiles and Copy report read values already in the
            result. When the finding blames a forward, the tiles say
            failed after the forward and passed before it, from the
            first ARC set.
2026-10-25  X-Microsoft-Antispam-Mailbox-Delivery is shown in the
            Microsoft group as written. Microsoft does not document
            it, so dest, ucf, jmr, OFR, and RF get no meaning, the
            same rule as X-Gm-Spam.
2026-10-25  Audit fixes. A forward is blamed only when the receiver
            reported arc=pass or Microsoft compauth reason 130; the
            page does not verify seals, and a sender can write an i=1
            set. forwarded.txt (no arc=, reason 000) now reads as a
            fail with the forward noted but not relied on. Beside the
            primary, an Authentication-Results field fills methods
            only above the receiver's first Received stamp, and with
            no sender side hop Received-SPF must sit above it too.
            A DKIM result with only header.i is matched by header.b
            or header.s and takes d= from the signature. A subdomain
            From quotes sp= and names the organizational domain. The
            CSP allows the inline script by its sha256 instead of
            'unsafe-inline'.
2026-10-27  The original step 3 prompt came in again after step 3
            was done. Treated it as a gap check, not a redo: the
            finding already covered every case it lists.
2026-10-27  Item levels stay pass, info, warn, fail, not the
            prompt's ok and bad. The page, the tests, and the
            sentence states already use them.
2026-10-27  PCL meanings come from the Exchange Server antispam
            stamps table (1 to 3 Neutral, 4 to 8 Suspicious), the
            only one Microsoft publishes. 0 and other values show
            raw.
2026-10-27  SFS shows raw and is marked as not in the published
            table. Microsoft documents no rule IDs.
2026-10-27  The Message-ID domain is info only, never a warning.
            Sending platforms routinely use their own domain.
2026-10-27  Sentence inventory. Cases are built from synthetic
            headers in the script, not fixtures, all with the same
            domains so a duplicate cause is a real one. Two causes
            count as the same only when both the technical and the
            plain sentence match. Each case lists headline, cause,
            policy, details, fixes, and flags in both voices; limits
            are left out, as the prompt did not list them.
2026-10-27  Causes made distinct where cases collided. causeOfFail
            now names SPF none, neutral, permerror, and temperror,
            DKIM permerror and temperror, and softfail apart from
            fail. The no DMARC record headline keeps would pass or
            would fail, and the reason moves to the cause. A cause
            quotes Microsoft compauth and its meaning when the
            receiver wrote one, since it is Microsoft's own reason.
            No From reads apart from a From naming two domains.
2026-10-27  package.json added for npm run sentences, with test and
            build scripts beside it. Still no dependencies.
2026-10-27  providers.js exports its code tables (TABLES), so the
            inventory lists every code the page knows and drives
            each one through the real decode.
2026-10-28  The paste box opens empty; the sample buttons stay.
            Neil found headers in the box he had to delete first.
2026-10-28  A header block pasted twice, one copy straight after the
            other, is read once with a note. Outlook pastes can
            double, and two From fields read as a forgery.
2026-10-28  Mailing list mail. When List-Id is present and a pass is
            on the list's own organizational domain, the finding
            blames the list, not the sender, unless the list's
            server recorded a failure before the list.
            Authentication-Results-Original or X-Original-
            Authentication-Results is quoted as that record but never
            relied on: the list's server wrote it. Fixes go to the
            list operator (Mailman DMARC mitigation named when
            X-Mailman-Version is present), never domain
            authentication at the sender.
2026-10-28  Everything under the finding (message, alignment,
            authentication, path, filter headers, raw headers) sits
            in one Full analysis section that starts closed. A tile
            or source link opens it. The first real paste ran to
            nearly 6,000 pixels and read as noise.
2026-10-28  The plain voice drops Microsoft compauth when it adds
            nothing (none, or a code with no plain meaning). The
            technical voice still quotes it.
2026-10-28  Plain view no longer repeats the headline in technical
            wording under it, and hides the raw line tags in the
            finding (the evidence fold and Full analysis keep them).
            Tiles say Passed or Passed for another domain, and the
            top line is just the header and hop count. Technical view
            is unchanged. Copy report still carries both headlines.
            Reverses the 2026-10-25 rule that the technical headline
            shows either way: on a real message it read as an echo.
2026-10-28  The wording switch reads Simple and Technical. Simple is
            written for a small business owner, with a fixed word
            list in CLAUDE.md (no aligned, bounce, policy, ARC, and
            the like) that a test enforces over every fixture.
            Technical keeps the protocol's own terms. Both follow
            Neil's house style. Line tags never show in Simple, and
            in Technical only in the evidence fold and Full analysis.
2026-10-28  The finding card reads top down under labels: the
            headline, What to do (Nothing to fix on a pass), The
            checks, Why, What the DMARC setting did, then the
            evidence fold. Copy report follows the same order. Simple
            tiles say Failed, matching the DMARC tile.
2026-10-28  Simple gets its contractions in one place (P.contract,
            run by sentence(), item(), and a last pass in analyze),
            not string by string. Technical keeps long forms because
            it can quote a receiver's words. The Simple word list and
            a no semicolon rule now cover docs/sentences.md too, which
            caught bounce address, policy, and a lowercase sentence
            start. List header notes rewritten in both voices.
            Precedence names bulk, list, and junk as the values
            software acts on. Hops without a time zone share one
            note. Counts under 10 are words.
2026-10-28  Simple may say the headers, meaning the text the reader
            pasted. A single named header and the word field stay
            out, and the test now enforces both. Simple also
            contracts it is, that is, there is, and here is when a
            word follows.
2026-10-28  The guide and FAQ follow house style: the What it reads
            list is full sentences, no semicolons, contractions, no
            quotation marks around aligned. The Full analysis panels
            keep their technical labels in both views, with
            contractions where they read as prose.
2026-10-28  Technical leads with the practitioner's word and puts the
            RFC identifier in brackets: Return-Path domain
            (RFC5321.MailFrom), From domain (RFC5322.From). Simple
            may use a listed term in brackets after its plain
            explanation, such as (Return-Path) and (SPF), so the
            reader learns the word their email service uses.
2026-10-28  The switch reads Summary and Technical. Simple read as
            talking down. Simple headlines split into the result,
            then the reason, so long sentences fell from 13 to four.
            SPF neutral, permerror, and temperror get everyday words.
2026-10-28  One output, no switch. The finding reads in plain words;
            a Technical details fold under it holds the technical
            headline, cause, consequence, fixes, evidence, and limits
            with line tags. Full analysis reads in technical wording.
            Nobody is sorted into a category. A test now parses
            ui/app.js, after a syntax error passed the suite.
2026-10-28  Large pastes. No regular expression may rescan a long
            run from each character: a scan for name=value starts
            only at a token boundary. The raw header list draws when
            opened, 200 fields at a time, and clips a field over
            2,000 characters until expanded. analyze() stays under
            500 ms in Node on the speed test inputs.
2026-10-28  A detail that repeats the cause word for word is dropped,
            and so is the forwarded already failing detail when the
            cause says it. compauth none reads as skipped for 3xx and
            bypassed for 4xx and 9xx. 8xx keeps fail in the inventory.
2026-10-29  Polish pass to match dns-audit.com: DM Sans and JetBrains
            Mono embedded as data: URIs (font-src data:), the site's
            nav labels and theme switch (no storage, so it lasts the
            visit), FAQ questions with a chevron that turns when
            open, and a two-row footer like the site's.
2026-10-29  Mailbox-Delivery dest:I and dest:J are read as the Inbox
            and the Junk Email folder, labelled as not documented by
            Microsoft. Any other dest value gets no reading.
2026-10-29  Step 4 closed. The polish pass deployed (Worker version
            4850b909, main 0073213). Live check in Chromium at 320,
            375 and 1280px in both themes: six fixtures read, no
            sideways scroll, no page errors, DM Sans loaded, the
            theme switch works, and one usage note reached the
            droplet log flagged as a bot. Merged branches deleted.
            From here the app is in upkeep: fix what real pastes
            turn up.
2026-10-29  Real mail test: 9,272 messages from the kernel.org and
            sourceware.org public list archives, run through
            analyze() locally, none committed. No crash, p99 under
            5 ms. Four fixes, each with a synthetic fixture: the
            receiver's per method Authentication-Results fields just
            below its own stamp now count (2,040 kernel and 758
            sourceware messages had read as unknown or as a pass for
            no shown reason); with no earlier hop, its own ARC record
            fills the gap; Gmail's and Microsoft 365's seals on sent
            mail are not forwards; a list that ARC-seals gets the
            list explanation, and an author's [PATCH] is not a list
            tag. Known limit: Proton strips its Received fields, so
            at a receiver that seals below its stamp the page shows
            the reported pass without the results behind it.
2026-10-29  Second real mail pass: 12,864 public phishing samples
            received at Outlook, Hotmail, Gmail, Proton and Zoho
            (rf-peixoto/phishing_pot), run locally, none committed.
            Unknown findings fell from 618 to 179. Fixes: a line of
            spaces no longer ends the header block (186 messages had
            lost every Microsoft field); Exchange's encoded word
            Authentication-Results is decoded; Proton's fields under
            the Received block count, with a note; a quoted display
            name split off by a comma, and a trailing dot, no longer
            make a second From domain. New flag: a From domain in
            look-alike letters such as mathematical bold.
2026-11-01  Doc 106: the shared site chrome from dns-audit
            (docs/site-chrome.html and the chrome rules in
            static/style.css) replaces the site bar and footer,
            copied as is. The footer now reads dns-audit.com and
            v2.0.0, by design: only the active nav link and the
            three repo links differ per app. The old footer's Beta
            note and Did it read a message wrong line are gone; the
            Beta badge stays on the H1. The chrome CSS uses
            dns-audit's token names, so page.html maps them onto its
            own (text-primary to text, bg-raised to raised, and so
            on) and adds primary-light, the space scale, ease, and
            duration with dns-audit's values. build.js now allows
            headers. and aprf.dns-audit.com links, which the new nav
            needs. The header is sticky like the site's, so the page
            sets scroll-padding-top (76px, 128px at 640px and under)
            and jumps to a result stop below it. The logo links to /
            as in the canonical, which here is this page.
2026-11-01  Doc 106b finishes Doc 106. test/chrome.test.js checks the
            nav and footer links against the canonical lists. The
            theme choice is now kept under the localStorage key
            theme, as on dns-audit.com: a head script applies it
            before first paint and the CSP carries two sha256
            sources. Blocked storage falls back to a per visit
            choice. CLAUDE.md drops no storage from the hard rules
            and adds the chrome rule. In dns-audit, check_chrome.py
            reads Cloudflare's obfuscated email text as the address.
2026-11-02  Fixes for the issues from the 2026-11-01 review (12, 13, 15
            to 19, 21, 22), tests in test/nightly-fixes.test.js. The
            From address is the angle address outside quotes and
            comments, and encoded words decode only in the display
            name. Dates with an hour past 23, a day the month lacks,
            or zone minutes past 59 have no time. A second id-less
            Authentication-Results at Exchange Online is untrusted.
            A DKIM result with only header.i matches only signatures
            whose d= equals or is a parent of the i= domain. The
            origin IP is the bracketed literal, never digits in a host
            name. Custody reaches back only through hops that handed
            the message over. Province, state and Australian state
            suffixes join the list, and ca, us, it, jp and au count as
            approximate. A subdomain whose disposition followed p=
            no longer gets the parent's sp=. build.js parses every
            link and compares the whole host. Issues 14 and 20 wait
            for Neil; see the pull request.
2026-11-02  Issue 14, the way Neil approved in PR 26. The primary
            Authentication-Results keeps the current rule, since
            Gmail and Postfix write theirs just below their Received
            stamp. When the only trusted field sits below the
            receiver's only stamp with no hop before it, and reports
            dkim=pass while the paste holds no DKIM-Signature, a
            caveat limit says the sender could have written it. The
            status does not change. docs/sentences.md now lists each
            case's limits, with a case for this one, and the cause
            test keys on the cause and its limits.
2026-11-03  iPhone fix. A visitor on an iPhone pasted headers and
            found no way to run the read. Two regular expressions
            used lookbehind, which Safari parses only from iOS 16.4,
            so on older iOS the whole page script failed and the
            button, the paste listener, and Cmd+Enter did nothing.
            Both now use a second branch that eats a run of name
            characters, which matches the same and still scans a run
            once. The button reads Analyze headers instead of Decode.
            Below 640px the paste box uses 16px, so iOS no longer
            zooms in on focus, and the button takes a full width row
            under the box. Buttons carry touch-action: manipulation.
            test/ios-submit.test.js pins all of it.
2026-11-13  Neil: the page may look up DKIM keys in DNS when the
            reader presses a button. Nothing is looked up on paste,
            on page load, or for a built-in sample. The lookup goes
            from the browser to https://cloudflare-dns.com/dns-query
            (name and type=TXT in the query, accept:
            application/dns-json). The only thing sent is the name
            selector._domainkey.domain. This reverses the
            2026-10-15 rules of no DNS and no signature
            verification, for DKIM keys and DKIM signatures only.
            CLAUDE.md's hard rules now describe both network calls.
2026-11-13  Signature check rules. The receiver's record and the
            check are two facts, and no reason is given where they
            disagree. A verification failure on pasted text is could
            not confirm, and only a message file supports a failure.
            A recorded pass that fails today is unknown. rsa-sha1 is
            not verified (RFC 8301 3.1) and makes no lookup. ARC
            seals stay unverified. Under 1024 bits the key is not
            valid, and 1024 to 2047 is a caveat (RFC 8301 3.2).
2026-11-13  Settled without being asked. A missing, revoked,
            malformed, or too short key is a fact about DNS, not
            about the pasted bytes, so it is stated from pasted text
            too. A cause replaces the finding's cannot show which
            line only when the receiver recorded dkim=fail for that
            signature, and then the finding's fix carries the
            check's steps, which the signature block does not
            repeat. A file is verified from its own bytes, one
            character per byte, so mail that is not UTF-8 hashes
            right; the box still shows the first 2 MB, and the bytes
            are kept up to 25 MB, past which the body is not
            checked and the result says so. A paste that ends after
            the headers has no body to check. Several TXT records at
            one name are each tried (RFC 6376 6.1.2). A name that is
            not DNS labels is never sent. The request sends no
            Referer and no credentials. The lookup times out after
            six seconds. A built-in sample shows a line instead of
            the button. The words on the button live in finding.js
            (KEY_UI) so the Simple word test reads them. The raw
            headers note now says only the signature check reads
            the body.
2026-11-13  Signals block. Sender signals are the DMARC status (fail,
            no record, error, or no single From domain) and every
            flag; a forward the receiver vouched for is not one.
            Spam signals are warn and fail items from filter groups
            on the receiver's side. Left out: fields written before
            custody, which the sender's side could write, and
            Microsoft compauth, which is an authentication result.
            No percentage and no score. Gmail writes no placement,
            and a filter that left only values the page does not
            rate has not answered, so both read cannot say. With no
            receiver's results neither question is answered. The
            nothing fired line says it covers the headers only and
            that the page does not judge the message text, links, or
            attachments; the doc's wording was reads no body, which
            the signature check made untrue. Also worth knowing is
            gone, since the flags now show in the block. The status
            chip, the headline, and Nothing to fix are unchanged.
2026-11-13  Delivery sentence. Sources, read 2026-11-13: RFC 9989
            4.7 and 1, RFC 7960 2.2 and 3.2.3, RFC 8301 3.1,
            Google's Email sender guidelines, Yahoo's Sender Best
            Practices, and Microsoft's Outlook.com requirements for
            high volume senders. Settled without being asked. A
            failure under a quoted p= or sp= of quarantine or
            reject states what the policy asks and that a receiver
            need not honor it, and the provider rules are not
            repeated there. With p=none or no policy quoted, the
            provider rule speaks: SPF or DKIM for every sender when
            neither passed, DMARC with alignment for bulk senders
            otherwise. A pass on both SPF and DKIM meets the bulk
            rules and says spam rate and unsubscribe are outside
            the headers. A pass on one alone is a caveat. Yahoo
            gives no number for bulk, so 5,000 a day is credited to
            Google and Microsoft. Microsoft's post says both junk
            and rejection, so the line says either. Nothing is
            written for a temporary error, a result the headers do
            not explain, a forgery flag, an unconfirmed list or
            forward claim, results the sender could have written,
            Microsoft action=none or pct.* as a policy, or a status
            of unknown. The failure lines say mail that fails this
            way, not mail sent this way, because one broken
            signature does not show every message breaks. RFC 9989
            is cited without a section for an unreadable record,
            since the section text was not confirmed word for word.
2026-11-29  Copy without addresses, beside Copy report: the same
            text with the subject left out and the part of each
            address before the @ hidden (HA.parse.hideAddresses).
            Domains and IP addresses stay, since the diagnosis rests
            on them. No tool in the October survey redacts for you.
2026-12-14  Neil could not supervise and said to keep going down the
            list and use judgement. Steps from 10 on were picked and
            settled that way, each recorded here.
2026-12-14  Deploy on merge, settled without being asked. Every
            step this month was merged and then deployed by hand
            with the same three commands, and once a failed check
            was merged past. The job removes the hand step; the
            token is the one the onboarding form's job already
            uses, stored as a repository secret.
2026-12-14  Comparison, settled without being asked. It lists what
            differs and gives no cause: two messages rarely differ
            in one thing. Rows compare on the registrable domain, so
            a rotating host or address is not noise. The second
            message sends a usage note like any read. Copy report
            does not carry the comparison yet.
2026-12-14  Platform catalog, settled without being asked. Generated
            and committed, not fetched: the page loads nothing. This
            page's own 21 names and their header evidence win over
            the catalog's, so no existing result changes its name.
2026-12-14  Whole domain links, settled without being asked. Both
            sites already run from ?d=. The links open in a new tab
            so the pasted headers are not lost. A click is logged by
            the site it opens, like any visit there; this page adds
            nothing to its own usage note.
2026-12-14  ARC verification rules, settled without being asked. The
            signature check's button does it, with no new button: it
            is the same kind of lookup and the same question. A seal
            that verifies never moves blame or changes the status,
            since a sender can seal a chain of its own. The Simple
            name for the chain is the forwarding record. A missing
            sealer key is a caveat, not a failure.
2026-12-14  Neil picked the live DMARC and SPF lookup. It replaces the
            2026-11-13 rule that DKIM keys are the only thing looked
            up. Same host, same conditions: only from a button, never
            on paste, on page load, or for a sample.
2026-12-14  Record check rules, settled without being asked. Its own
            button, not the signature check's, so a press says what
            it looks up and a message with no signature still gets
            it. The tree walk of RFC 9989, not the suffix list, gives
            the organizational domain once it answers. Alignment
            today is computed over the receiver's recorded results;
            DKIM is not verified again here. An SPF term with a macro
            is never built into a name, so no local part and no
            client address goes into a query; the result is not
            evaluated unless an earlier term matched. ptr is not
            evaluated. np= applies only when the From domain's own
            name does not exist. A recorded result that differs from
            today's is a caveat with no reason given. t=y is named as
            test mode without saying what a receiver does with it.
            Who fixes it is not written for forwarded or list mail.
2026-12-14  Look-alike From domains in other alphabets, settled
            without being asked. They are registrable, unlike
            mathematical bold, so the wording says a different
            domain anyone can register, not forged. Only the From
            domain is checked. Latin with Han, kana, or Hangul is
            not a mix this flags, since Japanese and Chinese names
            mix them by design. A whole Cyrillic or Greek label is
            flagged only under a Latin top level label, so a name
            under .рф or .ελ is left alone. The headline stays
            Passed: the sender question under it carries the flag.
2026-12-16  Readability, settled without being asked. The spam
            answer counts Microsoft action=quarantine as well as
            dis=quarantine, since the same contradiction arose there.
            dis=reject is left alone: a refused message has no copy
            to paste. The sender item for two From fields stays in
            the plain list, since it adds that this is a common
            trick. The forward sample was renamed rather than given
            a new headline, because a headline that called it a
            forward would assert what the receiver did not vouch
            for.
2026-12-16  Returned messages, settled without being asked (Neil said
            go to the bounce decoder). It reads only text the paste
            holds and looks nothing up. A reply no rule covers shows
            as written with no meaning, the same rule as unknown
            filter codes. A code mentioned in the body of ordinary
            mail is not a bounce: outside a notice, the reply has to
            sit in a status part or ahead of the headers, and a test
            runs every other fixture to prove none reads as one. When
            the header block is the notice's own, the page says the
            finding below describes the notice, since a message
            refused in the SMTP session reached no mailbox. The usage
            note is unchanged: no field says a bounce was read, and
            nothing from the notice is sent. One refusal shows without
            the summary line, which only counts several.
2026-12-16  Replay signs and SRS, settled without being asked (Neil:
            do everything that needs no real data). Three signs
            count: a signature more than a day old at arrival, To or
            Cc missing from h=, and a signed field present more often
            than h= lists it. A From that is not oversigned counts
            only beside one of those, since many honest signers do
            not oversign. A signature past five days says it is older
            than mail servers retry (RFC 5321 4.5.4.1). None of this
            changes the status or the headline, the same as other
            sender flags. An SRS return path is never a forward on
            its own: a sender can write one, so the receiver's word
            still decides.
2026-12-16  BIMI and reverse DNS. The PTR query sends the sending
            server's IP address, a first for this page, so the hard
            rule and dns-audit's privacy page say so. Not for a
            private origin. BIMI names the logo and certificate URLs
            but never fetches them, so the page never says a logo
            shows. No BIMI record is unknown, not a failure: BIMI is
            optional. A missing or unconfirmed PTR is a caveat citing
            Google's sender guidelines. Who fixes it is written only
            for mail that was not forwarded or sent through a list.
2026-12-18  The receiver's iprev result, settled without being asked
            beyond Neil's yes. A fail is a caveat, not a fail: reverse
            DNS is not part of DMARC, so the status and headline do
            not move. temperror and permerror are unknown. Only the
            receiver's own fields are read, the same trust rule as
            SPF and DKIM. For a forward or a list the line says the
            server is the forwarder's. Where iprev and today's lookup
            disagree, the page says so and gives no reason.
2026-12-20  The bulk sender rules card, picked by Neil from a list of
            six features and settled without further asking. The
            three provider pages were read again that day. A rule is
            credited only to a provider whose page states it: TLS to
            Google alone, reverse DNS to Google and Yahoo, and
            Microsoft only for SPF, DKIM, DMARC, and alignment. The
            card is written for direct mail from a domain the reader
            could own: not for a forward or a message through a list,
            where the last server is not the sender's, not for a
            mailbox provider's own domain, and not where a forgery
            flag fired or the results are the sender's to write. No
            List-Unsubscribe field is unknown, not a failure, because
            the rule covers marketing and subscribed mail and the
            headers do not say which this is. An unsubscribe option
            without working one-click is a caveat. A temporary error
            is not checked. Reverse DNS reads the receiver's iprev
            first, else the DNS settings lookup when it ran. No score
            and no percentage: the answer counts rows. Volume is not
            in one message, so the card says who the rules apply to
            and never says the sender is a bulk sender. Spam rate,
            the unsubscribe link in the body, and the two day window
            are named as outside the headers.
2026-12-20  The terminal tool and the MCP server, from the same list
            of six. No usage note from either: a command line tool
            that reports home unasked is not what its users expect,
            and Neil can ask for one. No npm release: the package
            stays private and runs from a clone. The MCP protocol is
            written by hand, newline delimited JSON-RPC with
            initialize, ping, tools/list, and tools/call, to keep the
            repo at zero dependencies. Its default voice is
            technical, since an assistant can restate plainly but
            cannot recover detail. --table is the batch view for a
            folder of samples: result, From domain, SPF, DKIM, DMARC,
            service, and which bulk sender rules fell short.
2026-12-20  Setup names, from the same list of six. Every entry was
            read from the vendor's own documentation that day, and
            docs/sentences.md lists each page. Five services were
            left out because their docs did not settle it: Mailgun
            (no path found), Brevo (two setups, by account),
            SparkPost (old and new product differ), Salesforce
            Marketing Cloud (a purchased package), and Shopify. No
            links to vendor pages: build.js allows links only to
            dns-audit.com, and Neil can lift that for these if he
            wants the page to link each setup guide. Constant Contact
            documents that its own address stays in the Return-Path,
            so the page no longer suggests a custom one there.
            HubSpot's return path needs a dedicated IP or the
            transactional add-on, as its docs say.
2026-12-20  Outlook .msg files, from the same list of six. Dropping an
            .eml already worked, so only .msg was new. Checked while
            building against an independent reader (olefile) on the
            synthetic files and on a public sample .msg, kept outside
            the repo. Only the headers property is read, so a .msg is
            pasted text to the signature check. No fallback builds
            headers from other properties: a file without the stream
            says it has none. The hop timeline from the same list was
            dropped, because the Path section already draws a bar per
            hop scaled to the delay.
2026-12-20  Several messages at once, from the same list of six. The
            table is for an audit's sample folder or a seed test. It
            keeps to facts each message already shows, with no
            address in any row, and draws no conclusion across rows
            beyond the count. Fifty files at most, so a mistaken drop
            of a whole mailbox cannot freeze the tab. Building the
            table sends no usage note. Opening a row does, as one
            read. The file button now reads Choose files.
2026-12-20  The delay in the finding (Neil: yes to the slowest hop
            idea). The longest wait shows under its own label when it
            reaches an hour. Only a wait whose later stamp the
            receiver wrote counts, so a sender cannot plant one. Any
            clock disagreement on the path, or a stamp with no usable
            zone at either end, and nothing is said. A sender's queue
            and a receiver's deferral look the same in the stamps, so
            the sentence names both and picks neither. The status and
            headline do not move.
2026-12-20  DKIM2 noticed, not checked (Neil: yes). DKIM2-Signature
            and Message-Instance fields are counted and their d=
            domains named in one limit, with a dkim2 result quoted
            only when the receiver wrote it. Verifying waits for the
            draft (draft-ietf-dkim-dkim2-spec, -11 on 2026-12-17) to
            settle. Nothing else reads the fields, so the status,
            headline and DMARC reading do not move.
2026-12-20  The new domain warning (Neil: 90 days, and the lookup by
            way of dns-audit.com). RDAP servers are one per registry,
            so the browser cannot reach them inside connect-src;
            dns-audit.com/api/domain-age does the lookup and the page
            keeps its two hosts. Age is counted to the receiver's last
            stamp, else the Date field, else the day of the check. The
            age is in the words, the state is a caveat and never more,
            and an older domain, an unavailable date or a date after
            arrival says nothing: an old domain proves nothing.
