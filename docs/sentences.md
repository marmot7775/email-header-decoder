# Sentence inventory

## pass by DKIM

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass with signs of DKIM replay

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Flag 1, plain: The digital signature from shop.example is genuine, but it was made nine days before the message arrived and it doesn't cover the To line. Someone may have taken a real message from shop.example and sent it to other people. The headers can't prove that.

Flag 1, technical: DKIM d=shop.example s=s1 passed and aligns, but its t= is nine days before arrival, longer than mail servers keep retrying (RFC 5321 4.5.4.1: four to five days) and h= does not cover To. Those are signs of DKIM replay: a signed message resent unchanged by someone else. From is not oversigned, so a second From could be added unsigned. The headers can't prove a replay.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The digital signature from shop.example is genuine, but it was made nine days before the message arrived and it doesn't cover the To line. Someone may have taken a real message from shop.example and sent it to other people. The headers can't prove that.

Sender signal 1, technical: DKIM d=shop.example s=s1 passed and aligns, but its t= is nine days before arrival, longer than mail servers keep retrying (RFC 5321 4.5.4.1: four to five days) and h= does not cover To. Those are signs of DKIM replay: a signed message resent unchanged by someone else. From is not oversigned, so a second From could be added unsigned. The headers can't prove a replay.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass by SPF

Plain headline: This message passed the sender check (DMARC). It came from a server allowed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, only SPF passes and aligns. A forward or a mailing list breaks it, because SPF checks whichever server hands the message over; aligned DKIM would still pass.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Digital signature (DKIM). The headers do not show two of the eight.

Detail 1, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 1, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: DMARC depends on SPF alone, and a forward breaks SPF. Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass by both

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: Your DMARC setting only watches. It doesn't stop fake mail that uses your domain. Once the DMARC reports show all your real mail passing, ask whoever manages the DNS for shop.example to change it to quarantine.

Fix 1, technical: shop.example publishes p=none, so forged mail is not stopped. Once aggregate reports show every real source passing, move to p=quarantine.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass reported with nothing aligned

Plain headline: This message passed the sender check (DMARC), but its own checks don't match shop.example. The receiving system passed it for a reason the headers don't show.

Technical headline: DMARC passed at mx.receiver.example for a reason these headers do not show; in these headers there was no DKIM signature and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing aligned with the From domain shop.example.

Cause, plain: The checks don't line up, but the receiving system passed the message anyway, probably because of its own rules.

Cause, technical: No reported pass aligns with shop.example, yet the receiver reported dmarc=pass. A local policy, or a result it did not write into these headers, is the likely reason.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: DMARC depends on SPF alone, and a forward breaks SPF. Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass computed, no DMARC result reported

Plain headline: The receiving system didn't record the sender check, so this page worked it out. This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: mx.receiver.example recorded no DMARC result; worked out from the identifiers, DMARC passes because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body. Worked out here; the receiver recorded no DMARC result.

Policy, plain: The headers don't say what shop.example asks mail providers to do with fake mail.

Policy, technical: mx.receiver.example did not quote the DMARC policy of shop.example, so the headers do not show what a failure means for this domain. The record is in DNS, which this page does not read.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show three of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show three of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## fail with no DKIM signature

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sender's list of approved servers gave no clear answer. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF was neutral for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The sender's list of approved servers (SPF) makes no statement about the server that sent this, and nothing else proves the mail came from shop.example.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The SPF record of shop.example makes no statement about the server that handed the message over (neutral), so SPF did not pass.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with DKIM unaligned

Plain headline: This message failed the sender check (DMARC). It was signed by mailer.example and it came from a server that bounce.mailer.example allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=mailer.example s=m1 passed and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for mailer.example and bounce.mailer.example, domains that are not shop.example. That is what happens when the sending service's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by mailer.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=mailer.example s=m1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of the service that sends this mail, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of mailer.example.

Fix 1, technical: At the sending service, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=mailer.example.

Fix 2, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with DKIM broken in transit

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example (body hash did not verify): something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1 (body hash did not verify). Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF for the bounce domain only

Plain headline: This message failed the sender check (DMARC). It carried no signature and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for bounce.mailer.example, a domain that is not shop.example. That is what happens when the sending service's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF for HELO only

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server called itself o1.mailer.example. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF passed for the HELO identity o1.mailer.example, and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message had no hidden return address (Return-Path), so the only check that passed was on the sending server's own name, which doesn't belong to shop.example.

Cause, technical: SPF passed only for the server name o1.mailer.example, which is not shop.example. The bounce address was empty, so SPF checked the name the sending server gave itself (HELO) instead of a sender domain, and nothing else passed for shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved, but by o1.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for the HELO name o1.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF fail

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF).

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as mx.receiver.example reported.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF softfail

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF soft failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF), and the list asks receivers to treat that as suspicious rather than refuse it.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The SPF record of shop.example does not authorize the server that handed the message over and asks receivers to treat it as suspicious rather than fail it outright (softfail), as mx.receiver.example reported.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF none

Plain headline: This message failed the sender check (DMARC). It carried no signature and shop.example publishes no list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF found no record for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The sender's domain publishes no list of approved servers, and nothing else proves the mail came from shop.example.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. shop.example publishes no SPF record, so SPF could not pass.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: Ask whoever manages the DNS for shop.example to publish an SPF record listing the services that send your mail.

Fix 2, technical: Publish an SPF record for shop.example that lists the servers that send for it.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF permerror

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sender's list of approved servers is set up wrong, so it couldn't be read. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF hit a permanent error in the record for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The sender's list of approved servers (SPF) couldn't be read, and nothing else proves the mail came from shop.example.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The SPF record of shop.example could not be evaluated (permerror): it has a syntax error or needs more than 10 DNS lookups.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: The SPF record for shop.example is broken, often because it lists too many services. Ask whoever manages its DNS to check and simplify it.

Fix 2, technical: Repair the SPF record of shop.example: check its syntax and keep it within 10 DNS lookups.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with SPF temperror

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sender's list of approved servers couldn't be read this time. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF hit a temporary DNS error for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The sender's list of approved servers (SPF) couldn't be read, and nothing else proves the mail came from shop.example.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. A temporary DNS error kept mx.receiver.example from evaluating the SPF record of shop.example (temperror).

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show three of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show three of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with DKIM permerror

Plain headline: This message failed the sender check (DMARC). The signature couldn't be checked and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM for shop.example returned permerror and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature on the message couldn't be checked, and nothing else proves it came from shop.example.

Cause, technical: The DKIM signature from shop.example could not be checked at mx.receiver.example (dkim=permerror): the key at s1._domainkey.shop.example is missing or unreadable, or the signature itself is malformed. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example couldn't be checked.

Detail 1, technical: DKIM returned permerror for d=shop.example s=s1 (no key for signature).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The key that checks this signature couldn't be read. Ask whoever manages the DNS for shop.example to compare the record named s1._domainkey.shop.example with what the service that sends this mail says it should be.

Fix 1, technical: Publish or repair the DKIM key at s1._domainkey.shop.example; mx.receiver.example could not use it.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with DKIM temperror

Plain headline: This message failed the sender check (DMARC). The signature couldn't be checked and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM for shop.example returned temperror and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature on the message couldn't be checked, and nothing else proves it came from shop.example.

Cause, technical: The DKIM signature from shop.example could not be checked at mx.receiver.example (dkim=temperror): a temporary DNS error kept it from fetching the key. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show three of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show three of the eight.

Detail 1, plain: The signature from shop.example couldn't be checked.

Detail 1, technical: DKIM returned temperror for d=shop.example s=s1 (key query timeout).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The key lookup failed for a temporary reason, which isn't a setup fault. If it keeps happening, ask whoever hosts the DNS for shop.example whether their servers were slow to answer.

Fix 1, technical: A temperror on the key query says nothing about the key. If it repeats, check that the nameservers for shop.example answer promptly and that s1._domainkey.shop.example resolves.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail computed, no DMARC result reported

Plain headline: The receiving system didn't record the sender check, so this page worked it out. This message fails the sender check (DMARC). It was signed by mailer.example and shop.example publishes no list of approved servers. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: mx.receiver.example recorded no DMARC result; worked out from the identifiers, DMARC fails because DKIM d=mailer.example s=m1 passed and SPF found no record for the Return-Path domain shop.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The sender's domain publishes no list of approved servers, and nothing else proves the mail came from shop.example.

Cause, technical: DKIM passed only for mailer.example, which is not shop.example. shop.example publishes no SPF record, so SPF could not pass.

Policy, plain: The headers don't say what shop.example asks mail providers to do with fake mail.

Policy, technical: mx.receiver.example did not quote the DMARC policy of shop.example, so the headers do not show what a failure means for this domain. The record is in DNS, which this page does not read.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show three of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Allowed servers (SPF) and From address matches. The headers do not show three of the eight.

Detail 1, plain: The message was signed, but by mailer.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=mailer.example s=m1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of the service that sends this mail, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of mailer.example.

Fix 1, technical: At the sending service, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=mailer.example.

Fix 2, plain: Ask whoever manages the DNS for shop.example to publish an SPF record listing the services that send your mail.

Fix 2, technical: Publish an SPF record for shop.example that lists the servers that send for it.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail through a mailing list

Plain headline: This message failed the sender check (DMARC) because it came through the mailing list club.list.example. The list changed the message, which broke the sender's signature, and sent it on under its own domain, list.example, not shop.example.

Technical headline: DMARC failed because the message came through the mailing list club.list.example, which changed it, breaking the DKIM signature from shop.example, and sent it on as list.example, which does not align with the From domain shop.example (RFC5322.From).

Cause, plain: The headers carry no record of how the message looked before the list, so this page can't confirm the sender's own setup. Lists break these checks by changing the message, for example by adding a footer.

Cause, technical: No record from before the list is in the headers, so this page cannot show that the message passed before the list changed it. Lists break signatures by tagging the subject or adding a footer.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: Messages from shop.example that go through a list like this keep failing. shop.example's DMARC setting asks mail providers to refuse them.

Delivery, technical: Posts through a list that modifies messages keep failing DMARC (RFC 7960 3.2.3). The DMARC record of shop.example carries p=reject, which asks receivers to reject them (RFC 9989 4.7).

Bulk sender rules: none written

Detail 1, plain: The signature from shop.example didn't check out, because the mailing list changed the message.

Detail 1, technical: DKIM failed for d=shop.example s=s1. The message came through a mailing list, and lists change it enough to break the signature.

Detail 2, plain: The sending server is approved, but by list.example, not by the sender's own domain.

Detail 2, technical: SPF passed for list.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: If you sent this, your setup isn't the problem as far as these headers show. Lists that change messages break these checks. If you didn't send it, it may be forged to look like list mail.

Fix 1, technical: Nothing to change at shop.example on the strength of this message. Mail through a list that changes messages fails DMARC unless the list rewrites the From address or the receiver trusts the list's ARC seal. Nothing from before the list shows a pass, though, so if nobody at shop.example sent it, it is a forgery that borrowed a list's headers.

Fix 2, plain: If you run the list: have it send under its own address (it can keep the sender's name), or stop it adding a subject tag and a footer.

Fix 2, technical: If you run club.list.example: have the list rewrite the From address to its own; or stop tagging the subject and adding a footer; or ARC-seal outgoing mail so receivers that trust the seal see the result from before the list.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail through a mailing list that kept its record

Plain headline: This message failed the sender check (DMARC) because it came through the mailing list club.list.example. The list changed the message, which broke the sender's signature, and sent it on under its own domain, list.example, not shop.example.

Technical headline: DMARC failed because the message came through the mailing list club.list.example, which changed it, breaking the DKIM signature from shop.example, and sent it on as list.example, which does not align with the From domain shop.example (RFC5322.From).

Cause, plain: Before the list, the list's own server recorded that the message passed. The sender's setup looks fine. The list broke the checks by changing the message, for example by adding a footer.

Cause, technical: Before the list, mx.list.example recorded dkim=pass (shop.example), spf=pass (news@shop.example), and dmarc=pass (shop.example) in its Authentication-Results-Original field. The list's own server wrote that record and this page cannot verify it, but it shows the message passed on arrival. Lists break signatures by tagging the subject or adding a footer.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: Messages from shop.example that go through a list like this keep failing. shop.example's DMARC setting asks mail providers to refuse them. Nothing here points to a problem with mail sent straight to people.

Delivery, technical: Posts through a list that modifies messages keep failing DMARC (RFC 7960 3.2.3). The DMARC record of shop.example carries p=reject, which asks receivers to reject them (RFC 9989 4.7). The list's record shows a pass on arrival, so nothing here counts against mail sent straight from shop.example.

Bulk sender rules: none written

Detail 1, plain: The signature from shop.example didn't check out, because the mailing list changed the message.

Detail 1, technical: DKIM failed for d=shop.example s=s1. The message came through a mailing list, and lists change it enough to break the signature.

Detail 2, plain: The sending server is approved, but by list.example, not by the sender's own domain.

Detail 2, technical: SPF passed for list.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: If you sent this, your setup isn't the problem as far as these headers show. Lists that change messages break these checks.

Fix 1, technical: Nothing to change at shop.example: its mail passed before the list. Mail through a list that changes messages fails DMARC unless the list rewrites the From address or the receiver trusts the list's ARC seal.

Fix 2, plain: If you run the list: have it send under its own address (it can keep the sender's name), or stop it adding a subject tag and a footer.

Fix 2, technical: If you run club.list.example: have the list rewrite the From address to its own; or stop tagging the subject and adding a footer; or ARC-seal outgoing mail so receivers that trust the seal see the result from before the list.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with the receiver judging differently

Plain headline: This message failed the sender check (DMARC) even though it was signed by shop.example. The receiving system reported a failure the headers don't explain.

Technical headline: DMARC at mx.receiver.example failed even though DKIM d=shop.example s=s1 passed and aligns with the From domain shop.example.

Cause, plain: The checks line up, but the receiving system marked the message as failing, most likely under a rule of its own.

Cause, technical: The identifiers align and the receiver reported them as passing, yet it reported dmarc=fail. A local policy, or a result it did not write into these headers, is the likely reason.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show three of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show three of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The headers don't say which domain the sending server was checked against.

Detail 2, technical: No SPF domain: there is no smtp.mailfrom, Received-SPF envelope-from or Return-Path to read it from.

Fix 1, plain: These headers don't show one clear fix. Send the same message to another mailbox, such as Gmail or Outlook, and compare.

Fix 1, technical: Nothing in these headers points at a single change. Compare with a copy of the same message delivered to a different mailbox provider.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## strict alignment suspected

Plain headline: This message failed the sender check (DMARC) although it was signed by a domain in the same organization as shop.example. The sender's DMARC setting probably demands an exact domain match.

Technical headline: DMARC at mx.receiver.example failed even though DKIM d=mail.shop.example s=s1 passed and aligns with the From domain shop.example in relaxed mode, so the DMARC record most likely requires strict alignment (adkim=s); the record itself is not in the headers.

Cause, plain: The sending domain's DMARC record probably demands an exact domain match, and this message only matches the wider organization.

Cause, technical: The receiver reported dmarc=fail and the identifiers align only in relaxed mode, so the record most likely sets adkim=s. The DMARC record decides; this page cannot read it without DNS.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=mail.shop.example s=s1, which aligns with shop.example in relaxed mode only.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: shop.example's DMARC record most likely requires an exact domain match. Either have the sending service sign with shop.example itself instead of mail.shop.example, or ask whoever manages the DNS for shop.example to allow subdomains (relaxed alignment). Check the record first. This page can't read it.

Fix 1, technical: The record most likely sets adkim=s. Sign with d=shop.example rather than a subdomain, or change the record to adkim=r. Confirm by reading _dmarc.shop.example; this page does not query DNS.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page works out where the sender's organization begins from its own short list, so the looser domain match is its best reading, not a certainty.

Limit 2, technical: The organizational domain shop.example comes from a short built in suffix list, not from DNS or the full Public Suffix List that receivers use. Relaxed alignment here rests on it.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc none, would pass

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. With one, this message would pass.

Technical headline: DMARC did not apply because mx.receiver.example found no DMARC record for shop.example; with one, this message would pass.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message is set up to pass once there's one.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would pass, because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: DMARC setting. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Fix 2, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc none, would fail

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. With one, this message would fail.

Technical headline: DMARC did not apply because mx.receiver.example found no DMARC record for shop.example; with one, this message would fail.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message wouldn't pass if one were added.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would fail, because there was no DKIM signature and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Digital signature (DKIM), DMARC setting, and From address matches. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 3, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 3, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc bestguesspass

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. The message would pass if the domain had one.

Technical headline: DMARC did not apply: mx.receiver.example reported dmarc=bestguesspass, meaning shop.example has no DMARC record but the message would pass if it had one.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message is set up to pass once there's one.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would pass, because SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and it aligns with the From domain shop.example (RFC5322.From).

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and DMARC setting. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 1, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc permerror

Plain headline: The sender check couldn't run because the DMARC record of shop.example is written wrong.

Technical headline: DMARC could not be evaluated because mx.receiver.example hit a permanent error reading the DMARC record for shop.example (dmarc=permerror).

Cause, plain: The record is there but broken, so mail systems treat the domain as if it had none.

Cause, technical: A permanent error means the record exists but cannot be read: a syntax mistake, a missing v=DMARC1, or more than one record. Computed from the identifiers, the message would pass.

Policy: none written

Delivery, plain: Until the record is fixed, shop.example counts as having no DMARC setting. Gmail, Yahoo, and Microsoft's Outlook.com require one from anyone who sends them mail in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam.

Delivery, technical: A receiver applies no DMARC processing when the record cannot be parsed (RFC 9989), so shop.example stands as a domain with no record until it is repaired. Bulk senders must publish one. Google's Email sender guidelines, Yahoo's Sender Best Practices, and Microsoft's Outlook.com requirements for high volume senders all say so. Google and Microsoft draw the line at 5,000 messages a day, and mail that falls short may be rejected or marked as spam.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and DMARC setting. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 1, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: The sender's DMARC record is written wrong, so mail systems ignore it. Ask whoever manages the DNS for shop.example to check the record named _dmarc.shop.example for typos, or for a second copy that should be deleted.

Fix 1, technical: Fix the DMARC record at _dmarc.shop.example: mx.receiver.example could not parse it. Look for a mistyped tag, a missing v=DMARC1 at the start, or two records at the same name.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: The sender check (DMARC) couldn't run for shop.example, so the headers can't prove who sent this.

Sender signal 1, in Technical details only, technical: DMARC could not be evaluated for shop.example, so the result says nothing about the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc temperror

Plain headline: The sender check couldn't run because looking up the DMARC record of shop.example failed for a temporary reason.

Technical headline: DMARC could not be evaluated because mx.receiver.example hit a temporary DNS error looking up the DMARC record for shop.example (dmarc=temperror).

Cause, plain: The lookup failed this time. The next one may work.

Cause, technical: A temporary error says nothing about the record itself. Computed from the identifiers, the message would fail.

Policy: none written

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show three of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show three of the eight.

Detail 1, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The check failed for a temporary reason. If it keeps happening, ask whoever hosts the DNS for shop.example whether their servers had trouble.

Fix 1, technical: The DMARC lookup failed for a temporary reason, so there is nothing to fix from these headers. If it repeats, check the DNS hosting of shop.example.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 3, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 3, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: The sender check (DMARC) couldn't run for shop.example, so the headers can't prove who sent this.

Sender signal 1, in Technical details only, technical: DMARC could not be evaluated for shop.example, so the result says nothing about the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## dmarc result outside RFC 9989

Plain headline: The receiving system recorded a sender check result this page doesn't know.

Technical headline: mx.receiver.example reported dmarc=policy, a result RFC 9989 does not define, so it is shown as written.

Cause, plain: The details below show what was checked.

Cause, technical: The identifiers are in the details below; the page does not guess what the receiver meant.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 1, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Send the same message to a Gmail or Outlook mailbox and copy the headers from there. Those services write down the results this page needs.

Fix 1, technical: Get the same message from a Gmail or Microsoft 365 mailbox; both record SPF, DKIM and DMARC results.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: These headers can't say. They hold no check results from a receiving mail system.

Sender signals, technical: No receiver's results are in these headers, so nothing here speaks for or against the author.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## forwarded with arc=pass

Plain headline: This message failed the sender check (DMARC) because it was forwarded by forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.receiver.example failed because the message was forwarded by forward.example: before the forward, mx.forward.example recorded spf=pass (orders@shop.example), dkim=pass (shop.example), and dmarc=pass (shop.example), and after it DKIM d=shop.example s=s1 failed verification and SPF soft failed for the Return-Path domain shop.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.forward.example. The forward broke SPF: it sent the message on from its own server, which the SPF record of shop.example does not authorize (spf=softfail). It also broke the DKIM signature from shop.example by changing the message.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. shop.example's DMARC setting asks those providers to refuse them. Mail sent straight from shop.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of shop.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from shop.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from shop.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=shop.example s=s1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this, and asks receivers to treat that as suspicious rather than refuse it.

Detail 2, technical: SPF soft failed for shop.example. A forward sends from the forwarder's own server, which the sender's SPF record does not list.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 2, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.receiver.example reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## forwarded, noted but not relied on

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF soft failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. The SPF record of shop.example does not authorize the server that handed the message over and asks receivers to treat it as suspicious rather than fail it outright (softfail), as mx.receiver.example reported.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The signature from shop.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=shop.example s=s1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this, and asks receivers to treat that as suspicious rather than refuse it.

Detail 2, technical: SPF soft failed for shop.example. A forward sends from the forwarder's own server, which the sender's SPF record does not list.

Detail 3, plain: The forwarder claims the message passed before it was forwarded, but its record doesn't hold up, so this page doesn't rely on it.

Detail 3, technical: The forwarder's record says before the forward, mx.forward.example recorded spf=pass (orders@shop.example), dkim=pass (shop.example), and dmarc=pass (shop.example), but mx.receiver.example did not report arc=pass, and this page does not verify ARC seals, so that record is not relied on and the failure is not blamed on the forward.

Fix 1, plain: Ask for a copy sent straight to you, without the forward, and check that one. The forwarding service says the message passed before it forwarded it, but nothing here confirms that.

Fix 1, technical: Judge the sender by a copy delivered straight to the mailbox. The forwarder's record shows a pass before the forward, but the receiver did not confirm it, so this failure could come from the forward or from a forgery.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 2, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## forwarded, already failing before the forward

Plain headline: This message failed the sender check (DMARC). The signature wasn't checked and it came from a server that forward.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because the DKIM signature from shop.example has no recorded result and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message failed the check before it was ever forwarded, so the problem is with the sender, not the forward.

Cause, technical: The message was already failing before the forward: mx.forward.example recorded spf=fail (orders@shop.example) and dmarc=fail (shop.example). SPF now passes only for the forwarder's domain forward.example, which does not count for shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules: none written

Detail 1, plain: One signature on the message wasn't checked by the receiver.

Detail 1, technical: DKIM-Signature d=shop.example s=s1 carries no result from the receiver.

Detail 2, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 2, technical: SPF passed for forward.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The problem started before the forward. If shop.example didn't send this message, it's forged, and the failed check is working as it should.

Fix 1, technical: Look at the sender, not the forward: the message failed before it was forwarded. If shop.example did not send it, it is forged and the DMARC failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 2, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.receiver.example reported arc=pass, which means it did verify them.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass reported with DKIM nothing backs

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: The sender could have written these check results. They say the message carries a valid digital signature (DKIM), but the headers hold no signature to back that.

Limit 2, technical: The only trusted Authentication-Results field (authserv-id mx.receiver.example) sits below the receiver's only Received stamp, where the sender could have written it. It reports dkim=pass, but the headers hold no DKIM-Signature, so nothing here backs that pass.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## no Authentication-Results

Plain headline: The receiving mail system didn't record its checks in these headers.

Technical headline: Nothing can be judged because there is no Authentication-Results field: receiver.example recorded no SPF, DKIM or DMARC result here.

Cause, plain: Without the receiver's own record there's nothing trustworthy to read.

Cause, technical: Some servers skip Authentication-Results, and some mail programs strip it when exporting. Results written by anyone else could be forged, so they are not used.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message carries a signature, but no receiving system recorded checking it.

Detail 1, technical: DKIM signatures present, not checked by any receiver here: d=shop.example (would align).

Fix 1, plain: Send the same message to a Gmail or Outlook mailbox and copy the headers from there. Those services write down the results this page needs.

Fix 1, technical: Get the same message from a Gmail or Microsoft 365 mailbox; both record SPF, DKIM and DMARC results.

Sender signals, plain: These headers can't say. They hold no check results from a receiving mail system.

Sender signals, technical: No receiver's results are in these headers, so nothing here speaks for or against the author.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## Authentication-Results with no results

Plain headline: The receiving mail system recorded no checks for this message.

Technical headline: mx.receiver.example wrote Authentication-Results but recorded no SPF, DKIM or DMARC result in it, so there is nothing to judge.

Cause, plain: There's nothing in the record to go on.

Cause, technical: The field is there, but it lists no method this page reads (it reports none).

Policy: none written

Delivery: none written

Bulk sender rules: none written

Fix 1, plain: Send the same message to a Gmail or Outlook mailbox and copy the headers from there. Those services write down the results this page needs.

Fix 1, technical: Get the same message from a Gmail or Microsoft 365 mailbox; both record SPF, DKIM and DMARC results.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: These headers can't say. They hold no check results from a receiving mail system.

Sender signals, technical: No receiver's results are in these headers, so nothing here speaks for or against the author.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## untrusted Authentication-Results claims a pass

Plain headline: This message failed the sender check (DMARC). It was signed by mailer.example and the sending server isn't on the sender's list of approved servers. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=mailer.example s=m1 passed and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF).

Cause, technical: DKIM passed only for mailer.example, which is not shop.example. The server that handed the message over is not authorized by the SPF record of shop.example, as mx.receiver.example reported.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Allowed servers (SPF) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by mailer.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=mailer.example s=m1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of the service that sends this mail, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of mailer.example.

Fix 1, technical: At the sending service, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=mailer.example.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Flag 1, plain: One set of results in the headers claims the message passed, but the receiving system didn't write it, so it's ignored.

Flag 1, technical: An Authentication-Results field the receiver did not write claims dmarc=pass. It is ignored here: the sender or a hop before the receiver could have written it.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: Two signals say the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Sender signal 2, plain: One set of results in the headers claims the message passed, but the receiving system didn't write it, so it's ignored.

Sender signal 2, technical: An Authentication-Results field the receiver did not write claims dmarc=pass. It is ignored here: the sender or a hop before the receiver could have written it.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## no Received

Plain headline: This is the sender's own copy, so no mail system has checked it yet.

Technical headline: Nothing was checked because these headers have no Received fields: this is a sent or draft copy, and SPF, DKIM and DMARC are checked only by a receiving server.

Cause, plain: The checks happen when a message arrives, and this copy hasn't arrived anywhere.

Cause, technical: A receiver writes Authentication-Results when it accepts the message. This copy was not received, so it has none.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message carries a signature, but no receiving system recorded checking it.

Detail 1, technical: DKIM signatures present, not checked by any receiver here: d=shop.example (would align).

Fix 1, plain: These headers come from a sent or draft copy. Open the message in the recipient's mailbox and copy its headers from there.

Fix 1, technical: Paste the headers of the copy the recipient received. This copy did not pass through a receiving server, so nothing was checked.

Sender signals, plain: These headers can't say. They hold no check results from a receiving mail system.

Sender signals, technical: No receiver's results are in these headers, so nothing here speaks for or against the author.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## two From fields

Plain headline: This page can't check who sent the message, because the message names more than one sender.

Technical headline: DMARC cannot be judged because the message carries two From fields, so there is no single author domain to align with.

Cause, plain: The receiving system recorded a result, but the headers don't say which sender it checked.

Cause, technical: DMARC checks one author domain. mx.receiver.example still reported dmarc=pass for header.from=shop.example, but which address it judged is not in the headers.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Fix 1, plain: Don't trust this message. It names more than one sender, which is a common trick in forged mail.

Fix 1, technical: Treat the message as suspicious: with no single From domain, DMARC cannot protect the recipient.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The message names more than one sender, which is a common trick in forged mail.

Sender signal 1, technical: There is no single From domain, so DMARC protects no author domain here.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## From naming two domains

Plain headline: This page can't check who sent the message, because the sender line names addresses at more than one domain.

Technical headline: DMARC cannot be judged because the From field names addresses in two domains (shop.example and bank.example), so there is no single author domain to align with.

Cause, plain: Without one clear sender there's nothing to check.

Cause, technical: DMARC checks one author domain. Nothing is computed from any of the addresses.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Fix 1, plain: Don't trust this message. It names more than one sender, which is a common trick in forged mail.

Fix 1, technical: Treat the message as suspicious: with no single From domain, DMARC cannot protect the recipient.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The message names more than one sender, which is a common trick in forged mail.

Sender signal 1, technical: There is no single From domain, so DMARC protects no author domain here.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## no From

Plain headline: This page can't check who sent the message, because the sender's address is missing.

Technical headline: DMARC cannot be judged because there is no usable From address, so there is no single author domain to align with.

Cause, plain: Without one clear sender there's nothing to check.

Cause, technical: DMARC aligns SPF and DKIM with the author domain, and without one there is nothing to align with. Nothing is computed from any of the addresses.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Fix 1, plain: The sender's address is missing, so copy the full headers again and make sure the From line is included.

Fix 1, technical: Paste the complete header block; there is no usable From address to check against.

Sender signals, plain: These headers can't say. They hold no check results from a receiving mail system.

Sender signals, technical: No receiver's results are in these headers, so nothing here speaks for or against the author.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## display name impersonation

Plain headline: This message passed the sender check (DMARC). It was signed by notify.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=notify.example s=n1 passed and SPF passed for the Return-Path domain notify.example (RFC5321.MailFrom), and both align with the From domain notify.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For notify.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The headers don't say what notify.example asks mail providers to do with fake mail.

Policy, technical: mx.receiver.example did not quote the DMARC policy of notify.example, so the headers do not show what a failure means for this domain. The record is in DNS, which this page does not read.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed by notify.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=notify.example s=n1, which aligns with notify.example.

Detail 2, plain: The sending server is approved by notify.example, which belongs to the sender.

Detail 2, technical: SPF passed for notify.example, which aligns with notify.example.

Flag 1, plain: The name shown for the sender contains an address at bank.example, but the message comes from notify.example. Forged mail often does this.

Flag 1, technical: The display name shows an address at bank.example, while the real From domain is notify.example. That is a common impersonation layout.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The name shown for the sender contains an address at bank.example, but the message comes from notify.example. Forged mail often does this.

Sender signal 1, technical: The display name shows an address at bank.example, while the real From domain is notify.example. That is a common impersonation layout.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## Microsoft action oreject

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check failed it too.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=fail reason=000, meaning explicit authentication failed: DMARC failed and the policy is quarantine or reject.

Policy, plain: The sender's DMARC setting says to refuse fake mail. Microsoft kept the message but treated it as suspicious instead.

Policy, technical: Microsoft recorded action=oreject: the domain's policy is reject and Microsoft overrode it. Microsoft's own pages disagree on whether that means junk or quarantine, so the page does not say which. The message was not refused outright.

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: Microsoft's action=oreject shows that shop.example publishes a reject policy, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## Microsoft action quarantine

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because DKIM d=shop.example failed verification and SPF soft failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key. Microsoft's own sender check failed it too.

Cause, technical: The DKIM signature from shop.example did not verify at Microsoft 365 (body hash did not verify): something changed the signed part of the message after signing, or the key in DNS does not match. The SPF record of shop.example does not authorize the server that handed the message over and asks receivers to treat it as suspicious rather than fail it outright (softfail), as Microsoft 365 reported. Microsoft recorded compauth=fail reason=000, meaning explicit authentication failed: DMARC failed and the policy is quarantine or reject.

Policy, plain: Microsoft put the message in junk or quarantine because of the sender's DMARC setting.

Policy, technical: Microsoft recorded action=quarantine: the policy sent this message to junk or quarantine.

Delivery, plain: shop.example's DMARC setting asks mail providers to send mail that fails this way to spam. Expect that for every message with this problem, at the ones that follow it.

Delivery, technical: Microsoft's action=quarantine shows that shop.example publishes a quarantine policy, which asks receivers to treat mail that fails DMARC as suspicious (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example (body hash did not verify). Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this, and asks receivers to treat that as suspicious rather than refuse it.

Detail 2, technical: SPF soft failed for shop.example (sender IP is 198.51.100.44).

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and Microsoft 365. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at <selector>._domainkey.shop.example is the one it signs with.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: Yes. Microsoft put this message in junk or quarantine because of the sender's DMARC setting.

Spam signals, technical: Microsoft 365 recorded action=quarantine: it applied the DMARC policy of quarantine to this message, which sent it to junk or quarantine.

## Microsoft action none

Plain headline: This message failed the sender check (DMARC). It was signed by mailer.example and it came from a server that bounce.mailer.example allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at Microsoft 365 failed because DKIM d=mailer.example passed and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender. Microsoft's own sender check failed it too.

Cause, technical: The checks passed, but for mailer.example and bounce.mailer.example, domains that are not shop.example. That is what happens when the sending service's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain. Microsoft recorded compauth=fail reason=001, meaning implicit authentication failed: no authentication records, or only weak ones (SPF ~all or ?all, DMARC p=none).

Policy, plain: Microsoft took no action over the failure, so it didn't send the message to junk for this reason.

Policy, technical: Microsoft recorded action=none: it applied no DMARC action to this message.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by mailer.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of the service that sends this mail, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of mailer.example.

Fix 1, technical: At the sending service, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=mailer.example.

Fix 2, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 0xx, explicit fail

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check failed it too.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=fail reason=002, meaning the organization prohibits this sender and domain pair from sending spoofed mail.

Policy, plain: Microsoft refused the message because of the sender's DMARC setting.

Policy, technical: Microsoft recorded action=reject.

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: Microsoft's action=reject shows that shop.example publishes a reject policy, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 1xx, pass

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at Microsoft 365 passed because DKIM d=shop.example passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was. Microsoft's own sender check still passed it.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF. Microsoft recorded compauth=pass reason=100, meaning SPF or DKIM passed and aligns with the From domain.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: Microsoft recorded action=none; the message passed, so no action was needed.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## compauth 2xx, soft pass

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. With one, this message would fail.

Technical headline: DMARC did not apply because Microsoft 365 found no DMARC record for shop.example; with one, this message would fail.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message wouldn't pass if one were added. Microsoft's own sender check gave it a soft pass.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would fail, because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From). Microsoft recorded compauth=softpass reason=201, meaning the PTR of the From domain aligns with the subnet of the connecting IP's PTR.

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on four of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of four of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), DMARC setting, and From address matches. The headers do not show two of the eight.

Detail 1, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 1, technical: SPF failed for shop.example (sender IP is 198.51.100.44).

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 3, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 3, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 3xx, not checked

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. With one, this message would fail.

Technical headline: DMARC did not apply because Microsoft 365 found no DMARC record for shop.example; with one, this message would fail.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message wouldn't pass if one were added.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would fail, because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From). Microsoft recorded compauth=none reason=300, meaning not checked for composite authentication (code 300 has no entry of its own).

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on four of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of four of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), DMARC setting, and From address matches. The headers do not show two of the eight.

Detail 1, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 1, technical: SPF failed for shop.example (sender IP is 198.51.100.44).

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Fix 2, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 2, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 3, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 3, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 4xx, bypassed

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF).

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=none reason=451, meaning bypassed composite authentication (code 451 has no entry of its own).

Policy, plain: Microsoft took no action over the failure, so it didn't send the message to junk for this reason.

Policy, technical: Microsoft recorded action=none: it applied no DMARC action to this message.

Delivery, plain: Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.

Delivery, technical: This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 5xx, bounce not enforced

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check still passed it.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=pass reason=501, meaning DMARC not enforced: a valid bounce where sender and recipient had prior contact.

Policy, plain: Microsoft took no action over the failure, so it didn't send the message to junk for this reason.

Policy, technical: Microsoft recorded action=none: it applied no DMARC action to this message.

Delivery, plain: Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.

Delivery, technical: This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 6xx, implicit fail

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check failed it too.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=fail reason=601, meaning the From domain is one of the organization's accepted domains (self-to-self or intra-org spoofing).

Policy, plain: Microsoft put the message in junk or quarantine because of the sender's DMARC setting.

Policy, technical: Microsoft recorded action=quarantine: the policy sent this message to junk or quarantine.

Delivery, plain: shop.example's DMARC setting asks mail providers to send mail that fails this way to spam. Expect that for every message with this problem, at the ones that follow it.

Delivery, technical: Microsoft's action=quarantine shows that shop.example publishes a quarantine policy, which asks receivers to treat mail that fails DMARC as suspicious (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: Yes. Microsoft put this message in junk or quarantine because of the sender's DMARC setting.

Spam signals, technical: Microsoft 365 recorded action=quarantine: it applied the DMARC policy of quarantine to this message, which sent it to junk or quarantine.

## compauth 7xx, history pass

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check still passed it.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=pass reason=701, meaning DMARC not enforced because the organization has a history of legitimate mail from this infrastructure.

Policy, plain: Microsoft took no action over the failure, so it didn't send the message to junk for this reason.

Policy, technical: Microsoft recorded action=none: it applied no DMARC action to this message.

Delivery, plain: Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.

Delivery, technical: This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## compauth 8xx, not in the table

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF). Microsoft's own sender check failed it too.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=fail reason=801, a code not in its published table.

Policy, plain: Microsoft put the message in junk or quarantine because of the sender's DMARC setting.

Policy, technical: Microsoft recorded action=quarantine: the policy sent this message to junk or quarantine.

Delivery, plain: shop.example's DMARC setting asks mail providers to send mail that fails this way to spam. Expect that for every message with this problem, at the ones that follow it.

Delivery, technical: Microsoft's action=quarantine shows that shop.example publishes a quarantine policy, which asks receivers to treat mail that fails DMARC as suspicious (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: Yes. Microsoft put this message in junk or quarantine because of the sender's DMARC setting.

Spam signals, technical: Microsoft 365 recorded action=quarantine: it applied the DMARC policy of quarantine to this message, which sent it to junk or quarantine.

## compauth 9xx, complex routing

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at Microsoft 365 failed because there was no DKIM signature and SPF failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF).

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The server that handed the message over is not authorized by the SPF record of shop.example, as Microsoft 365 reported. Microsoft recorded compauth=none reason=905, meaning DMARC not enforced because of complex routing, such as mail through on-premises Exchange or another service first.

Policy, plain: Microsoft took no action over the failure, so it didn't send the message to junk for this reason.

Policy, technical: Microsoft recorded action=none: it applied no DMARC action to this message.

Delivery, plain: Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.

Delivery, technical: This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.

Bulk sender rules, plain: No. Mail sent this way falls short on three of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of three of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), and From address matches. The headers do not show two of the eight.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass by SPF for the HELO identity, null Return-Path

Plain headline: This message passed the sender check (DMARC). The sending server called itself o1.shop.example, and o1.shop.example allows it. That belongs to shop.example, the domain in the From address, or to its parent domain.

Technical headline: DMARC at mx.receiver.example passed because SPF passed for the HELO identity o1.shop.example, and it aligns with the From domain shop.example (RFC5322.From) under relaxed alignment, through the organizational domain.

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, only SPF passes and aligns. A forward or a mailing list breaks it, because SPF checks whichever server hands the message over; aligned DKIM would still pass.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Digital signature (DKIM). The headers do not show two of the eight.

Detail 1, plain: The sending server is approved by o1.shop.example, which belongs to the sender.

Detail 1, technical: SPF passed for the HELO name o1.shop.example, which aligns with shop.example in relaxed mode only.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: DMARC depends on SPF alone, and a forward breaks SPF. Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page works out where the sender's organization begins from its own short list, so the looser domain match is its best reading, not a certainty.

Limit 2, technical: The organizational domain shop.example comes from a short built in suffix list, not from DNS or the full Public Suffix List that receivers use. Relaxed alignment here rests on it.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass by DKIM known only by i=

Plain headline: This message passed the sender check (DMARC). It was signed on behalf of mail.shop.example. That belongs to shop.example, the domain in the From address, or to its parent domain.

Technical headline: DMARC at mx.receiver.example passed because DKIM i=@mail.shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From) under relaxed alignment, through the organizational domain.

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed on behalf of mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for i=@mail.shop.example s=s1, which aligns with shop.example in relaxed mode. No DKIM-Signature here shows its d=, so strict mode cannot be judged.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: The headers don't show the exact domain the signature used, only a name under it. It belongs to the sender's organization, so the usual, looser match holds.

Limit 2, technical: The DKIM result names only i=@mail.shop.example, and no DKIM-Signature here matches it, so its d= is not in the headers. RFC 6376 3.5 puts i= at or below d=, so relaxed alignment holds; strict alignment (adkim=s) cannot be judged.

Limit 3, plain: The sender could have written these check results. They say the message carries a valid digital signature (DKIM), but the headers hold no signature to back that.

Limit 3, technical: The only trusted Authentication-Results field (authserv-id mx.receiver.example) sits below the receiver's only Received stamp, where the sender could have written it. It reports dkim=pass, but the headers hold no DKIM-Signature, so nothing here backs that pass.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## fail with DKIM known only by i=

Plain headline: This message failed the sender check (DMARC) even though it was signed on behalf of mail.shop.example. The receiving system reported a failure the headers don't explain.

Technical headline: DMARC at mx.receiver.example failed even though DKIM i=@mail.shop.example s=s1 passed and aligns with the From domain shop.example.

Cause, plain: The headers don't show the exact domain the signature used. If the sender's DMARC setting demands an exact domain match, that would explain the failure.

Cause, technical: The receiver reported dmarc=fail. The DKIM result names only i=@mail.shop.example, and no DKIM-Signature here matches it, so its d= is unknown. If d= is not exactly shop.example and the record sets adkim=s, that explains the failure; the headers show neither.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed on behalf of mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for i=@mail.shop.example s=s1, which aligns with shop.example in relaxed mode. No DKIM-Signature here shows its d=, so strict mode cannot be judged.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 1, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: The headers don't show the exact domain the signature used, only a name under it. It belongs to the sender's organization, so the usual, looser match holds.

Limit 2, technical: The DKIM result names only i=@mail.shop.example, and no DKIM-Signature here matches it, so its d= is not in the headers. RFC 6376 3.5 puts i= at or below d=, so relaxed alignment holds; strict alignment (adkim=s) cannot be judged.

Limit 3, plain: The sender could have written these check results. They say the message carries a valid digital signature (DKIM), but the headers hold no signature to back that.

Limit 3, technical: The only trusted Authentication-Results field (authserv-id mx.receiver.example) sits below the receiver's only Received stamp, where the sender could have written it. It reports dkim=pass, but the headers hold no DKIM-Signature, so nothing here backs that pass.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass by an rsa-sha1 signature

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example with an outdated method (rsa-sha1) that mail systems should no longer accept. That matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed (a=rsa-sha1, which RFC 8301 3.1 says verifiers must treat as failed), and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was. But the signature uses an outdated method (rsa-sha1), so mail systems that follow current rules would fail it.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body. The signature uses rsa-sha1, which RFC 8301 3.1 has verifiers treat as failed, so receivers that follow it would fail this message.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery, plain: At mail providers that no longer accept the old method, this mail fails the sender check (DMARC). shop.example's DMARC setting then asks them to refuse it.

Delivery, technical: A verifier that follows RFC 8301 3.1 does not count this signature. Nothing else aligns with shop.example, so DMARC fails there, and the DMARC record of shop.example carries p=reject, which asks receivers to reject failing mail (RFC 9989 4.7).

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, but with an outdated method (rsa-sha1) that mail systems should no longer accept.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example, but the signature uses rsa-sha1. RFC 8301 3.1 says verifiers must not accept rsa-sha1, so a receiver that follows it would not count this pass.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail to sign with the current method (rsa-sha256). This message uses an old one (rsa-sha1) that mail systems following current rules no longer accept, so it may fail elsewhere.

Fix 1, technical: Sign with rsa-sha256 at the sending service instead of rsa-sha1 for d=shop.example. RFC 8301 3.1 has verifiers treat rsa-sha1 as failed, so this pass may not hold at other receivers.

Fix 2, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 2, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## fail with a list claim and nothing from before the list

Plain headline: This message failed the sender check (DMARC). It was signed by list.example and it came from a server that list.example allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=list.example s=l1 passed and SPF passed for the Return-Path domain list.example (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message says it came through the mailing list club.list.example. Anyone can write that, and the headers carry no record of the message before the list. The list may have broken the check, or the message may be forged to look like list mail.

Cause, technical: The message names the mailing list club.list.example and passed only for list.example. The List-Id and that pass are all the sender's to write, and no record from before the list is in the headers. So the list may have broken DMARC, or this is a forgery that borrowed a list's headers.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=list.example s=l1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by list.example, not by the sender's own domain.

Detail 2, technical: SPF passed for list.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Don't trust this message on its word. Ask for a copy sent straight to you, without the list, and check that one. If nobody at shop.example sent it, treat it as forged.

Fix 1, technical: Judge the sender by a copy delivered straight to the mailbox. Nothing from before the list shows a pass, so this failure could come from the list or from a forgery that borrowed a list's headers. If nobody at shop.example sent it, treat it as forged.

Fix 2, plain: If you run the list and it did send this: have it send under its own address (it can keep the sender's name).

Fix 2, technical: If you run club.list.example and it did carry this message: have the list rewrite the From address to its own, or ARC-seal outgoing mail so receivers that trust the seal see the result from before the list.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## fail with a hidden character in the From domain

Plain headline: This message failed the sender check (DMARC). It was signed by shop.example and it came from a server that bounce.mailer.example allows. Neither of those is sh<U+200B>op.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), but neither aligns with the From domain sh<U+200B>op.example (RFC5322.From).

Cause, plain: The sender's address only looks like shop.example. It hides a character, so no check that passed counts for it.

Cause, technical: The From domain sh<U+200B>op.example only looks like shop.example: it holds a hidden character, so nothing that passed, for shop.example or any other domain, aligns with it.

Policy, plain: sh<U+200B>op.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: sh<U+200B>op.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed, but by shop.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which does not align with sh<U+200B>op.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with sh<U+200B>op.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Treat this as a scam. The sender's address hides a character so it looks like shop.example. Report it as phishing and don't click its links or reply. If you copied the headers from a formatted view, copy the original message source and check again first.

Fix 1, technical: Treat the message as phishing: the From domain holds a hidden character, so it is not shop.example and nobody can register it. If you copied these headers from a formatted view rather than the message source, copy the source and decode it again first.

Flag 1, plain: The sender's address holds a hidden character, so it isn't shop.example even though it looks like it. No real address can be spelled that way, so this message is forged.

Flag 1, technical: The From domain sh<U+200B>op.example holds U+200B, an invisible character, so it is not shop.example. IDNA (RFC 5892) does not allow it here, so no registered domain is spelled that way.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: Two signals say the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from sh<U+200B>op.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain sh<U+200B>op.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Sender signal 2, plain: The sender's address holds a hidden character, so it isn't shop.example even though it looks like it. No real address can be spelled that way, so this message is forged.

Sender signal 2, technical: The From domain sh<U+200B>op.example holds U+200B, an invisible character, so it is not shop.example. IDNA (RFC 5892) does not allow it here, so no registered domain is spelled that way.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass for a From domain that mixes Latin and Cyrillic letters

Plain headline: This message passed the sender check (DMARC). It was signed by xn--shp-ted.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=xn--shp-ted.example s=s1 passed and SPF passed for the Return-Path domain xn--shp-ted.example (RFC5321.MailFrom), and both align with the From domain xn--shp-ted.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For xn--shp-ted.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: xn--shp-ted.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed by xn--shp-ted.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=xn--shp-ted.example s=s1, which aligns with xn--shp-ted.example.

Detail 2, plain: The sending server is approved by xn--shp-ted.example, which belongs to the sender.

Detail 2, technical: SPF passed for xn--shp-ted.example, which aligns with xn--shp-ted.example.

Fix 1, plain: Treat this as a scam. The address only looks like shop.example, and passing the checks doesn't make it shop.example. Report it as phishing and don't click its links or reply.

Fix 1, technical: Treat the message as phishing: shоp.example reads as shop.example but is a different domain, and whoever registered it controls the checks it passed. Report it to your mail provider and do not act on its links or requests.

Flag 1, plain: The sender's address mixes Latin and Cyrillic letters made to look like shop.example. It's a different address that anyone can buy, so passing the sender check (DMARC) says nothing about shop.example.

Flag 1, technical: The From domain xn--shp-ted.example, shown as shоp.example, mixes Latin and Cyrillic letters that read as shop.example. It is a separate domain anyone can register (an IDN homograph), so its SPF, DKIM, and DMARC results speak for it, not for shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The sender's address mixes Latin and Cyrillic letters made to look like shop.example. It's a different address that anyone can buy, so passing the sender check (DMARC) says nothing about shop.example.

Sender signal 1, technical: The From domain xn--shp-ted.example, shown as shоp.example, mixes Latin and Cyrillic letters that read as shop.example. It is a separate domain anyone can register (an IDN homograph), so its SPF, DKIM, and DMARC results speak for it, not for shop.example.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass for a From domain in Cyrillic letters that read as Latin

Plain headline: This message passed the sender check (DMARC). It was signed by xn--80ak6aa92e.com, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=xn--80ak6aa92e.com s=s1 passed and SPF passed for the Return-Path domain xn--80ak6aa92e.com (RFC5321.MailFrom), and both align with the From domain xn--80ak6aa92e.com (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For xn--80ak6aa92e.com, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: xn--80ak6aa92e.com publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed by xn--80ak6aa92e.com, which belongs to the sender.

Detail 1, technical: DKIM passed for d=xn--80ak6aa92e.com s=s1, which aligns with xn--80ak6aa92e.com.

Detail 2, plain: The sending server is approved by xn--80ak6aa92e.com, which belongs to the sender.

Detail 2, technical: SPF passed for xn--80ak6aa92e.com, which aligns with xn--80ak6aa92e.com.

Fix 1, plain: Treat this as a scam. The address only looks like apple.com, and passing the checks doesn't make it apple.com. Report it as phishing and don't click its links or reply.

Fix 1, technical: Treat the message as phishing: аррӏе.com reads as apple.com but is a different domain, and whoever registered it controls the checks it passed. Report it to your mail provider and do not act on its links or requests.

Flag 1, plain: The sender's address is written in Cyrillic letters made to look like apple.com. It's a different address that anyone can buy, so passing the sender check (DMARC) says nothing about apple.com.

Flag 1, technical: The From domain xn--80ak6aa92e.com, shown as аррӏе.com, is written in Cyrillic letters that read as apple.com. It is a separate domain anyone can register (an IDN homograph), so its SPF, DKIM, and DMARC results speak for it, not for apple.com.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The sender's address is written in Cyrillic letters made to look like apple.com. It's a different address that anyone can buy, so passing the sender check (DMARC) says nothing about apple.com.

Sender signal 1, technical: The From domain xn--80ak6aa92e.com, shown as аррӏе.com, is written in Cyrillic letters that read as apple.com. It is a separate domain anyone can register (an IDN homograph), so its SPF, DKIM, and DMARC results speak for it, not for apple.com.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass for a From domain that mixes alphabets with no Latin twin

Plain headline: This message passed the sender check (DMARC). It came from a server allowed by xn--shpp-14d.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because SPF passed for the Return-Path domain xn--shpp-14d.example (RFC5321.MailFrom), and it aligns with the From domain xn--shpp-14d.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For xn--shpp-14d.example, only SPF passes and aligns. A forward or a mailing list breaks it, because SPF checks whichever server hands the message over; aligned DKIM would still pass.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: xn--shpp-14d.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Digital signature (DKIM). The headers do not show two of the eight.

Detail 1, plain: The sending server is approved by xn--shpp-14d.example, which belongs to the sender.

Detail 1, technical: SPF passed for xn--shpp-14d.example, which aligns with xn--shpp-14d.example.

Fix 1, plain: Turn on email signing (DKIM) for xn--shpp-14d.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: DMARC depends on SPF alone, and a forward breaks SPF. Turn on DKIM signing for xn--shpp-14d.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Flag 1, plain: The sender's address mixes Latin and Cyrillic letters. Scam addresses do this to look like a real company's.

Flag 1, technical: The From domain xn--shpp-14d.example, shown as shжpp.example, mixes Latin and Cyrillic letters in one label, which the Highly Restrictive profile of UTS 39 does not allow. Look-alike domains are built this way.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The sender's address mixes Latin and Cyrillic letters. Scam addresses do this to look like a real company's.

Sender signal 1, technical: The From domain xn--shpp-14d.example, shown as shжpp.example, mixes Latin and Cyrillic letters in one label, which the Highly Restrictive profile of UTS 39 does not allow. Look-alike domains are built this way.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## pass after a three hour wait on the way in

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Delay, plain: The message waited three hours 12 minutes at o1.sender.example before mx.receiver.example took it. Either the first server was slow to pass it on, or the second turned it away for a while and it was sent again. The delivery stamps don't say which.

Delay, technical: Hop 2 waited 3h 12m: o1.sender.example is stamped 2026-10-23T06:02:00Z and mx.receiver.example 2026-10-23T09:14:00Z. Either the earlier server queued the message or the later one deferred it (greylisting or throttling) until a retry; the Received fields do not say which. The earlier stamp was written on the sender's side.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## pass with DKIM2 fields beside DKIM

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: The message also carries a newer kind of digital signature, DKIM2, which is still a draft standard. This page doesn't check it yet, so nothing above depends on it.

Limit 2, technical: The message carries one DKIM2-Signature field and one Message-Instance field (d=shop.example) from DKIM2, an IETF draft (draft-ietf-dkim-dkim2-spec). This page does not verify DKIM2 yet, so nothing above rests on it. mx.receiver.example recorded dkim2=pass.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## signals: pass with a forged display name and a reply address elsewhere

Plain headline: This message passed the sender check (DMARC). It was signed by notify.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=notify.example s=n1 passed and SPF passed for the Return-Path domain notify.example (RFC5321.MailFrom), and both align with the From domain notify.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For notify.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The headers don't say what notify.example asks mail providers to do with fake mail.

Policy, technical: mx.receiver.example did not quote the DMARC policy of notify.example, so the headers do not show what a failure means for this domain. The record is in DNS, which this page does not read.

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message was signed by notify.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=notify.example s=n1, which aligns with notify.example.

Detail 2, plain: The sending server is approved by notify.example, which belongs to the sender.

Detail 2, technical: SPF passed for notify.example, which aligns with notify.example.

Flag 1, plain: The name shown for the sender contains an address at bank.example, but the message comes from notify.example. Forged mail often does this.

Flag 1, technical: The display name shows an address at bank.example, while the real From domain is notify.example. That is a common impersonation layout.

Flag 2, plain: Replies go to a different company than the one in the From address. Check that you expected that.

Flag 2, technical: Replies go to other.example, a different organization from notify.example. Normal for some platforms and help desks; a phishing sign when unexpected.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: Two signals say the author may not be who the From line shows.

Sender signal 1, plain: The name shown for the sender contains an address at bank.example, but the message comes from notify.example. Forged mail often does this.

Sender signal 1, technical: The display name shows an address at bank.example, while the real From domain is notify.example. That is a common impersonation layout.

Sender signal 2, plain: Replies go to a different company than the one in the From address. Check that you expected that.

Sender signal 2, technical: Replies go to other.example, a different organization from notify.example. Normal for some platforms and help desks; a phishing sign when unexpected.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## signals: pass that Microsoft rated as spam

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at Microsoft 365 passed because DKIM d=shop.example passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was. Microsoft's own sender check still passed it.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF. Microsoft recorded compauth=pass reason=100, meaning SPF or DKIM passed and aligns with the From domain.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: Microsoft recorded action=none; the message passed, so no action was needed.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Detail 3, plain: Microsoft 365: Filed as spam.

Detail 3, technical: Microsoft 365, CAT SPM: Threat category: Spam.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: Yes. The receiving system's filter rated it as spam or as a risk.

Spam signals, technical: Microsoft 365 recorded three results against this message.

Spam signal 1, plain: Microsoft 365: Filed as spam.

Spam signal 1, technical: Microsoft 365, CAT SPM: Threat category: Spam.

Spam signal 2, plain: Microsoft 365: Microsoft's spam filter decided this is spam.

Spam signal 2, technical: Microsoft 365, SFV SPM: Spam filtering marked it as spam.

Spam signal 3, in Technical details only, plain: Microsoft 365: Rated as spam.

Spam signal 3, in Technical details only, technical: Microsoft 365, SCL 5: Spam confidence level 5: spam.

## signals: pass with a filter result and nothing against it

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at Microsoft 365 passed because DKIM d=shop.example passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was. Microsoft's own sender check still passed it.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF. Microsoft recorded compauth=pass reason=100, meaning SPF or DKIM passed and aligns with the From domain.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: Microsoft recorded action=none; the message passed, so no action was needed.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Detail 3, plain: Microsoft 365: No threat was detected.

Detail 3, technical: Microsoft 365, CAT NONE: Threat category: No threat policy applied.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: No. The receiving system's filter recorded nothing against it.

Spam signals, technical: Microsoft 365 recorded no spam, bulk or phishing result against this message.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## signals: fail the receiver quarantined under the DMARC setting

Plain headline: This message failed the sender check (DMARC). It was signed by mailer.example and it came from a server that bounce.mailer.example allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=mailer.example s=m1 passed and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for mailer.example and bounce.mailer.example, domains that are not shop.example. That is what happens when the sending service's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to send fake mail to spam. The recipient's email provider sent this message to spam.

Policy, technical: shop.example publishes p=quarantine, which asks for failing mail to go to spam, and mx.receiver.example sent this message to spam (dis=QUARANTINE).

Delivery, plain: shop.example's DMARC setting asks mail providers to send mail that fails this way to spam. Expect that for every message with this problem, at the ones that follow it.

Delivery, technical: The DMARC record of shop.example carries p=quarantine, which asks receivers to treat mail that fails DMARC as suspicious (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request.

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by mailer.example, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=mailer.example s=m1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of the service that sends this mail, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of mailer.example.

Fix 1, technical: At the sending service, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=mailer.example.

Fix 2, plain: Once the signature is fixed, you can also give the service that sends this mail a custom return address on shop.example. Services call it a custom return path or sending domain. It's optional.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at the sending service so SPF aligns too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: Yes. The recipient's email provider put this message in spam because of the sender's DMARC setting.

Spam signals, technical: mx.receiver.example recorded dis=QUARANTINE: it applied the DMARC policy of quarantine to this message, which sent it to spam.

## signature check: no key found

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature). SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail for the DKIM setting for shop.example. It has a name and a value.

Fix 1, technical: Get the DKIM key record for selector s1 from the sending service.

Fix 2, plain: Ask whoever manages the DNS for shop.example to add it at the company that hosts the DNS.

Fix 2, technical: Publish it as a TXT record, or as the CNAME the service gives, at s1._domainkey.shop.example.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Signature check, today, technical: The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature).

Signature check, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, with the setting from the service that sends this mail.

Signature check, who fixes it, technical: Whoever manages the DNS for shop.example publishes the record, and the sending service supplies it.

Signature check step 1, plain: Ask the service that sends this mail for the DKIM setting for shop.example. It has a name and a value.

Signature check step 1, technical: Get the DKIM key record for selector s1 from the sending service.

Signature check step 2, plain: Ask whoever manages the DNS for shop.example to add it at the company that hosts the DNS.

Signature check step 2, technical: Publish it as a TXT record, or as the CNAME the service gives, at s1._domainkey.shop.example.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: no key at the end of a CNAME

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. The name is a CNAME to s1.dkim.mailer.example. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature). SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. The name is a CNAME to s1.dkim.mailer.example. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail for the DKIM setting for shop.example. It has a name and a value.

Fix 1, technical: Get the DKIM key record for selector s1 from the sending service.

Fix 2, plain: Ask whoever manages the DNS for shop.example to add it at the company that hosts the DNS.

Fix 2, technical: s1._domainkey.shop.example is a CNAME to s1.dkim.mailer.example, which has no TXT record. The key belongs at that target, usually in the sending service's own zone.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature from shop.example points to a published key (DKIM key) that isn't there for shop.example. Nobody can check the signature without it, so mail signed this way fails. Ask the service that sends this mail for the DNS setting to add.

Signature check, today, technical: The TXT query for s1._domainkey.shop.example returned NXDOMAIN, so no DKIM key record exists there. The name is a CNAME to s1.dkim.mailer.example. RFC 6376 6.1.2 has a verifier return PERMFAIL (no key for signature).

Signature check, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, with the setting from the service that sends this mail.

Signature check, who fixes it, technical: Whoever manages the DNS for shop.example publishes the record, and the sending service supplies it.

Signature check step 1, plain: Ask the service that sends this mail for the DKIM setting for shop.example. It has a name and a value.

Signature check step 1, technical: Get the DKIM key record for selector s1 from the sending service.

Signature check step 2, plain: Ask whoever manages the DNS for shop.example to add it at the company that hosts the DNS.

Signature check step 2, technical: s1._domainkey.shop.example is a CNAME to s1.dkim.mailer.example, which has no TXT record. The key belongs at that target, usually in the sending service's own zone.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: key revoked

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The key for this signature from shop.example was switched off on purpose (revoked). Mail signed with it fails. Ask the service that sends this mail to sign with its current key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The key record at s1._domainkey.shop.example has an empty p=, which RFC 6376 3.6.1 defines as a revoked key. A verifier returns PERMFAIL (key revoked). SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The key for this signature from shop.example was switched off on purpose (revoked). Mail signed with it fails. Ask the service that sends this mail to sign with its current key.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The key record at s1._domainkey.shop.example has an empty p=, which RFC 6376 3.6.1 defines as a revoked key. A verifier returns PERMFAIL (key revoked).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail which key it signs mail from shop.example with now.

Fix 1, technical: An empty p= at s1._domainkey.shop.example is deliberate. Find which selector the sending service signs shop.example with now.

Fix 2, plain: If it gives you a new DNS setting, ask whoever manages the DNS for shop.example to add it.

Fix 2, technical: Publish the record for the current selector if it is not in DNS yet.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The key for this signature from shop.example was switched off on purpose (revoked). Mail signed with it fails. Ask the service that sends this mail to sign with its current key.

Signature check, today, technical: The key record at s1._domainkey.shop.example has an empty p=, which RFC 6376 3.6.1 defines as a revoked key. A verifier returns PERMFAIL (key revoked).

Signature check, who fixes it, plain: The service that sends this mail fixes this, in its signing settings.

Signature check, who fixes it, technical: The sending service chooses the key it signs with.

Signature check step 1, plain: Ask the service that sends this mail which key it signs mail from shop.example with now.

Signature check step 1, technical: An empty p= at s1._domainkey.shop.example is deliberate. Find which selector the sending service signs shop.example with now.

Signature check step 2, plain: If it gives you a new DNS setting, ask whoever manages the DNS for shop.example to add it.

Signature check step 2, technical: Publish the record for the current selector if it is not in DNS yet.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: key written wrong

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The published key (DKIM key) for shop.example is there but written wrong, so the signature can't be checked. Copy it again from the settings of the service that sends this mail.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The TXT record at s1._domainkey.shop.example is not a usable DKIM key record: p= is not base64. RFC 6376 6.1.2 has verifiers ignore malformed key records. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The published key (DKIM key) for shop.example is there but written wrong, so the signature can't be checked. Copy it again from the settings of the service that sends this mail.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The TXT record at s1._domainkey.shop.example is not a usable DKIM key record: p= is not base64. RFC 6376 6.1.2 has verifiers ignore malformed key records.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Open the settings of the service that sends this mail and copy the DKIM value for shop.example again, all of it.

Fix 1, technical: Copy the key record for selector s1 from the sending service again, whole.

Fix 2, plain: Ask whoever manages the DNS for shop.example to replace the value, with no extra spaces, quotation marks, or line breaks.

Fix 2, technical: Replace the TXT value at s1._domainkey.shop.example. Common faults are a truncated p=, a pasted line break, stray quotation marks, and two records at one name.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The published key (DKIM key) for shop.example is there but written wrong, so the signature can't be checked. Copy it again from the settings of the service that sends this mail.

Signature check, today, technical: The TXT record at s1._domainkey.shop.example is not a usable DKIM key record: p= is not base64. RFC 6376 6.1.2 has verifiers ignore malformed key records.

Signature check, who fixes it, plain: Whoever manages the DNS for shop.example fixes this.

Signature check, who fixes it, technical: Whoever manages the DNS for shop.example repairs the record.

Signature check step 1, plain: Open the settings of the service that sends this mail and copy the DKIM value for shop.example again, all of it.

Signature check step 1, technical: Copy the key record for selector s1 from the sending service again, whole.

Signature check step 2, plain: Ask whoever manages the DNS for shop.example to replace the value, with no extra spaces, quotation marks, or line breaks.

Signature check step 2, technical: Replace the TXT value at s1._domainkey.shop.example. Common faults are a truncated p=, a pasted line break, stray quotation marks, and two records at one name.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: key too short

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The published key (DKIM key) for shop.example is too short for mail systems to trust. Ask the service that sends this mail for a longer one.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The RSA key at s1._domainkey.shop.example is 512 bits. RFC 8301 3.2 says verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The published key (DKIM key) for shop.example is too short for mail systems to trust. Ask the service that sends this mail for a longer one.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The RSA key at s1._domainkey.shop.example is 512 bits. RFC 8301 3.2 says verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail to make a new, longer key for shop.example.

Fix 1, technical: Generate a 2048-bit RSA key at the sending service under a new selector. RFC 8301 3.2 says signers SHOULD use at least 2048 bits.

Fix 2, plain: Ask whoever manages the DNS for shop.example to add the new DNS setting it gives you.

Fix 2, technical: Publish the new record, then retire s1._domainkey.shop.example.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The published key (DKIM key) for shop.example is too short for mail systems to trust. Ask the service that sends this mail for a longer one.

Signature check, today, technical: The RSA key at s1._domainkey.shop.example is 512 bits. RFC 8301 3.2 says verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid.

Signature check, who fixes it, plain: The service that sends this mail makes a new key, and whoever manages the DNS for shop.example adds it.

Signature check, who fixes it, technical: The sending service generates the key, and whoever manages the DNS for shop.example publishes it.

Signature check step 1, plain: Ask the service that sends this mail to make a new, longer key for shop.example.

Signature check step 1, technical: Generate a 2048-bit RSA key at the sending service under a new selector. RFC 8301 3.2 says signers SHOULD use at least 2048 bits.

Signature check step 2, plain: Ask whoever manages the DNS for shop.example to add the new DNS setting it gives you.

Signature check step 2, technical: Publish the new record, then retire s1._domainkey.shop.example.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: no answer

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: No answer

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The lookup got no answer, so this check didn't run. Try again in a minute.

Signature check, today, technical: The TXT query for s1._domainkey.shop.example over DNS over HTTPS returned no answer before the timeout. Nothing was verified, and this says nothing about the key.

## signature check: checks out

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Checks out

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature from shop.example matches the key published today. The message wasn't changed after it was signed.

Signature check, today, technical: DKIM d=shop.example s=s1 verifies: the rsa-sha256 signature over the header hash (c=relaxed/relaxed, 5 of the 5 names in h= present) checks against the 2048-bit RSA key at s1._domainkey.shop.example. The body hash matches bh=.

## signature check: checks out, key shorter than recommended

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Checks out

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature from shop.example matches the key published today. The message wasn't changed after it was signed.

Signature check, today, technical: DKIM d=shop.example s=s1 verifies: the rsa-sha256 signature over the header hash (c=relaxed/relaxed, 5 of the 5 names in h= present) checks against the 1024-bit RSA key at s1._domainkey.shop.example. The body hash matches bh=.

Signature check note 1, plain: The key works, but it's shorter than mail systems now recommend. Ask the service that sends this mail for a longer one.

Signature check note 1, technical: The RSA key at s1._domainkey.shop.example is 1024 bits. RFC 8301 3.2 says signers SHOULD use RSA keys of at least 2048 bits.

## signature check: checks out now, failed on arrival

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Checks out today

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The recipient's email provider recorded a failure when the message arrived, but this copy checks out today. This page can't show what was different then.

Signature check, today, technical: DKIM d=shop.example s=s1 verifies: the rsa-sha256 signature over the header hash (c=relaxed/relaxed, 5 of the 5 names in h= present) checks against the 2048-bit RSA key at s1._domainkey.shop.example. The body hash matches bh=. mx.receiver.example recorded dkim=fail at delivery. The key in DNS or the message it saw may have differed, and this page does not say which.

## signature check: text changed

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The message text was changed after shop.example signed it, so the signature no longer matches. A forwarder, a mailing list, or a security filter that adds a footer or rewrites links can do that.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The rsa-sha256 signature over the header hash checks against the 2048-bit RSA key at s1._domainkey.shop.example, so the fields in h= and the key are intact. The body hash computed here, SyntheticComputedBh=, does not equal bh=. The body changed after signing (c=relaxed/relaxed, RFC 6376 3.7). SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The message text was changed after shop.example signed it, so the signature no longer matches. A forwarder, a mailing list, or a security filter that adds a footer or rewrites links can do that.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The rsa-sha256 signature over the header hash checks against the 2048-bit RSA key at s1._domainkey.shop.example, so the fields in h= and the key are intact. The body hash computed here, SyntheticComputedBh=, does not equal bh=. The body changed after signing (c=relaxed/relaxed, RFC 6376 3.7).

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail.

Fix 1, technical: Look for anything that edits the body after the sending service signs it: a gateway footer, a disclaimer, or link rewriting.

Fix 2, plain: If the message came through a forward or a mailing list, the change happened there. Your own setup isn't the problem.

Fix 2, technical: If the message passed through a forwarder or a mailing list, the change happened there and nothing at shop.example needs fixing.

Fix 3, plain: Send a message straight to a mailbox, save it as a file, and check that copy here.

Fix 3, technical: Send a message straight to a mailbox with no forward and verify that copy from its file.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The message text was changed after shop.example signed it, so the signature no longer matches. A forwarder, a mailing list, or a security filter that adds a footer or rewrites links can do that.

Signature check, today, technical: The rsa-sha256 signature over the header hash checks against the 2048-bit RSA key at s1._domainkey.shop.example, so the fields in h= and the key are intact. The body hash computed here, SyntheticComputedBh=, does not equal bh=. The body changed after signing (c=relaxed/relaxed, RFC 6376 3.7).

Signature check, who fixes it, plain: Whoever manages your mail can find what changed it.

Signature check, who fixes it, technical: Whoever runs the systems between the sending service and the mailbox.

Signature check step 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail.

Signature check step 1, technical: Look for anything that edits the body after the sending service signs it: a gateway footer, a disclaimer, or link rewriting.

Signature check step 2, plain: If the message came through a forward or a mailing list, the change happened there. Your own setup isn't the problem.

Signature check step 2, technical: If the message passed through a forwarder or a mailing list, the change happened there and nothing at shop.example needs fixing.

Signature check step 3, plain: Send a message straight to a mailbox, save it as a file, and check that copy here.

Signature check step 3, technical: Send a message straight to a mailbox with no forward and verify that copy from its file.

## signature check: text not included

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Partly checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signed details at the top of the message are intact and the key matches. The message text wasn't included, so it couldn't be checked. Drop the whole message file on the box to check it.

Signature check, today, technical: The rsa-sha256 signature over the header hash (c=relaxed/relaxed) checks against the 2048-bit RSA key at s1._domainkey.shop.example, so the fields in h= and the key are intact. No body followed the headers, so bh= was not compared.

## signature check: file too large for the text

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Partly checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signed details at the top of the message are intact and the key matches. The message file is larger than this page reads, so the message text couldn't be checked.

Signature check, today, technical: The rsa-sha256 signature over the header hash (c=relaxed/relaxed) checks against the 2048-bit RSA key at s1._domainkey.shop.example, so the fields in h= and the key are intact. The file is larger than this page reads, so bh= was not compared.

## signature check: signed detail changed

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): A signed detail, such as the subject or the From line, was changed after shop.example signed the message. Something between the sender and the mailbox edited the message.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example yields valid PKCS #1 v1.5 padding (RFC 8017 9.2) around a different SHA-256 hash. The key is the one that signed, and a field listed in h=, or the DKIM-Signature field itself, changed after signing (c=relaxed/relaxed). The body hash matches bh=. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): A signed detail, such as the subject or the From line, was changed after shop.example signed the message. Something between the sender and the mailbox edited the message.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example yields valid PKCS #1 v1.5 padding (RFC 8017 9.2) around a different SHA-256 hash. The key is the one that signed, and a field listed in h=, or the DKIM-Signature field itself, changed after signing (c=relaxed/relaxed). The body hash matches bh=.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything changes the subject or the From line after messages leave the service that sends this mail, such as a tag added to the subject.

Fix 1, technical: Look for anything that rewrites a field in h= after the sending service signs it, such as a subject tag or a From rewrite.

Fix 2, plain: If the message came through a forward or a mailing list, the change happened there. Your own setup isn't the problem.

Fix 2, technical: If the message passed through a forwarder or a mailing list, the change happened there and nothing at shop.example needs fixing.

Fix 3, plain: Send a message straight to a mailbox, save it as a file, and check that copy here.

Fix 3, technical: Send a message straight to a mailbox with no forward and verify that copy from its file.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: A signed detail, such as the subject or the From line, was changed after shop.example signed the message. Something between the sender and the mailbox edited the message.

Signature check, today, technical: The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example yields valid PKCS #1 v1.5 padding (RFC 8017 9.2) around a different SHA-256 hash. The key is the one that signed, and a field listed in h=, or the DKIM-Signature field itself, changed after signing (c=relaxed/relaxed). The body hash matches bh=.

Signature check, who fixes it, plain: Whoever manages your mail can find what changed it.

Signature check, who fixes it, technical: Whoever runs the systems between the sending service and the mailbox.

Signature check step 1, plain: Ask whoever manages your mail whether anything changes the subject or the From line after messages leave the service that sends this mail, such as a tag added to the subject.

Signature check step 1, technical: Look for anything that rewrites a field in h= after the sending service signs it, such as a subject tag or a From rewrite.

Signature check step 2, plain: If the message came through a forward or a mailing list, the change happened there. Your own setup isn't the problem.

Signature check step 2, technical: If the message passed through a forwarder or a mailing list, the change happened there and nothing at shop.example needs fixing.

Signature check step 3, plain: Send a message straight to a mailbox, save it as a file, and check that copy here.

Signature check step 3, technical: Send a message straight to a mailbox with no forward and verify that copy from its file.

## signature check: wrong key

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The published key (DKIM key) for shop.example isn't the one that signed this message. Ask the service that sends this mail for its current DNS setting and compare the two.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example does not yield PKCS #1 v1.5 padding (RFC 8017 9.2), so that key did not produce this b= value. The key in DNS is not the key that signed. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The published key (DKIM key) for shop.example isn't the one that signed this message. Ask the service that sends this mail for its current DNS setting and compare the two.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example does not yield PKCS #1 v1.5 padding (RFC 8017 9.2), so that key did not produce this b= value. The key in DNS is not the key that signed.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail for its current DKIM setting for shop.example.

Fix 1, technical: Get the key the sending service signs selector s1 with now.

Fix 2, plain: Ask whoever manages the DNS for shop.example to compare it with the DNS setting for shop.example, and to replace the value if they differ.

Fix 2, technical: Compare its p= with the record at s1._domainkey.shop.example and replace the stale one. A key rotated after this message was sent gives the same result.

Fix 3, plain: Send a new message and check that one here.

Fix 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The published key (DKIM key) for shop.example isn't the one that signed this message. Ask the service that sends this mail for its current DNS setting and compare the two.

Signature check, today, technical: The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example does not yield PKCS #1 v1.5 padding (RFC 8017 9.2), so that key did not produce this b= value. The key in DNS is not the key that signed.

Signature check, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, with the setting from the service that sends this mail.

Signature check, who fixes it, technical: Whoever manages the DNS for shop.example publishes the record, and the sending service supplies it.

Signature check step 1, plain: Ask the service that sends this mail for its current DKIM setting for shop.example.

Signature check step 1, technical: Get the key the sending service signs selector s1 with now.

Signature check step 2, plain: Ask whoever manages the DNS for shop.example to compare it with the DNS setting for shop.example, and to replace the value if they differ.

Signature check step 2, technical: Compare its p= with the record at s1._domainkey.shop.example and replace the stale one. A key rotated after this message was sent gives the same result.

Signature check step 3, plain: Send a new message and check that one here.

Signature check step 3, technical: Send a new message and verify it again. Receivers that already judged this one keep their result.

## signature check: cannot tell which (Ed25519)

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The signature from shop.example didn't check out when the message arrived. Checked today (November 13, 2026): The signature from shop.example doesn't match. For this kind of signature the page can't tell whether the message changed or the key is wrong.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example. Checked today (November 13, 2026): The ed25519-sha256 signature (RFC 8463) does not verify against the key at s1._domainkey.shop.example. An Ed25519 failure does not show whether the signed data changed or the key differs. The body hash matches bh=. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out. Checked today (November 13, 2026): The signature from shop.example doesn't match. For this kind of signature the page can't tell whether the message changed or the key is wrong.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Checked today (November 13, 2026): The ed25519-sha256 signature (RFC 8463) does not verify against the key at s1._domainkey.shop.example. An Ed25519 failure does not show whether the signed data changed or the key differs. The body hash matches bh=.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail for its current DKIM setting for shop.example, and compare it with the DNS setting.

Fix 1, technical: Compare the p= at s1._domainkey.shop.example with the key the sending service signs with.

Fix 2, plain: If they match, ask whoever manages your mail whether anything changes messages after they are sent.

Fix 2, technical: If they match, look for anything that edits the message after signing.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Cause found

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature from shop.example doesn't match. For this kind of signature the page can't tell whether the message changed or the key is wrong.

Signature check, today, technical: The ed25519-sha256 signature (RFC 8463) does not verify against the key at s1._domainkey.shop.example. An Ed25519 failure does not show whether the signed data changed or the key differs. The body hash matches bh=.

Signature check, who fixes it, plain: Start with the service that sends this mail.

Signature check, who fixes it, technical: Start with the key, then the path.

Signature check step 1, plain: Ask the service that sends this mail for its current DKIM setting for shop.example, and compare it with the DNS setting.

Signature check step 1, technical: Compare the p= at s1._domainkey.shop.example with the key the sending service signs with.

Signature check step 2, plain: If they match, ask whoever manages your mail whether anything changes messages after they are sent.

Signature check step 2, technical: If they match, look for anything that edits the message after signing.

## signature check: pasted text

Plain headline: This message failed the sender check (DMARC). The signature didn't check out and it came from a server that bounce.mailer.example allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=shop.example s=s1 failed verification and SPF passed for the Return-Path domain bounce.mailer.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The message was changed after it was signed, or the signature doesn't match the sender's published key.

Cause, technical: The DKIM signature from shop.example did not verify at mx.receiver.example: something changed the signed part of the message after signing, or the key in DNS does not match. SPF passed only for bounce.mailer.example, which is not shop.example.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The signature from shop.example didn't check out.

Detail 1, technical: DKIM failed for d=shop.example s=s1. Something changed the signed headers or body after signing, or the key in DNS does not match; the headers cannot show which.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask whoever manages your mail whether anything adds a footer, a disclaimer, or tracking links after messages leave the service that sends this mail. That's the usual cause of a broken signature.

Fix 1, technical: The signature from d=shop.example broke between signing and mx.receiver.example. Look for anything that edits mail after the sending service signs it (a gateway, footer, disclaimer, or link rewriting), and check that the key at s1._domainkey.shop.example is the one it signs with.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Could not confirm

Signature check, on arrival, plain: The recipient's email provider recorded that this signature failed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=fail for d=shop.example s=s1 at delivery.

Signature check, today, plain: Copying can change spaces, so this check couldn't confirm the signature from pasted text. Drop the message file on the box for a firm answer.

Signature check, today, technical: Verification from pasted text did not succeed, which a paste can cause by itself: copying can change the whitespace and line folds the canonicalization covers. Seen here: The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example yields valid PKCS #1 v1.5 padding (RFC 8017 9.2) around a different SHA-256 hash. The key is the one that signed, and a field listed in h=, or the DKIM-Signature field itself, changed after signing (c=relaxed/relaxed). The body hash matches bh=. Only the message file gives a firm result.

## signature check: passed on arrival, fails today

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Doesn't check out today

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: The recipient's email provider recorded that this signature passed when the message arrived, but it doesn't check out today. This page can't show what changed since then.

Signature check, today, technical: mx.receiver.example recorded dkim=pass at delivery. Seen today: The RSA public key operation with the 2048-bit RSA key at s1._domainkey.shop.example does not yield PKCS #1 v1.5 padding (RFC 8017 9.2), so that key did not produce this b= value. The key in DNS is not the key that signed. The key in DNS or this copy may differ from what the receiver saw, and this page does not say which.

## signature check: rsa-sha1 is not checked

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example with an outdated method (rsa-sha1) that mail systems should no longer accept. That matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed (a=rsa-sha1, which RFC 8301 3.1 says verifiers must treat as failed), and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was. But the signature uses an outdated method (rsa-sha1), so mail systems that follow current rules would fail it.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body. The signature uses rsa-sha1, which RFC 8301 3.1 has verifiers treat as failed, so receivers that follow it would fail this message.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery, plain: At mail providers that no longer accept the old method, this mail fails the sender check (DMARC). shop.example's DMARC setting then asks them to refuse it.

Delivery, technical: A verifier that follows RFC 8301 3.1 does not count this signature. Nothing else aligns with shop.example, so DMARC fails there, and the DMARC record of shop.example carries p=reject, which asks receivers to reject failing mail (RFC 9989 4.7).

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, but with an outdated method (rsa-sha1) that mail systems should no longer accept.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example, but the signature uses rsa-sha1. RFC 8301 3.1 says verifiers must not accept rsa-sha1, so a receiver that follows it would not count this pass.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Ask the service that sends this mail to sign with the current method (rsa-sha256). This message uses an old one (rsa-sha1) that mail systems following current rules no longer accept, so it may fail elsewhere.

Fix 1, technical: Sign with rsa-sha256 at the sending service instead of rsa-sha1 for d=shop.example. RFC 8301 3.1 has verifiers treat rsa-sha1 as failed, so this pass may not hold at other receivers.

Fix 2, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 2, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Not checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: This signature uses an outdated method (rsa-sha1), so this page doesn't check it.

Signature check, today, technical: a=rsa-sha1 is not verified here. RFC 8301 3.1 says rsa-sha1 MUST NOT be used for signing or verifying.

## signature check: unknown method

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Not checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: This signature uses a method this page doesn't know, so it wasn't checked.

Signature check, today, technical: a=rsa-sha512 is not rsa-sha256 or ed25519-sha256, so nothing was looked up or verified.

## signature check: signature incomplete

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Not checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: The signature in these headers is missing parts, so it couldn't be checked. Copy the full headers again.

Signature check, today, technical: The DKIM-Signature field lacks a usable d=, s=, h=, bh= or b=, so nothing was looked up or verified.

## signature check: browser without Ed25519

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by bounce.mailer.example, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.mailer.example, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give the service that sends this mail a custom return address on shop.example (often called a custom return path).

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at the sending service.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What the recipient's email provider recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this check.

Signature check label, plain: Not checked

Signature check, on arrival, plain: The recipient's email provider recorded that this signature passed when the message arrived.

Signature check, on arrival, technical: mx.receiver.example recorded dkim=pass for d=shop.example s=s1 at delivery.

Signature check, today, plain: This browser can't check this kind of signature. Try the current version of Chrome, Firefox, or Safari.

Signature check, today, technical: This browser's WebCrypto has no Ed25519, so the ed25519-sha256 signature (RFC 8463) was not verified. The key at s1._domainkey.shop.example was found.

## forwarding record: checks out

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: The forwarding service's record is confirmed as its own. Whether to believe what it saw before the forward is still a matter of trusting that service.

Limit 3, technical: The ARC seals verify today, so the results before the forward are what the named sealers wrote. A seal proves who wrote a record, not that the record is true.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Checks out

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: The forwarding record checks out: each service that passed the message along signed its part, and the signatures match. That shows who handled the message, not whether a mail system trusts them.

Forwarding record, today, technical: All two ARC-Seals and the ARC-Message-Signature of the newest set (i=2) verify against the keys published by list.example and forward.example (RFC 8617 5.2). That shows which sealers wrote the chain. Whether a sealer's record is believed is the receiver's choice.

## forwarding record: checks out today, failed on arrival

Plain headline: This message failed the sender check (DMARC). The signature didn't check out, it was signed by list.example, and it came from a server that forward.example allows. Nothing that checked out matches author.example, the domain in the From address.

Technical headline: DMARC at mx.google.com failed because DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain author.example (RFC5322.From).

Cause, plain: The message failed the check before it was ever forwarded, so the problem is with the sender, not the forward.

Cause, technical: The message was already failing before the forward: mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=fail (author.example). SPF now passes only for the forwarder's domain forward.example, which does not count for author.example.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: author.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of author.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The problem started before the forward. If author.example didn't send this message, it's forged, and the failed check is working as it should.

Fix 1, technical: Look at the sender, not the forward: the message failed before it was forwarded. If author.example did not send it, it is forged and the DMARC failure is correct.

Fix 2, plain: In the settings of the service that sends this mail, turn on domain authentication for author.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of list.example.

Fix 2, technical: At the sending service, set up domain authentication for author.example so the DKIM signature carries d=author.example or a subdomain of it, instead of d=list.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: The forwarding service's record is confirmed as its own. Whether to believe what it saw before the forward is still a matter of trusting that service.

Limit 3, technical: The ARC seals verify today, so the results before the forward are what the named sealers wrote. A seal proves who wrote a record, not that the record is true.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from author.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain author.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Checks out today

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record didn't check out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=fail at delivery.

Forwarding record, today, plain: The forwarding record checks out today: each service that passed the message along signed its part, and the signatures match. Gmail recorded otherwise when the message arrived. This page can't show what was different then.

Forwarding record, today, technical: All two ARC-Seals and the ARC-Message-Signature of the newest set (i=2) verify against the keys published by list.example and forward.example (RFC 8617 5.2). mx.google.com recorded arc=fail at delivery, and this page does not say what differed. That shows which sealers wrote the chain. Whether a sealer's record is believed is the receiver's choice.

## forwarding record: text not included

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Partly checked

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: The forwarding record is intact as far as it could be checked. The message text wasn't included, so that part wasn't compared. Drop the whole message file on the box to check it.

Forwarding record, today, technical: All two ARC-Seals and the ARC-Message-Signature of the newest set (i=2) verify over the header against the keys published by list.example and forward.example (RFC 8617 5.2). No body followed the headers, so bh= of the newest set was not compared. That shows which sealers wrote the chain. Whether a sealer's record is believed is the receiver's choice.

## forwarding record: a seal does not verify

Plain headline: This message failed the sender check (DMARC). The signature didn't check out, it was signed by list.example, and it came from a server that forward.example allows. Nothing that checked out matches author.example, the domain in the From address.

Technical headline: DMARC at mx.google.com failed because DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain author.example (RFC5322.From).

Cause, plain: The message failed the check before it was ever forwarded, so the problem is with the sender, not the forward.

Cause, technical: The message was already failing before the forward: mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=fail (author.example). SPF now passes only for the forwarder's domain forward.example, which does not count for author.example.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: author.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of author.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The problem started before the forward. If author.example didn't send this message, it's forged, and the failed check is working as it should.

Fix 1, technical: Look at the sender, not the forward: the message failed before it was forwarded. If author.example did not send it, it is forged and the DMARC failure is correct.

Fix 2, plain: In the settings of the service that sends this mail, turn on domain authentication for author.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of list.example.

Fix 2, technical: At the sending service, set up domain authentication for author.example so the DKIM signature carries d=author.example or a subdomain of it, instead of d=list.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from author.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain author.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Doesn't check out

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record didn't check out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=fail at delivery.

Forwarding record, today, plain: The forwarding record doesn't check out. The part signed by list.example no longer matches the message, so what it says happened before the forward can't be relied on.

Forwarding record, today, technical: ARC-Seal i=1 (d=list.example s=arc1) does not verify today. The data it covers, the ARC sets up to i=1, is not what list.example sealed. RFC 8617 5.2 fails the chain.

## forwarding record: newest message signature does not verify

Plain headline: This message failed the sender check (DMARC). The signature didn't check out, it was signed by list.example, and it came from a server that forward.example allows. Nothing that checked out matches author.example, the domain in the From address.

Technical headline: DMARC at mx.google.com failed because DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom), and nothing that passed aligns with the From domain author.example (RFC5322.From).

Cause, plain: The message failed the check before it was ever forwarded, so the problem is with the sender, not the forward.

Cause, technical: The message was already failing before the forward: mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=fail (author.example). SPF now passes only for the forwarder's domain forward.example, which does not count for author.example.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: author.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of author.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The problem started before the forward. If author.example didn't send this message, it's forged, and the failed check is working as it should.

Fix 1, technical: Look at the sender, not the forward: the message failed before it was forwarded. If author.example did not send it, it is forged and the DMARC failure is correct.

Fix 2, plain: In the settings of the service that sends this mail, turn on domain authentication for author.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of list.example.

Fix 2, technical: At the sending service, set up domain authentication for author.example so the DKIM signature carries d=author.example or a subdomain of it, instead of d=list.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from author.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain author.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Doesn't check out

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record didn't check out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=fail at delivery.

Forwarding record, today, plain: The forwarding record doesn't check out. The part signed by forward.example no longer matches the message, so what it says happened before the forward can't be relied on.

Forwarding record, today, technical: ARC-Message-Signature i=2 (d=forward.example s=arc2) does not verify today. The body hash differs from bh=, so the message is not as forward.example last saw it. RFC 8617 5.2 fails the chain.

## forwarding record: passed on arrival, fails today, older signature stale

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the message file. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Doesn't check out today

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: Gmail recorded that the forwarding record checked out when the message arrived, but it doesn't check out today. This page can't show what changed since then.

Forwarding record, today, technical: mx.google.com recorded arc=pass at delivery. Seen today: ARC-Seal i=2 (d=forward.example s=arc2) does not verify. The data it covers, the ARC sets up to i=2, is not what forward.example sealed, or the key in DNS is not the one that sealed. This copy or the key may differ from what the receiver saw, and this page does not say which.

Forwarding record note 1, plain: An earlier service's signature over the message no longer matches. That's normal once a later service changes the message, as a mailing list does.

Forwarding record note 1, technical: ARC-Message-Signature i=1 (d=list.example s=arc1) no longer verifies. RFC 8617 5.2 requires only the newest ARC-Message-Signature to validate, since a later hop may change the message.

## forwarding record: a sealer key is gone

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Key missing

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: The forwarding record can't be confirmed today. The key that list.example signed its part with is no longer published. Gmail confirmed it when the message arrived.

Forwarding record, today, technical: ARC-Seal i=1 (d=list.example s=arc1) cannot be verified today: no key in DNS at arc1._domainkey.list.example. RFC 8617 5.2 fails a chain whose seal does not validate. mx.google.com recorded arc=pass at delivery, when the key may still have been published.

## forwarding record: pasted text

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Could not confirm

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: Copying can change spaces, so this check couldn't confirm the forwarding record from pasted text. Drop the message file on the box for a firm answer.

Forwarding record, today, technical: Verification from pasted text did not succeed, which a paste can cause by itself. Seen here: ARC-Seal i=2 (d=forward.example s=arc2) does not verify. Only the message file gives a firm result.

## forwarding record: no answer

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: No answer

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: The lookup got no answer, so the forwarding record wasn't checked. Try again in a minute.

Forwarding record, today, technical: The TXT query for arc1._domainkey.list.example over DNS over HTTPS got no answer, so the chain was not verified.

## forwarding record: rsa-sha1 seal

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Not checked

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: Part of the forwarding record is signed in a way this page doesn't check, so it wasn't judged.

Forwarding record, today, technical: ARC-Seal i=1 (d=list.example s=arc1) was not verified: rsa-sha1, not checked. The chain is not judged without it.

## forwarding record: sets incomplete

Plain headline: This message failed the sender check (DMARC) because it was forwarded by list.example and forward.example. It passed before the forward, and the forward broke it.

Technical headline: DMARC at mx.google.com failed because the message was forwarded by list.example and forward.example: before the forward, mx.list.example recorded spf=pass (sam@author.example), dkim=pass (author.example), and dmarc=pass (author.example), and after it DKIM d=author.example s=a1 failed verification, DKIM d=list.example s=l1 passed, and SPF passed for the Return-Path domain forward.example (RFC5321.MailFrom).

Cause, plain: The sender's setup is fine. The forward re-sent the message from a server the sender's list doesn't include and changed it on the way, which broke the signature.

Cause, technical: The failure belongs to the forward, not to the sender. The message passed on arrival at mx.list.example. The forward broke SPF: it sent the message on from 198.51.100.80, so SPF now checks forward.example, which is not author.example. It also broke the DKIM signature from author.example by changing the message.

Policy, plain: author.example's DMARC setting asks providers to refuse fake mail. Gmail didn't apply it to this message.

Policy, technical: author.example publishes p=reject, which asks for failing mail to be refused, and mx.google.com did not apply it to this message (dis=NONE).

Delivery, plain: Copies that go through this forward can keep failing at mail providers that don't accept the forwarding service's record. author.example's DMARC setting asks those providers to refuse them. Mail sent straight from author.example isn't affected.

Delivery, technical: Copies that go through this forward keep failing DMARC wherever the forwarder's ARC chain is not accepted. RFC 7960 2.2 describes how forwarding breaks SPF. The DMARC record of author.example carries p=reject, which asks those receivers to reject them (RFC 9989 4.7). Mail sent straight from author.example is not affected.

Bulk sender rules: none written

Detail 1, plain: The signature from author.example didn't check out, most likely because the forward changed the message.

Detail 1, technical: DKIM failed for d=author.example s=a1. The message was forwarded, and forwarders often change it enough to break the signature.

Detail 2, plain: The message was signed, but by list.example, not by the sender's own domain.

Detail 2, technical: DKIM passed for d=list.example s=l1, which does not align with author.example. A pass on another domain does not count for DMARC.

Detail 3, plain: The sending server is approved, but by forward.example, not by the sender's own domain.

Detail 3, technical: SPF passed for forward.example for 198.51.100.80, which does not align with author.example. A pass on another domain does not count for DMARC.

Fix 1, plain: The sender did nothing wrong. If you set up this forward, ask whoever runs the receiving mailbox to trust the forwarding service (forward.example). In Microsoft 365, an administrator adds it under Trusted ARC sealers in the Defender portal.

Fix 1, technical: Nothing at the sender fixes a forward. If the forward is yours, have the final mailbox trust the forwarder's ARC seal: Gmail weighs ARC on its own; Microsoft 365 honors it only for sealers an admin adds as trusted ARC sealers in the Defender portal.

Fix 2, plain: If you didn't set up this forward, there's nothing to change. Ask for a copy sent straight to you to check the sender.

Fix 2, technical: If the forward is not yours, authentication worked as designed. Judge the sender by a copy delivered straight to the mailbox.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: Gmail doesn't record in the headers whether it put the message in spam. Only the mailbox shows that.

Limit 2, technical: Gmail writes no spam, Promotions or inbox placement decision into headers, so these headers cannot show where the message landed.

Limit 3, plain: This page can't confirm the forwarding service's own record, so what it saw before the forward is taken on its word.

Limit 3, technical: ARC seals are not verified here, so the results before the forward are the forwarder's own record; mx.google.com reported arc=pass, which means it did verify them.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed before the forward for author.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. Gmail doesn't record in the headers whether it put a message in spam.

Spam signals, technical: Gmail writes no spam, Promotions or inbox placement decision into headers.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Signature check, plain: Checked today, November 13, 2026. What Gmail recorded when the message arrived is shown separately.

Signature check, technical: Checked November 13, 2026 from the pasted text. Each key was looked up over DNS over HTTPS at cloudflare-dns.com, and each signature was verified in this browser (RFC 6376 3.7). The results mx.google.com recorded at delivery are a separate fact and are not changed by this check.

Forwarding record label, plain: Not checked

Forwarding record, on arrival, plain: Gmail recorded that the forwarding record checked out when the message arrived.

Forwarding record, on arrival, technical: mx.google.com recorded arc=pass at delivery.

Forwarding record, today, plain: The forwarding record in these headers is incomplete, so it wasn't checked.

Forwarding record, today, technical: The ARC sets in these headers are not a whole chain: a part is missing, repeated, or out of order. No seal was verified.

## record check: matches, server listed

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, SPF label, plain: Listed

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message is on the list of approved servers for shop.example today.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), 203.0.113.90 passes SPF for shop.example: it matches ip4:203.0.113.0/24 in the record at _spf.mailer.example. The evaluation used one of the 10 DNS lookups RFC 7208 4.6.4 allows.

## record check: exact match asked for, server not listed

Plain headline: This message passed the sender check (DMARC). It was signed by mail.shop.example. That belongs to shop.example, the domain in the From address, or to its parent domain.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=mail.shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From) under relaxed alignment, through the organizational domain.

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=mail.shop.example s=s1, which aligns with shop.example in relaxed mode only.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Fails today

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It asks for an exact domain match. This message was vouched for by mail.shop.example, which is close but not exact, so it fails the sender check (DMARC) under today's setting.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=s and aspf=s. DKIM d=mail.shop.example passed and shares an organizational domain with shop.example, but adkim=s requires the same name, so nothing aligns and DMARC computes to fail under the published modes.

Record check, DMARC, who fixes it, plain: Whoever manages the DNS for shop.example can loosen the setting to allow a close match, or the service that sends this mail can sign as shop.example exactly.

Record check, DMARC, who fixes it, technical: Whoever manages the DNS for shop.example sets the alignment mode, and the sending service chooses the domain it signs or bounces with. Either sign with d=shop.example itself or publish the relaxed mode.

Record check, SPF label, plain: Not listed

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message isn't on the list of approved servers for shop.example today.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), SPF for shop.example returns fail for 203.0.113.90: the first term that matches is -all. The evaluation used one of the 10 DNS lookups RFC 7208 4.6.4 allows. The record authorizes include:_spf.mailer.example and ip4:198.51.100.0/24.

Record check, SPF, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, by adding the service that sends this mail to the list, if that server should be sending mail for shop.example.

Record check, SPF, who fixes it, technical: Whoever manages the DNS for shop.example adds the term the sending service documents to the SPF record, if 203.0.113.90 is a server that should send for shop.example.

## record check: exact match asked for, and it matches exactly

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It asks for an exact domain match, and this message matches exactly.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=s and aspf=s. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

## record check: setting from the main domain

Plain headline: This message passed the sender check (DMARC). It was signed by news.shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=news.shop.example s=s1 passed and SPF passed for the Return-Path domain news.shop.example (RFC5321.MailFrom), and both align with the From domain news.shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For news.shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes sp=none for subdomains such as news.shop.example, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by news.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=news.shop.example s=s1, which aligns with news.shop.example.

Detail 2, plain: The sending server is approved by news.shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for news.shop.example for 203.0.113.90, which aligns with news.shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for news.shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as send failures to spam (quarantine) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=quarantine and sp=none for news.shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for news.shop.example is watch only (none). It comes from shop.example, the main domain. It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for news.shop.example today is at _dmarc.shop.example, its organizational domain by the tree walk (RFC 9989 4.10), and sp=none applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=news.shop.example and SPF news.shop.example.

Record check, SPF label, plain: Listed

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for news.shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for news.shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message is on the list of approved servers for news.shop.example today.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), 203.0.113.90 passes SPF for news.shop.example: it matches ip4:203.0.113.90. The evaluation used none of the 10 DNS lookups RFC 7208 4.6.4 allows.

## record check: setting changed since, test mode, pct, no reports address

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Changed

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as watch only (none) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=none and sp=none for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is send failures to spam (quarantine). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=quarantine applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, DMARC note 1, plain: The recipient's email provider read the DMARC setting as watch only (none) when the message arrived, and today it's send failures to spam (quarantine). This page can't show when it changed.

Record check, DMARC note 1, technical: mx.receiver.example quoted p=none at delivery, and p=quarantine applies today. This page does not say what changed in between.

Record check, DMARC note 2, plain: The DMARC setting is marked as a test, so mail systems may go easier on failures than it says.

Record check, DMARC note 2, technical: The record carries t=y, the test mode of RFC 9989 4.7, which asks receivers not to apply the stated policy in full.

Record check, DMARC note 3, plain: The DMARC setting uses an older option (pct) that newer mail systems ignore.

Record check, DMARC note 3, technical: The record carries pct=20. RFC 9989 removed the pct tag, so a receiver that follows it ignores the value.

Record check, DMARC note 4, plain: The DMARC setting names no address for reports, so nobody sees who sends mail as shop.example.

Record check, DMARC note 4, technical: The record has no rua=, so no receiver sends aggregate reports for shop.example.

## record check: p= written wrong

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Fix 1, plain: Your DMARC setting only watches. It doesn't stop fake mail that uses your domain. Once the DMARC reports show all your real mail passing, ask whoever manages the DNS for shop.example to change it to quarantine.

Fix 1, technical: shop.example publishes p=none, so forged mail is not stopped. Once aggregate reports show every real source passing, move to p=quarantine.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as watch only (none) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=none and sp=none for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is watch only (none). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=none applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, DMARC note 1, plain: The DMARC setting is written wrong, so mail systems treat it as watch only (none). Ask whoever manages the DNS for shop.example to correct it.

Record check, DMARC note 1, technical: The record's p= is monitor, which is not a policy. RFC 9989 4.7 has a receiver read it as p=none because rua= is present.

## record check: no setting today, one on arrival

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: No setting

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: shop.example has no DMARC setting today, so mail systems aren't told what to do with mail that fails the sender check. The recipient's email provider read one when the message arrived. This page can't show what changed.

Record check, DMARC today, technical: No DMARC record covers shop.example today. The tree walk (RFC 9989 4.10) asked two names, from _dmarc.shop.example up, and found no usable record. mx.receiver.example recorded p=reject at delivery, and this page does not say what changed.

## record check: two DMARC records

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Set up wrong

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: shop.example has more than one DMARC setting today. Mail systems ignore all of them when that happens, so shop.example isn't protected.

Record check, DMARC today, technical: _dmarc.shop.example returns more than one DMARC record. RFC 9989 4.10 has a receiver discard all of them, so no policy applies to shop.example today.

Record check, DMARC, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, by deleting the extra DMARC settings so one is left.

Record check, DMARC, who fixes it, technical: Whoever manages the DNS for shop.example removes every DMARC record at _dmarc.shop.example but one.

## record check: no answer

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: No answer

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: The lookup got no answer, so this check didn't run. Try again in a minute.

Record check, DMARC today, technical: A TXT query in the tree walk from _dmarc.shop.example got no answer over DNS over HTTPS, so the walk is incomplete and no policy is stated.

Record check, SPF label, plain: No answer

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The lookup got no answer, so this check didn't run. Try again in a minute.

Record check, SPF today, technical: A query for shop.example got no answer over DNS over HTTPS, so SPF was not evaluated.

## record check: a parent name gave no answer

Plain headline: This message passed the sender check (DMARC). It was signed by mail.shop.example. That belongs to shop.example, the domain in the From address, or to its parent domain.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=mail.shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From) under relaxed alignment, through the organizational domain.

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=mail.shop.example s=s1, which aligns with shop.example in relaxed mode only.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Limit 2, plain: This page works out where the sender's organization begins from its own short list, so the looser domain match is its best reading, not a certainty.

Limit 2, technical: The organizational domain shop.example comes from a short built in suffix list, not from DNS or the full Public Suffix List that receivers use. Relaxed alignment here rests on it.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=mail.shop.example.

Record check, DMARC note 1, plain: One lookup got no answer, so part of this result is a best reading.

Record check, DMARC note 1, technical: One query in the tree walk got no answer, so a record at that name is not ruled out.

## record check: organization begins elsewhere, so it fails today

Plain headline: This message passed the sender check (DMARC). It was signed by mail.shop.example. That belongs to shop.example, the domain in the From address, or to its parent domain.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=mail.shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From) under relaxed alignment, through the organizational domain.

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by mail.shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=mail.shop.example s=s1, which aligns with shop.example in relaxed mode only.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Fails today

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). Looked up today, the domains in this message don't belong to the same organization, so it fails the sender check (DMARC).

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. The tree walk puts shop.example under the organizational domain shop.example and DKIM d=mail.shop.example under mail.shop.example, so no passing identifier aligns and DMARC computes to fail. This page's suffix list had computed a relaxed pass.

## record check: server not listed, failed on arrival

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Not listed

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message isn't on the list of approved servers for shop.example today.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), SPF for shop.example returns fail for 203.0.113.90: the first term that matches is -all. The evaluation used one of the 10 DNS lookups RFC 7208 4.6.4 allows. The record authorizes include:_spf.mailer.example and ip4:198.51.100.0/24.

Record check, SPF, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, by adding the service that sends this mail to the list, if that server should be sending mail for shop.example.

Record check, SPF, who fixes it, technical: Whoever manages the DNS for shop.example adds the term the sending service documents to the SPF record, if 203.0.113.90 is a server that should send for shop.example.

## record check: server not listed today, softfail, listed on arrival

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, SPF label, plain: Not listed today

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message isn't on the list of approved servers for shop.example today. The list asks mail systems to treat that as suspicious instead of refusing the message. The recipient's email provider recorded that it was when the message arrived. This page can't show what changed.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), SPF for shop.example returns softfail for 203.0.113.90: the first term that matches is ~all. The evaluation used none of the 10 DNS lookups RFC 7208 4.6.4 allows. The record authorizes ip4:198.51.100.0/24. mx.receiver.example recorded spf=pass at delivery, and this page does not say what changed.

## record check: server listed today, failed on arrival

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Listed today

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The server that sent this message is on the list of approved servers for shop.example today. The recipient's email provider recorded otherwise when the message arrived. This page can't show what changed.

Record check, SPF today, technical: Evaluated today (RFC 7208 4), 203.0.113.90 passes SPF for shop.example: it matches ip4:203.0.113.0/24 in the record at _spf.mailer.example. The evaluation used one of the 10 DNS lookups RFC 7208 4.6.4 allows. mx.receiver.example recorded spf=fail at delivery, and this page does not say what changed.

## record check: no SPF record

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: No list

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: shop.example has no list of approved servers today, so this check can't pass for it.

Record check, SPF today, technical: shop.example publishes no SPF record today: no TXT record there starts with v=spf1.

Record check, SPF, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, with the setting from the service that sends this mail.

Record check, SPF, who fixes it, technical: Whoever manages the DNS for shop.example publishes the SPF record, and the sending service documents the term to add.

## record check: two SPF records

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: shop.example has more than one list of approved servers today. Mail systems treat that as an error, so the check fails. Ask whoever manages the DNS for shop.example to merge them into one.

Record check, SPF today, technical: shop.example publishes two SPF records today. RFC 7208 4.5 makes more than one a permerror.

## record check: SPF record does not parse

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example is written wrong, so mail systems can't read it. Ask whoever manages the DNS for shop.example to correct it.

Record check, SPF today, technical: The SPF record at shop.example does not parse: ipv4:203.0.113.90 is not an SPF term. RFC 7208 4.6 makes that a permerror.

## record check: SPF over 10 lookups

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example points to too many other lists. Mail systems stop after 10 lookups and treat the check as an error. Ask whoever manages the DNS for shop.example to shorten it.

Record check, SPF today, technical: Evaluating the SPF record for shop.example reaches the limit of 10 DNS lookups (RFC 7208 4.6.4) before any term matches 203.0.113.90, which is a permerror.

## record check: SPF void lookups

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example points to names that no longer exist, and mail systems treat that as an error. Ask whoever manages the DNS for shop.example to remove them.

Record check, SPF today, technical: More than two lookups in the SPF record for shop.example returned no data. RFC 7208 4.6.4 makes that a permerror.

## record check: SPF include with no record

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example points to another list, at _spf.gone.example, that doesn't exist. Mail systems treat that as an error. Ask whoever manages the DNS for shop.example to remove it or correct the name.

Record check, SPF today, technical: include:_spf.gone.example in the SPF record at shop.example names _spf.gone.example, which publishes no SPF record. RFC 7208 5.2 makes that a permerror.

## record check: SPF mx with too many servers

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Allowed servers (SPF). The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: shop.example's list of approved servers doesn't include the server that sent this.

Detail 2, technical: SPF failed for shop.example for 203.0.113.90.

Fix 1, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 1, technical: If this is your mail, add the sending service to the SPF record of shop.example so it covers 203.0.113.90. If it is not, the SPF failure is correct.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example.

Record check, SPF label, plain: Set up wrong

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server wasn't on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=fail for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example names too many mail servers at once, and mail systems treat that as an error. Ask whoever manages the DNS for shop.example to shorten it.

Record check, SPF today, technical: mx in the SPF record at shop.example names more than 10 mail exchangers. RFC 7208 4.6.4 makes that a permerror.

## record check: SPF macro not evaluated

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, SPF label, plain: Not checked

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example uses a feature this page doesn't read, so the sending server wasn't checked against it.

Record check, SPF today, technical: exists:%{i}._spf.shop.example in the SPF record at shop.example is a macro, which this page does not evaluate, so no result for 203.0.113.90 is computed.

## record check: SPF ptr not evaluated

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, SPF label, plain: Not checked

Record check, SPF on arrival, plain: The recipient's email provider recorded that the sending server was on the list of approved servers for shop.example when the message arrived.

Record check, SPF on arrival, technical: mx.receiver.example recorded spf=pass for shop.example from 203.0.113.90 at delivery.

Record check, SPF today, plain: The list of approved servers for shop.example uses a feature this page doesn't read, so the sending server wasn't checked against it.

Record check, SPF today, technical: ptr in the SPF record at shop.example is a ptr mechanism, which this page does not evaluate, so no result for 203.0.113.90 is computed.

## record check: no sending address in the headers

Plain headline: This is the sender's own copy, so no mail system has checked it yet.

Technical headline: Nothing was checked because these headers have no Received fields: this is a sent or draft copy, and SPF, DKIM and DMARC are checked only by a receiving server.

Cause, plain: The checks happen when a message arrives, and this copy hasn't arrived anywhere.

Cause, technical: A receiver writes Authentication-Results when it accepts the message. This copy was not received, so it has none.

Policy: none written

Delivery: none written

Bulk sender rules: none written

Detail 1, plain: The message carries a signature, but no receiving system recorded checking it.

Detail 1, technical: DKIM signatures present, not checked by any receiver here: d=shop.example (would align).

Fix 1, plain: These headers come from a sent or draft copy. Open the message in the recipient's mailbox and copy its headers from there.

Fix 1, technical: Paste the headers of the copy the recipient received. This copy did not pass through a receiving server, so nothing was checked.

Flag 1, plain: One set of results in the headers claims the message passed, but the receiving system didn't write it, so it's ignored.

Flag 1, technical: An Authentication-Results field the receiver did not write claims dmarc=pass. It is ignored here: the sender or a hop before the receiver could have written it.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: One set of results in the headers claims the message passed, but the receiving system didn't write it, so it's ignored.

Sender signal 1, technical: An Authentication-Results field the receiver did not write claims dmarc=pass. It is ignored here: the sender or a hop before the receiver could have written it.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results the receiver recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Found

Record check, DMARC on arrival, plain: These headers hold no record from a receiving mail system for the sender check (DMARC).

Record check, DMARC on arrival, technical: No receiver's Authentication-Results is in these headers, so no DMARC result from delivery exists.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject).

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r.

Record check, SPF label, plain: Found

Record check, SPF on arrival, plain: These headers hold no record from a receiving mail system for the list of approved servers (SPF).

Record check, SPF on arrival, technical: No receiver's SPF result is in these headers.

Record check, SPF today, plain: shop.example has a list of approved servers today. These headers don't show which server sent the message, so it wasn't checked against the list.

Record check, SPF today, technical: shop.example publishes an SPF record today. The headers show no client address, so the record was not evaluated.

## record check: brand logo set up with a certificate, server name matches

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show one of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show one of the eight.

Rule Allowed servers (SPF) label, plain: Passes

Rule Allowed servers (SPF), plain: The sending server is on the list of servers allowed to send for shop.example (SPF).

Rule Allowed servers (SPF), technical: SPF passed for shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Passes

Rule Digital signature (DKIM), plain: The message has a digital signature that checked out (DKIM), signed by shop.example.

Rule Digital signature (DKIM), technical: DKIM passed for d=shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Published

Rule DMARC setting, plain: shop.example has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example evaluated a DMARC record for shop.example (p=reject). The rule asks for p=none or stronger. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Matches

Rule From address matches, plain: The message is signed by, or sent for, shop.example, the domain in its From address.

Rule From address matches, technical: DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From). Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Not present

Rule One-click unsubscribe, plain: The headers offer no way to unsubscribe. Gmail and Yahoo require one for marketing mail and newsletters. A personal message or a receipt needs none.

Rule One-click unsubscribe, technical: There is no List-Unsubscribe field. Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto. A personal or transactional message needs none, and the headers do not say which this is.

Rule Encrypted delivery label, plain: Encrypted

Rule Encrypted delivery, plain: The message reached the recipient's email provider over an encrypted connection, which Gmail requires.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was encrypted (with ESMTPS). Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Matches

Rule Server name (reverse DNS), plain: Looked up today. The server at 203.0.113.90 is named o1.sender.example, and that name leads back to it.

Rule Server name (reverse DNS), technical: Looked up December 14, 2026: 203.0.113.90 has the PTR name o1.sender.example, and o1.sender.example resolves back to 203.0.113.90 (forward confirmed reverse DNS). Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft's page does not mention it.

Rule Message ID label, plain: Present

Rule Message ID, plain: The message carries a proper ID of its own (Message-ID), which Gmail asks for.

Rule Message ID, technical: The Message-ID has the id-left@id-right form of RFC 5322 3.6.4. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, BIMI label, plain: Set up

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: shop.example has a brand logo setting (BIMI) with a certificate for the logo. This page didn't open the logo or check the certificate.

Record check, BIMI today, technical: A BIMI record is published at default._bimi.shop.example, with the logo at https://shop.example/logo.svg and a mark certificate at https://shop.example/vmc.pem. The logo and the certificate were not fetched.

Record check, reverse DNS label, plain: Matches

Record check, reverse DNS on arrival, plain: The recipient's email provider wrote down the name o1.sender.example for the server when the message arrived.

Record check, reverse DNS on arrival, technical: mx.receiver.example's Received stamp names the client o1.sender.example for 203.0.113.90, usually the reverse name it found at delivery.

Record check, reverse DNS today, plain: The server at 203.0.113.90 is named o1.sender.example, and that name leads back to it.

Record check, reverse DNS today, technical: 203.0.113.90 has the PTR name o1.sender.example, and o1.sender.example resolves back to 203.0.113.90 (forward confirmed reverse DNS).

## record check: brand logo without a certificate, DMARC watch only, from the main domain

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Changed

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is watch only (none). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=none applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, DMARC note 1, plain: The recipient's email provider read the DMARC setting as refuse failures (reject) when the message arrived, and today it's watch only (none). This page can't show when it changed.

Record check, DMARC note 1, technical: mx.receiver.example quoted p=reject at delivery, and p=none applies today. This page does not say what changed in between.

Record check, BIMI label, plain: Set up, not in force

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: shop.example has a brand logo setting (BIMI) without a certificate. It comes from shop.example, since shop.example has none of its own. This page didn't open the logo or check the certificate.

Record check, BIMI today, technical: A BIMI record is published at default._bimi.shop.example, with the logo at https://shop.example/logo.svg and no certificate a=. Nothing is published at default._bimi.mail.shop.example, so this is the record of shop.example. The logo and the certificate were not fetched.

Record check, BIMI, who fixes it, plain: Whoever manages the DNS for shop.example can fix this, by making the DMARC setting stricter once every service that sends for shop.example passes.

Record check, BIMI, who fixes it, technical: Whoever manages the DNS for shop.example moves the DMARC record to p=quarantine or p=reject once every legitimate sender passes.

Record check, BIMI note 1, plain: A brand logo needs the sender check (DMARC) set to send failures to spam or refuse them. Today it's set to watch only, so no logo shows.

Record check, BIMI note 1, technical: BIMI asks for DMARC at p=quarantine or p=reject, and the policy today is none, so receivers show no logo.

Record check, BIMI note 2, plain: Gmail and Apple Mail show a logo only when the setting lists a certificate for it.

Record check, BIMI note 2, technical: Gmail and Apple Mail show a BIMI logo only with a mark certificate (VMC or CMC) named in a=.

## record check: no brand logo setting

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, BIMI label, plain: Not set up

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: shop.example has no brand logo setting (BIMI). It's optional. Without it, mailboxes that show logos won't show one for shop.example.

Record check, BIMI today, technical: No BIMI record is published at default._bimi.shop.example. BIMI is optional, and without it no mailbox shows a brand logo from DNS.

## record check: brand logo turned off

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, BIMI label, plain: Turned off

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: shop.example has a brand logo setting (BIMI) that says not to show a logo.

Record check, BIMI today, technical: The BIMI record at default._bimi.shop.example has empty l= and a=, which declines BIMI for the domain.

## record check: two brand logo settings

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, BIMI label, plain: Written wrong

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: shop.example has more than one brand logo setting (BIMI), so mailboxes ignore them all.

Record check, BIMI today, technical: More than one BIMI record is published at default._bimi.shop.example, which receivers treat as no record.

Record check, BIMI, who fixes it, plain: Whoever manages the DNS for shop.example fixes this, by deleting the extra settings so one is left.

Record check, BIMI, who fixes it, technical: Whoever manages the DNS for shop.example removes every BIMI record at default._bimi.shop.example but one.

## record check: brand logo lookup got no answer

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, BIMI label, plain: No answer

Record check, BIMI on arrival, plain: The headers don't show whether a logo was shown when the message arrived.

Record check, BIMI on arrival, technical: Receivers record BIMI in their own fields, if at all, and these headers are not read for it.

Record check, BIMI today, plain: The lookup got no answer, so this page can't say whether a brand logo is set up.

Record check, BIMI today, technical: The query for default._bimi.shop.example got no answer, so a BIMI record is not ruled out.

## record check: server has no name

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Server name (reverse DNS). The headers do not show one of the eight.

Rule Allowed servers (SPF) label, plain: Passes

Rule Allowed servers (SPF), plain: The sending server is on the list of servers allowed to send for shop.example (SPF).

Rule Allowed servers (SPF), technical: SPF passed for shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Passes

Rule Digital signature (DKIM), plain: The message has a digital signature that checked out (DKIM), signed by shop.example.

Rule Digital signature (DKIM), technical: DKIM passed for d=shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Published

Rule DMARC setting, plain: shop.example has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example evaluated a DMARC record for shop.example (p=reject). The rule asks for p=none or stronger. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Matches

Rule From address matches, plain: The message is signed by, or sent for, shop.example, the domain in its From address.

Rule From address matches, technical: DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From). Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Not present

Rule One-click unsubscribe, plain: The headers offer no way to unsubscribe. Gmail and Yahoo require one for marketing mail and newsletters. A personal message or a receipt needs none.

Rule One-click unsubscribe, technical: There is no List-Unsubscribe field. Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto. A personal or transactional message needs none, and the headers do not say which this is.

Rule Encrypted delivery label, plain: Encrypted

Rule Encrypted delivery, plain: The message reached the recipient's email provider over an encrypted connection, which Gmail requires.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was encrypted (with ESMTPS). Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Falls short

Rule Server name (reverse DNS), plain: Looked up today. The server at 203.0.113.90 has no name in DNS today (reverse DNS). Gmail asks every sending server to have one.

Rule Server name (reverse DNS), technical: Looked up December 14, 2026: 203.0.113.90 has no PTR record today. Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Rule Message ID label, plain: Present

Rule Message ID, plain: The message carries a proper ID of its own (Message-ID), which Gmail asks for.

Rule Message ID, technical: The Message-ID has the id-left@id-right form of RFC 5322 3.6.4. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: No name

Record check, reverse DNS on arrival, plain: The recipient's email provider wrote down the name o1.sender.example for the server when the message arrived.

Record check, reverse DNS on arrival, technical: mx.receiver.example's Received stamp names the client o1.sender.example for 203.0.113.90, usually the reverse name it found at delivery.

Record check, reverse DNS today, plain: The server at 203.0.113.90 has no name in DNS today (reverse DNS). Gmail asks every sending server to have one.

Record check, reverse DNS today, technical: 203.0.113.90 has no PTR record today. Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Record check, reverse DNS, who fixes it, plain: Whoever runs the sending server fixes this. That's usually the email service or the hosting company, not shop.example.

Record check, reverse DNS, who fixes it, technical: Whoever runs 203.0.113.90 (the sending service or the hosting company) sets the PTR record and an A or AAAA record that matches it.

## record check: server name does not lead back

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Server name (reverse DNS). The headers do not show one of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: Doesn't match

Record check, reverse DNS on arrival, plain: The recipient's email provider wrote down the name o1.sender.example for the server when the message arrived.

Record check, reverse DNS on arrival, technical: mx.receiver.example's Received stamp names the client o1.sender.example for 203.0.113.90, usually the reverse name it found at delivery.

Record check, reverse DNS today, plain: The server at 203.0.113.90 is named host-90.isp.example, but that name doesn't lead back to it. Gmail asks for a name that does.

Record check, reverse DNS today, technical: 203.0.113.90 has the PTR name host-90.isp.example, but it does not resolve back to 203.0.113.90. Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Record check, reverse DNS, who fixes it, plain: Whoever runs the sending server fixes this. That's usually the email service or the hosting company, not shop.example.

Record check, reverse DNS, who fixes it, technical: Whoever runs 203.0.113.90 (the sending service or the hosting company) sets the PTR record and an A or AAAA record that matches it.

## record check: receiver recorded iprev=pass, server has no name today

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show one of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show one of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Detail 3, plain: The recipient's email provider checked the sending server's name (reverse DNS) when the message arrived, and it led back to the server's address.

Detail 3, technical: mx.receiver.example recorded iprev=pass for 203.0.113.90 (o1.sender.example) at delivery: the client's PTR name resolved back to the connecting address (RFC 8601 2.7.3).

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: No name

Record check, reverse DNS on arrival, plain: The recipient's email provider checked the sending server's name (reverse DNS) when the message arrived, and it led back to the server's address.

Record check, reverse DNS on arrival, technical: mx.receiver.example recorded iprev=pass for 203.0.113.90 (o1.sender.example) at delivery: the client's PTR name resolved back to the connecting address (RFC 8601 2.7.3).

Record check, reverse DNS today, plain: The server at 203.0.113.90 has no name in DNS today (reverse DNS). Gmail asks every sending server to have one. The recipient's email provider recorded otherwise when the message arrived. This page can't show what changed.

Record check, reverse DNS today, technical: 203.0.113.90 has no PTR record today. Google's sender guidelines ask for valid forward and reverse DNS on every sending address. mx.receiver.example recorded iprev=pass at delivery, and this page does not say what changed.

Record check, reverse DNS, who fixes it, plain: Whoever runs the sending server fixes this. That's usually the email service or the hosting company, not shop.example.

Record check, reverse DNS, who fixes it, technical: Whoever runs 203.0.113.90 (the sending service or the hosting company) sets the PTR record and an A or AAAA record that matches it.

## record check: receiver recorded iprev=fail, server name matches today

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: Server name (reverse DNS). The headers do not show one of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Detail 3, plain: The recipient's email provider found that the sending server had no name (reverse DNS), or a name that didn't lead back to its address, when the message arrived. Gmail asks every sending server to have one that does.

Detail 3, technical: mx.receiver.example recorded iprev=fail for 203.0.113.90 at delivery: the connecting address had no PTR record, or its PTR name did not resolve back to it (RFC 8601 2.7.3). Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: Matches

Record check, reverse DNS on arrival, plain: The recipient's email provider found that the sending server had no name (reverse DNS), or a name that didn't lead back to its address, when the message arrived. Gmail asks every sending server to have one that does.

Record check, reverse DNS on arrival, technical: mx.receiver.example recorded iprev=fail for 203.0.113.90 at delivery: the connecting address had no PTR record, or its PTR name did not resolve back to it (RFC 8601 2.7.3). Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Record check, reverse DNS today, plain: The server at 203.0.113.90 is named o1.sender.example, and that name leads back to it. The recipient's email provider recorded otherwise when the message arrived. This page can't show what changed.

Record check, reverse DNS today, technical: 203.0.113.90 has the PTR name o1.sender.example, and o1.sender.example resolves back to 203.0.113.90 (forward confirmed reverse DNS). mx.receiver.example recorded iprev=fail at delivery, and this page does not say what changed.

## record check: receiver recorded iprev=temperror, server name matches today

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show one of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show one of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Detail 3, plain: The recipient's email provider couldn't check the sending server's name (reverse DNS) when the message arrived.

Detail 3, technical: mx.receiver.example recorded iprev=temperror for 203.0.113.90 at delivery: a DNS lookup failed for a reason that may not last (RFC 8601 2.7.3).

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: Matches

Record check, reverse DNS on arrival, plain: The recipient's email provider couldn't check the sending server's name (reverse DNS) when the message arrived.

Record check, reverse DNS on arrival, technical: mx.receiver.example recorded iprev=temperror for 203.0.113.90 at delivery: a DNS lookup failed for a reason that may not last (RFC 8601 2.7.3).

Record check, reverse DNS today, plain: The server at 203.0.113.90 is named o1.sender.example, and that name leads back to it.

Record check, reverse DNS today, technical: 203.0.113.90 has the PTR name o1.sender.example, and o1.sender.example resolves back to 203.0.113.90 (forward confirmed reverse DNS).

## record check: server name lookup got no answer

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

Record check, reverse DNS label, plain: No answer

Record check, reverse DNS on arrival, plain: The recipient's email provider wrote down the name o1.sender.example for the server when the message arrived.

Record check, reverse DNS on arrival, technical: mx.receiver.example's Received stamp names the client o1.sender.example for 203.0.113.90, usually the reverse name it found at delivery.

Record check, reverse DNS today, plain: The lookup got no answer, so this page can't say what the server is called.

Record check, reverse DNS today, technical: The PTR query for 203.0.113.90 got no answer.

## record check: From domain registered six days before the message arrived

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example for 203.0.113.90, which aligns with shop.example.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, plain: The sender's domain shop.example was registered six days before this message arrived. New domains are common in scams, and also in new businesses and sales campaigns. Check that you expected mail from it.

Sender signal 1, technical: RDAP gives 2026-10-17 as the registration date of shop.example, 6 days before the message arrived. Domains under 90 days old are common in phishing; age alone does not make a message malicious.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Record check, plain: Looked up today, December 14, 2026. DNS settings can change, so they may differ from what the recipient's email provider saw when the message arrived.

Record check, technical: Looked up December 14, 2026 over DNS over HTTPS at cloudflare-dns.com. These are the records as they stand today. The results mx.receiver.example recorded at delivery are a separate fact and are not changed by this lookup.

Record check, DMARC label, plain: Matches

Record check, DMARC on arrival, plain: The recipient's email provider recorded that the message passed the sender check (DMARC), and read the DMARC setting as refuse failures (reject) when it arrived.

Record check, DMARC on arrival, technical: mx.receiver.example recorded dmarc=pass with p=reject and sp=reject for shop.example at delivery.

Record check, DMARC today, plain: Today the DMARC setting for shop.example is refuse failures (reject). It allows a close domain match, and this message matches.

Record check, DMARC today, technical: The DMARC record for shop.example today is at _dmarc.shop.example, and p=reject applies, with adkim=r and aspf=r. Under those modes DMARC computes to pass through DKIM d=shop.example and SPF shop.example.

## rules: every rule is met

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show.

Bulk sender rules, technical: This message meets every rule the headers show.

Rule Allowed servers (SPF) label, plain: Passes

Rule Allowed servers (SPF), plain: The sending server is on the list of servers allowed to send for shop.example (SPF).

Rule Allowed servers (SPF), technical: SPF passed for shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Passes

Rule Digital signature (DKIM), plain: The message has a digital signature that checked out (DKIM), signed by shop.example.

Rule Digital signature (DKIM), technical: DKIM passed for d=shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Published

Rule DMARC setting, plain: shop.example has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example evaluated a DMARC record for shop.example (p=none). The rule asks for p=none or stronger. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Matches

Rule From address matches, plain: The message is signed by, or sent for, shop.example, the domain in its From address.

Rule From address matches, technical: DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From). Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Works

Rule One-click unsubscribe, plain: Recipients can unsubscribe with one click, the way Gmail and Yahoo expect.

Rule One-click unsubscribe, technical: One-click unsubscribe per RFC 8058, covered by the passing DKIM signature of d=shop.example. Gmail and Yahoo require it of bulk senders.

Rule Encrypted delivery label, plain: Encrypted

Rule Encrypted delivery, plain: The message reached the recipient's email provider over an encrypted connection, which Gmail requires.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was encrypted (with ESMTPS). Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Matches

Rule Server name (reverse DNS), plain: The recipient's email provider found a name for the sending server that leads back to it (reverse DNS).

Rule Server name (reverse DNS), technical: mx.receiver.example recorded iprev=pass for 203.0.113.90, forward confirmed reverse DNS. Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft's page does not mention it.

Rule Message ID label, plain: Present

Rule Message ID, plain: The message carries a proper ID of its own (Message-ID), which Gmail asks for.

Rule Message ID, technical: The Message-ID has the id-left@id-right form of RFC 5322 3.6.4. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Detail 3, plain: The recipient's email provider checked the sending server's name (reverse DNS) when the message arrived, and it led back to the server's address.

Detail 3, technical: mx.receiver.example recorded iprev=pass for 203.0.113.90 (o1.sender.example) at delivery: the client's PTR name resolved back to the connecting address (RFC 8601 2.7.3).

Fix 1, plain: Your DMARC setting only watches. It doesn't stop fake mail that uses your domain. Once the DMARC reports show all your real mail passing, ask whoever manages the DNS for shop.example to change it to quarantine.

Fix 1, technical: shop.example publishes p=none, so forged mail is not stopped. Once aggregate reports show every real source passing, move to p=quarantine.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## rules: one-click unsubscribe the signature does not cover

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Not fully. Mail sent this way falls short on one of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: One-click unsubscribe. The headers do not show one of the eight.

Rule Allowed servers (SPF) label, plain: Passes

Rule Allowed servers (SPF), plain: The sending server is on the list of servers allowed to send for shop.example (SPF).

Rule Allowed servers (SPF), technical: SPF passed for shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Passes

Rule Digital signature (DKIM), plain: The message has a digital signature that checked out (DKIM), signed by shop.example.

Rule Digital signature (DKIM), technical: DKIM passed for d=shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Published

Rule DMARC setting, plain: shop.example has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example evaluated a DMARC record for shop.example (p=none). The rule asks for p=none or stronger. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Matches

Rule From address matches, plain: The message is signed by, or sent for, shop.example, the domain in its From address.

Rule From address matches, technical: DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From). Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Falls short

Rule One-click unsubscribe, plain: One-click unsubscribe is turned on, but the digital signature doesn't cover it, so Gmail and Yahoo may not offer it. The sender's email service can fix that.

Rule One-click unsubscribe, technical: One-click is declared, but no DKIM-Signature has both List-Unsubscribe and List-Unsubscribe-Post in h=. RFC 8058 section 4 requires that. Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto.

Rule Encrypted delivery label, plain: Encrypted

Rule Encrypted delivery, plain: The message reached the recipient's email provider over an encrypted connection, which Gmail requires.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was encrypted (with ESMTPS). Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Not recorded

Rule Server name (reverse DNS), plain: The recipient's email provider didn't record whether the sending server has a name that leads back to it (reverse DNS). The DNS settings lookup on this page checks that.

Rule Server name (reverse DNS), technical: mx.receiver.example recorded no reverse DNS result (iprev), though its Received stamp names the client o1.sender.example. The DNS settings lookup checks it as of today. Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft's page does not mention it.

Rule Message ID label, plain: Present

Rule Message ID, plain: The message carries a proper ID of its own (Message-ID), which Gmail asks for.

Rule Message ID, technical: The Message-ID has the id-left@id-right form of RFC 5322 3.6.4. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: Your DMARC setting only watches. It doesn't stop fake mail that uses your domain. Once the DMARC reports show all your real mail passing, ask whoever manages the DNS for shop.example to change it to quarantine.

Fix 1, technical: shop.example publishes p=none, so forged mail is not stopped. Once aggregate reports show every real source passing, move to p=quarantine.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## rules: unsubscribe by email only, and no DMARC record

Plain headline: shop.example has no DMARC setting, so the sender check didn't apply. With one, this message would pass.

Technical headline: DMARC did not apply because mx.receiver.example found no DMARC record for shop.example; with one, this message would pass.

Cause, plain: Without a DMARC setting, nothing stops others from sending mail that claims to be from shop.example. This message is set up to pass once there's one.

Cause, technical: Without a DMARC record nothing ties SPF and DKIM to the From domain, so a receiver judges the message on its own signals, and anyone can put shop.example in a From address without failing a policy. With a record this message would pass, because DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From).

Policy, plain: shop.example has no DMARC setting, so it gives mail providers no instructions for fake mail. Each provider decides for itself.

Policy, technical: shop.example publishes no DMARC policy, so nothing tells receivers what to do with mail that fails. Each receiver decides on its own.

Delivery: none written

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: DMARC setting and One-click unsubscribe. The headers do not show one of the eight.

Rule Allowed servers (SPF) label, plain: Passes

Rule Allowed servers (SPF), plain: The sending server is on the list of servers allowed to send for shop.example (SPF).

Rule Allowed servers (SPF), technical: SPF passed for shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Passes

Rule Digital signature (DKIM), plain: The message has a digital signature that checked out (DKIM), signed by shop.example.

Rule Digital signature (DKIM), technical: DKIM passed for d=shop.example. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Falls short

Rule DMARC setting, plain: shop.example has no DMARC setting. Bulk senders need one, and watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example found no DMARC record for shop.example. Bulk senders must publish one, and p=none is enough. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Matches

Rule From address matches, plain: The message is signed by, or sent for, shop.example, the domain in its From address.

Rule From address matches, technical: DKIM d=shop.example s=s1 passed and SPF passed for the Return-Path domain shop.example (RFC5321.MailFrom), and both align with the From domain shop.example (RFC5322.From). Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Falls short

Rule One-click unsubscribe, plain: The message has an unsubscribe option, but not one that works with one click. Gmail requires one click for marketing mail from bulk senders.

Rule One-click unsubscribe, technical: List-Unsubscribe is present with no List-Unsubscribe-Post, so there is no one-click unsubscribe. Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto.

Rule Encrypted delivery label, plain: Encrypted

Rule Encrypted delivery, plain: The message reached the recipient's email provider over an encrypted connection, which Gmail requires.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was encrypted (with ESMTPS). Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Not recorded

Rule Server name (reverse DNS), plain: The recipient's email provider didn't record whether the sending server has a name that leads back to it (reverse DNS). The DNS settings lookup on this page checks that.

Rule Server name (reverse DNS), technical: mx.receiver.example recorded no reverse DNS result (iprev), though its Received stamp names the client o1.sender.example. The DNS settings lookup checks it as of today. Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft's page does not mention it.

Rule Message ID label, plain: Present

Rule Message ID, plain: The message carries a proper ID of its own (Message-ID), which Gmail asks for.

Rule Message ID, technical: The Message-ID has the id-left@id-right form of RFC 5322 3.6.4. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved by shop.example, which belongs to the sender.

Detail 2, technical: SPF passed for shop.example, which aligns with shop.example.

Fix 1, plain: Ask whoever manages the DNS for shop.example to add a DMARC record. Start with the setting that only sends reports, and tighten it once the reports show all your real mail passes.

Fix 1, technical: Publish a DMARC record at _dmarc.shop.example with p=none and a rua= address, read the reports, then move to p=quarantine once every real source passes.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: There's a reason to look twice.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: shop.example has no DMARC setting, so the headers can't prove the message came from shop.example.

Sender signal 1, in Technical details only, technical: shop.example publishes no DMARC record, so no receiver is told to tie SPF or DKIM to the From domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## rules: nothing passes, sent unencrypted, no server name, no message ID

Plain headline: This message failed the sender check (DMARC). It carried no signature and the sending server isn't on the sender's list of approved servers. Nothing proved it came from shop.example.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF soft failed for the Return-Path domain shop.example (RFC5321.MailFrom), so no identifier passed for the From domain shop.example (RFC5322.From).

Cause, plain: The server that sent this isn't on the sender's list of approved servers (SPF), and the list asks receivers to treat that as suspicious rather than refuse it.

Cause, technical: There is no DKIM signature, so DMARC depends on SPF alone. The SPF record of shop.example does not authorize the server that handed the message over and asks receivers to treat it as suspicious rather than fail it outright (softfail), as mx.receiver.example reported.

Policy, plain: shop.example's DMARC setting only watches and asks for no action. The recipient's email provider didn't apply it to this message.

Policy, technical: shop.example publishes p=none, which asks for no action, and mx.receiver.example did not apply it to this message (dis=NONE).

Delivery, plain: Gmail and Yahoo expect all mail to carry a valid digital signature or to come from a server the domain allows. This message did neither, and Gmail says it may refuse such mail or send it to spam.

Delivery, technical: This message passed neither SPF nor DKIM. Google and Yahoo require one of them from every sender. Google says such mail might be marked as spam or rejected with a 5.7.26 error.

Bulk sender rules, plain: No. Mail sent this way falls short on six of eight rules. The headers can't show one of the eight.

Bulk sender rules, technical: This message falls short of six of eight rules read here: Allowed servers (SPF), Digital signature (DKIM), From address matches, Encrypted delivery, Server name (reverse DNS), and Message ID. The headers do not show one of the eight.

Rule Allowed servers (SPF) label, plain: Falls short

Rule Allowed servers (SPF), plain: The sending server isn't on the list of servers allowed to send for shop.example (SPF). Bulk senders need that.

Rule Allowed servers (SPF), technical: SPF did not pass (spf=softfail for shop.example). Bulk senders need SPF to pass. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule Digital signature (DKIM) label, plain: Falls short

Rule Digital signature (DKIM), plain: The message has no digital signature (DKIM). Bulk senders need one.

Rule Digital signature (DKIM), technical: The message carries no DKIM signature. Bulk senders need DKIM to pass. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule DMARC setting label, plain: Published

Rule DMARC setting, plain: shop.example has a DMARC setting, which is what the rule asks. Watch only (p=none) is enough.

Rule DMARC setting, technical: mx.receiver.example evaluated a DMARC record for shop.example (p=none). The rule asks for p=none or stronger. Google, Yahoo, and Microsoft's Outlook.com require it of bulk senders.

Rule From address matches label, plain: Falls short

Rule From address matches, plain: Nothing that passed belongs to shop.example, the domain in the From address. Bulk senders need that match.

Rule From address matches, technical: Nothing that passed aligns with the From domain shop.example (RFC5322.From), so DMARC cannot pass. Google, Yahoo, and Microsoft require the From domain to align with the SPF or the DKIM domain.

Rule One-click unsubscribe label, plain: Not present

Rule One-click unsubscribe, plain: The headers offer no way to unsubscribe. Gmail and Yahoo require one for marketing mail and newsletters. A personal message or a receipt needs none.

Rule One-click unsubscribe, technical: There is no List-Unsubscribe field. Google requires one-click unsubscribe (RFC 8058) for marketing and subscribed messages from bulk senders. Yahoo requires a working List-Unsubscribe, recommends the RFC 8058 method, and accepts mailto. A personal or transactional message needs none, and the headers do not say which this is.

Rule Encrypted delivery label, plain: Falls short

Rule Encrypted delivery, plain: The message reached the recipient's email provider without encryption. Gmail requires an encrypted connection.

Rule Encrypted delivery, technical: The handoff to mx.receiver.example was recorded with ESMTP and no TLS version, so it was not encrypted. Google requires TLS for transmitting email. Yahoo's and Microsoft's pages do not mention it.

Rule Server name (reverse DNS) label, plain: Falls short

Rule Server name (reverse DNS), plain: The recipient's email provider found no name for the sending server that leads back to it (reverse DNS). Gmail and Yahoo require one.

Rule Server name (reverse DNS), technical: mx.receiver.example recorded iprev=fail for 203.0.113.90. Google and Yahoo require valid forward and reverse DNS records for sending addresses. Microsoft's page does not mention it.

Rule Message ID label, plain: Missing

Rule Message ID, plain: The message has no ID of its own (Message-ID). Gmail asks every message to carry one.

Rule Message ID, technical: There is no Message-ID field. Google asks for a valid Message-ID on every message, and Yahoo for RFC 5322 format. This page reads no other format rule.

Bulk sender rules, who they apply to, plain: Gmail, Yahoo, and Outlook.com set these rules for anyone who sends in bulk. Gmail and Outlook.com count bulk as 5,000 messages a day, and may refuse mail that falls short or send it to spam. Smaller senders are held to fewer of them.

Bulk sender rules, who they apply to, technical: Google and Microsoft apply these rules to domains that send 5,000 or more messages a day, and Yahoo gives no number. One message cannot show volume. Senders below that line need SPF or DKIM, and at Google also TLS, reverse DNS, and RFC 5322 format. Mail that falls short may be rejected or marked as spam.

Bulk sender rules, outside the headers, plain: The rules also cover what the headers can't show: spam complaints under 0.3%, a visible unsubscribe link in the message, and removing people within two days of their asking.

Bulk sender rules, outside the headers, technical: Outside the headers: a spam rate under 0.3% (Google and Yahoo), a clearly visible unsubscribe link in the body (Google and Yahoo), and unsubscribes honored within two days (Yahoo).

Detail 1, plain: The recipient's email provider found that the sending server had no name (reverse DNS), or a name that didn't lead back to its address, when the message arrived. Gmail asks every sending server to have one that does.

Detail 1, technical: mx.receiver.example recorded iprev=fail for 203.0.113.90 at delivery: the connecting address had no PTR record, or its PTR name did not resolve back to it (RFC 8601 2.7.3). Google's sender guidelines ask for valid forward and reverse DNS on every sending address.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of the service that sends this mail. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded.

Fix 1, technical: Turn on DKIM signing for shop.example at the sending service. Aligned DKIM lets DMARC pass, including after a forward.

Fix 2, plain: If you sent this, ask whoever manages the DNS for shop.example to add the service that sends this mail to its list of allowed servers (the SPF record). The service's setup page gives the exact entry. If you didn't send it, someone else used your domain and the check correctly failed it.

Fix 2, technical: If this is your mail, add the sending service to the SPF record of shop.example. If it is not, the SPF failure is correct.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## rules: not written for a mailbox provider's own domain, so the delivery line speaks

Plain headline: This message passed the sender check (DMARC). It was signed by gmail.com, the domain in the From address, and came from a server it allows.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=gmail.com s=g1 passed and SPF passed for the Return-Path domain gmail.com (RFC5321.MailFrom), and both align with the From domain gmail.com (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For gmail.com, both SPF and DKIM pass and align, so the message still passes after a forward that breaks SPF.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: gmail.com publishes p=none, which asks for no action. This message passed, so the policy did not come into play.

Delivery, plain: Mail sent this way meets the rules Gmail, Yahoo, and Microsoft's Outlook.com set for proving who sent a message. Those rules also cover spam complaints and unsubscribe links, which the headers don't show.

Delivery, technical: SPF and DKIM both pass, and both align with the From domain gmail.com, which publishes a DMARC record. That meets the authentication requirements for bulk senders. Google's Email sender guidelines, Yahoo's Sender Best Practices, and Microsoft's Outlook.com requirements for high volume senders all say so. Their spam rate and unsubscribe requirements are outside the headers.

Bulk sender rules: none written

Detail 1, plain: The message was signed by gmail.com, which belongs to the sender.

Detail 1, technical: DKIM passed for d=gmail.com s=g1, which aligns with gmail.com.

Detail 2, plain: The sending server is approved by gmail.com, which belongs to the sender.

Detail 2, technical: SPF passed for gmail.com, which aligns with gmail.com.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for gmail.com, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## setup names: SendGrid, where one setup covers the signature and the return address

Plain headline: This message failed the sender check (DMARC). It was signed by sendgrid.net and it came from a server that bounce.sendgrid.net allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=sendgrid.net s=smtpapi passed and SPF passed for the Return-Path domain bounce.sendgrid.net (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for sendgrid.net and bounce.sendgrid.net, domains that are not shop.example. That is what happens when SendGrid's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by sendgrid.net, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=sendgrid.net s=smtpapi, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.sendgrid.net, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.sendgrid.net, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of SendGrid, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of sendgrid.net. SendGrid calls this Domain Authentication. Look under Settings, then Sender Authentication.

Fix 1, technical: At SendGrid, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=sendgrid.net. SendGrid calls it Domain Authentication, under Settings, then Sender Authentication.

Fix 2, plain: The same setup also puts the hidden return address (Return-Path) on shop.example, so both checks match. There's no second step.

Fix 2, technical: At SendGrid, the Domain Authentication setup also sets the Return-Path (bounce) domain under shop.example, so SPF aligns from the same setup.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## setup names: Amazon SES, where the return address is its own setting

Plain headline: This message failed the sender check (DMARC). It was signed by amazonses.com and it came from a server that bounce.amazonses.com allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=amazonses.com s=ses1 passed and SPF passed for the Return-Path domain bounce.amazonses.com (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for amazonses.com and bounce.amazonses.com, domains that are not shop.example. That is what happens when Amazon SES's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by amazonses.com, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=amazonses.com s=ses1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.amazonses.com, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.amazonses.com, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of Amazon SES, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of amazonses.com. Amazon SES calls this Easy DKIM. Look under Configuration, then Identities, on the Authentication tab of the domain.

Fix 1, technical: At Amazon SES, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=amazonses.com. Amazon SES calls it Easy DKIM, under Configuration, then Identities, on the Authentication tab of the domain.

Fix 2, plain: Once the signature is fixed, you can also give Amazon SES a custom return address on shop.example. It's optional. (Amazon SES calls it custom MAIL FROM domain.)

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at Amazon SES so SPF aligns too. Amazon SES calls it custom MAIL FROM domain, on the same domain page.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## setup names: Mailjet with no signature, where support sets the return address

Plain headline: This message failed the sender check (DMARC). It carried no signature and it came from a server that bnc3.mailjet.com allows. Nothing that checked out matches shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because there was no DKIM signature and SPF passed for the Return-Path domain bnc3.mailjet.com (RFC5321.MailFrom), and nothing that passed aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for bnc3.mailjet.com, a domain that is not shop.example. That is what happens when Mailjet's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on two of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of two of eight rules read here: Digital signature (DKIM) and From address matches. The headers do not show two of the eight.

Detail 1, plain: The sending server is approved, but by bnc3.mailjet.com, not by the sender's own domain.

Detail 1, technical: SPF passed for bnc3.mailjet.com, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Turn on email signing (DKIM) for shop.example in the settings of Mailjet. It adds a digital signature with your domain to every message, and that signature still works when mail is forwarded. Mailjet calls this SPF/DKIM Authentication. Look under Account, then Domains & Sender addresses.

Fix 1, technical: Turn on DKIM signing for shop.example at Mailjet. Aligned DKIM lets DMARC pass, including after a forward. Mailjet calls it SPF/DKIM Authentication, under Account, then Domains & Sender addresses.

Fix 2, plain: Once the signature is fixed, you can also give Mailjet a custom return address on shop.example. It's optional. At Mailjet you ask their support team for it (custom Return-Path).

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at Mailjet so SPF aligns too. Mailjet calls it custom Return-Path, and its support team turns it on.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## setup names: Constant Contact pass, which offers no custom return address

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by in.constantcontact.com, not by the sender's own domain.

Detail 2, technical: SPF passed for in.constantcontact.com, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. Constant Contact always uses its own return address, and the signature is enough.

Fix 1, technical: Alignment comes from DKIM alone, which is enough. Constant Contact keeps its own domain in the Return-Path and offers no custom one.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## setup names: Postmark pass, signed by the sender, return address not yet set

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed by shop.example, which belongs to the sender.

Detail 1, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 2, plain: The sending server is approved, but by pm.mtasv.net, not by the sender's own domain.

Detail 2, technical: SPF passed for pm.mtasv.net, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, give Postmark a custom return address on shop.example. (Postmark calls it custom Return-Path.)

Fix 1, technical: Alignment comes from DKIM alone, which is enough. For SPF to align too, set a custom Return-Path domain under shop.example at Postmark. Postmark calls it custom Return-Path, on the same DNS Settings page.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## setup names: Klaviyo pass, where finishing the domain setup sets the return address

Plain headline: This message passed the sender check (DMARC). It was signed by shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example passed because DKIM d=shop.example s=s1 passed, and it aligns with the From domain shop.example (RFC5322.From).

Cause, plain: A message passes when it's signed by, or sent for, the domain in its From address, and this one was.

Cause, technical: For shop.example, the pass comes from aligned DKIM, which still passes after a forward if nothing alters the signed headers or body.

Policy, plain: The message passed, so the sender's DMARC setting didn't come into play.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused. This message passed, so the policy did not come into play.

Delivery: none written

Bulk sender rules, plain: Yes, as far as the headers show. The headers can't show two of the eight.

Bulk sender rules, technical: This message meets every rule the headers show. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by klaviyomail.com, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=klaviyomail.com s=kl, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The message was signed by shop.example, which belongs to the sender.

Detail 2, technical: DKIM passed for d=shop.example s=s1, which aligns with shop.example.

Detail 3, plain: The sending server is approved, but by send.klaviyomail.com, not by the sender's own domain.

Detail 3, technical: SPF passed for send.klaviyomail.com, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: Nothing needs fixing. If you want both checks to match, finish the branded sending domain setup at Klaviyo, which also sets the return address.

Fix 1, technical: Alignment comes from DKIM alone, which is enough. At Klaviyo, the branded sending domain setup also covers the Return-Path domain, so completing it aligns SPF too.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Yes, as far as the headers show.

Sender signals, technical: No flag fired: DMARC passed for shop.example, and the display name, Reply-To, and From domain raise nothing.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

Signals, nothing fired, plain: Nothing in the headers points to forgery or spam. That covers the headers only, because this page doesn't judge the message text, links, or attachments.

Signals, nothing fired, technical: Nothing in the headers points to forgery or spam. That is a statement about the headers only: the body, links and attachments are not examined.

## setup names: HubSpot, where the return address needs a paid extra

Plain headline: This message failed the sender check (DMARC). It was signed by hubspotemail.net and it came from a server that bounce.hubspotemail.net allows. Neither of those is shop.example, the domain in the From address.

Technical headline: DMARC at mx.receiver.example failed because DKIM d=hubspotemail.net s=hs1 passed and SPF passed for the Return-Path domain bounce.hubspotemail.net (RFC5321.MailFrom), but neither aligns with the From domain shop.example (RFC5322.From).

Cause, plain: The service sending this mail is using its own domain instead of shop.example, so the checks pass for the service but not for the sender.

Cause, technical: The checks passed, but for hubspotemail.net and bounce.hubspotemail.net, domains that are not shop.example. That is what happens when HubSpot's own domain signs and bounces the mail. DMARC counts a pass only on the From domain or, in relaxed mode, its organizational domain.

Policy, plain: shop.example's DMARC setting asks providers to refuse fake mail. The recipient's email provider refused this message.

Policy, technical: shop.example publishes p=reject, which asks for failing mail to be refused, and mx.receiver.example refused this message (dis=REJECT).

Delivery, plain: shop.example's DMARC setting asks mail providers to refuse mail that fails this way. Expect the ones that follow it to refuse every message with this problem.

Delivery, technical: The DMARC record of shop.example carries p=reject, which asks receivers to reject mail that fails DMARC (RFC 9989 4.7). Every message that fails this way falls under it. A receiver is not required to honor the request, so some copies may still arrive.

Bulk sender rules, plain: No. Mail sent this way falls short on one of eight rules. The headers can't show two of the eight.

Bulk sender rules, technical: This message falls short of one of eight rules read here: From address matches. The headers do not show two of the eight.

Detail 1, plain: The message was signed, but by hubspotemail.net, not by the sender's own domain.

Detail 1, technical: DKIM passed for d=hubspotemail.net s=hs1, which does not align with shop.example. A pass on another domain does not count for DMARC.

Detail 2, plain: The sending server is approved, but by bounce.hubspotemail.net, not by the sender's own domain.

Detail 2, technical: SPF passed for bounce.hubspotemail.net, which does not align with shop.example. A pass on another domain does not count for DMARC.

Fix 1, plain: In the settings of HubSpot, turn on domain authentication for shop.example. The service gives you a few DNS records to add, and after that your mail is signed with your own domain instead of hubspotemail.net. HubSpot calls this email sending domain. Look under Settings, then Content, then Domains & URLs, on the Email Sending tab.

Fix 1, technical: At HubSpot, set up domain authentication for shop.example so the DKIM signature carries d=shop.example or a subdomain of it, instead of d=hubspotemail.net. HubSpot calls it email sending domain, under Settings, then Content, then Domains & URLs, on the Email Sending tab.

Fix 2, plain: Once the signature is fixed, you can also give HubSpot a custom return address on shop.example. It's optional. At HubSpot that needs a dedicated IP or the transactional email add-on.

Fix 2, technical: Second, after DKIM: set a custom Return-Path (bounce) domain under shop.example at HubSpot so SPF aligns too. HubSpot allows it only with a dedicated IP or the transactional email add-on.

Limit 1, plain: This page assumes the usual, looser domain match. A domain's DMARC setting can demand an exact match, and the headers don't show that setting.

Limit 1, technical: Alignment is computed in relaxed mode, the DMARC default, with strict mode beside it. adkim and aspf are set in the DMARC record, which is not in the headers.

Sender signals, plain: Maybe not. Treat this message with care.

Sender signals, technical: One signal says the author may not be who the From line shows.

Sender signal 1, in Technical details only, plain: This message failed the sender check (DMARC), so nothing proves it came from shop.example.

Sender signal 1, in Technical details only, technical: DMARC failed for the From domain shop.example (RFC5322.From), so no aligned SPF or DKIM pass vouches for the author domain.

Spam signals, plain: These headers can't say. They carry no spam rating from the receiving system that this page can read.

Spam signals, technical: No spam filter result that this page can read was written by the receiver.

## Delivery sources

RFC 9989, DMARC, section 4.7: what p=quarantine and p=reject ask of a receiver. Section 1 says a receiver is not required to honor the request. https://www.rfc-editor.org/rfc/rfc9989

RFC 7960, sections 2.2 and 3.2.3: forwarding breaks SPF, and a mailing list that modifies a message breaks its DKIM signature. https://www.rfc-editor.org/rfc/rfc7960

RFC 8301, section 3.1: rsa-sha1 signatures are not accepted. https://www.rfc-editor.org/rfc/rfc8301

Google, Email sender guidelines: all senders need SPF or DKIM. Senders of 5,000 or more messages a day to Gmail accounts need SPF and DKIM, a DMARC record (p=none is enough), and a From domain aligned with the SPF or DKIM domain. Mail that falls short might be marked as spam or rejected with a 5.7.26 error. Every sender also needs valid forward and reverse DNS records, TLS for transmitting email, RFC 5322 format with a valid Message-ID, and a spam rate under 0.3%. Bulk senders need one-click unsubscribe (RFC 8058) on marketing and subscribed messages and a visible unsubscribe link in the body. https://support.google.com/a/answer/81126

Yahoo, Sender Best Practices: all senders need SPF or DKIM. Bulk senders need both, a DMARC record of at least p=none that passes, and an aligned From domain. Every sender also needs valid forward and reverse DNS records, RFC 5321 and 5322 compliance, and a spam rate under 0.3%. Bulk senders need a working List-Unsubscribe that supports one-click for marketing and subscribed messages (the RFC 8058 method is highly recommended and mailto is acceptable), a visible unsubscribe link in the body, and unsubscribes honored within two days. The page does not mention TLS. Yahoo gives no number for bulk. https://senders.yahooinc.com/best-practices/

Microsoft, Outlook's New Requirements for High Volume Senders (April 2025): domains sending more than 5,000 messages a day to outlook.com, hotmail.com, and live.com need SPF and DKIM to pass and a DMARC record of at least p=none aligned with one of them. The post says both junk and rejection (550 5.7.515), so the lines say either. It does not mention TLS, reverse DNS, or one-click unsubscribe, and lists working unsubscribe links as a recommendation. https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730

## Setup names by sending service

Read from each service's own documentation on 2026-12-20. A service not listed gets the generic fix.

SendGrid: Domain Authentication, under Settings, then Sender Authentication. Return path: set by the same setup. https://www.twilio.com/docs/sendgrid/ui/account-and-settings/how-to-set-up-domain-authentication

Amazon SES: Easy DKIM, under Configuration, then Identities, on the Authentication tab of the domain. Return path: custom MAIL FROM domain, on the same domain page. https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dkim-easy.html and https://docs.aws.amazon.com/ses/latest/dg/mail-from.html

Mailchimp: Email domain authentication, under Account & billing, on the Domains tab. Return path: not stated. https://mailchimp.com/help/set-up-email-domain-authentication/

Mandrill: DKIM settings, under Settings, then Domains. Return path: Tracking & Return Path Domains. https://mailchimp.com/developer/transactional/docs/authentication-delivery/

HubSpot: email sending domain, under Settings, then Content, then Domains & URLs, on the Email Sending tab. Return path: only with a dedicated IP or the transactional email add-on. https://knowledge.hubspot.com/domains-and-urls/connect-your-email-sending-domain and https://knowledge.hubspot.com/marketing-email/understand-email-sending-in-hubspot

Klaviyo: branded sending domain, under Settings, then Domains. Return path: set by the same setup. https://help.klaviyo.com/hc/en-us/articles/115000357752

Constant Contact: self-authentication, under Settings, on the Advanced settings tab. Return path: no custom one offered. https://knowledgebase.constantcontact.com/articles/KnowledgeBase/5865-overview-of-what-is-involved-in-the-authentication-process

Marketo: Custom DKIM Signature, under Admin, then Email, on the SPF/DKIM tab. Return path: Branded Return Path, turned on by support. https://experienceleague.adobe.com/en/docs/marketo/using/product-docs/email-marketing/deliverability/set-up-a-custom-dkim-signature and https://experienceleague.adobe.com/en/docs/experience-cloud-kcs/kbarticles/ka-29420

Postmark: DKIM, under Sender Signatures, under DNS Settings for the domain. Return path: custom Return-Path, on the same DNS Settings page. https://postmarkapp.com/support/article/setting-up-dkim-for-your-domain and https://postmarkapp.com/support/article/910-how-do-i-add-a-custom-return-path

Mailjet: SPF/DKIM Authentication, under Account, then Domains & Sender addresses. Return path: custom Return-Path, turned on by support. https://documentation.mailjet.com/hc/en-us/articles/360049641733 and https://documentation.mailjet.com/hc/en-us/articles/360047253194

Campaign Monitor: Sending domains, under Account settings. Return path: not stated. https://help.campaignmonitor.com/s/article/manage-your-own-authentication

Customer.io: Domain authentication, under Settings, then Workspace Settings, then Email. Return path: set by the same setup. https://docs.customer.io/journeys/authentication/

Zendesk: Custom domain for DKIM, under Admin Center, then Channels, then Talk and email, then Email. Return path: not stated. https://support.zendesk.com/hc/en-us/articles/4408822303386-Digitally-signing-your-email-with-DKIM

Intercom: Authenticate your domain, under Settings, then Channels, then Email, then Domains & addresses. Return path: set by the same setup. https://www.intercom.com/help/en/articles/9744849-connect-your-email-support-channel

Microsoft 365: Sign messages for this domain with DKIM signatures, under the Defender portal, under Email authentication settings, on the DKIM tab. Return path: not stated. https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure

Google Workspace: Authenticate email, under the Google Admin console, under Apps, then Google Workspace, then Gmail. Return path: not stated. https://knowledge.workspace.google.com/admin/security/set-up-dkim

ActiveCampaign: Sending Domain, under Settings, then Advanced. Return path: set by the same setup. https://help.activecampaign.com/hc/en-us/articles/360015584680-Set-up-your-sending-domain

## Bulk sender rules labels

head: The bulk sender rules

question: Does this message meet the bulk sender rules?

spf: Allowed servers (SPF)

dkim: Digital signature (DKIM)

record: DMARC setting

match: From address matches

unsub: One-click unsubscribe

tls: Encrypted delivery

ptr: Server name (reverse DNS)

msgid: Message ID

## Signal questions

sender: Is the sender who it appears to be?

spam: Did the receiving system treat it as spam?

## Signature check labels

failed: Find out why the signature failed

check: Check the signature

again: Check again

under: This looks up the sender's published key (DKIM key) and checks the signature again.

underArc: This looks up each published key and checks the signature and the forwarding record again.

arc: The forwarding record

busy: Checking the signature.

arrived: When the message arrived

today: Checked today

who: Who fixes it

## Comparing two messages

- The sender check (DMARC) / DMARC result
- The sender's domain / From domain
- The approved servers check (SPF) / SPF
- The signatures (DKIM) / DKIM signatures
- The hidden return address (Return-Path) / Return-Path domain
- The sending service / Sending platform
- The server that handed the message over / First relay
- The receiving system / Receiver
- Whether it was forwarded / Forwarding

a: This message

b: The other message

differs: Differs

fact: What was compared

report: Compared with another message:

### The same message twice

Plain: Both messages got the same result: No DMARC setting. They match on everything compared here.

Technical: Both messages have the same DMARC result: No DMARC setting. They agree on every fact compared here.

### Same result, different senders

Plain: Both messages got the same result: Failed. They differ in the sender's domain, the approved servers check (SPF), the signatures (DKIM), the hidden return address (Return-Path), the sending service, and the server that handed the message over. The two messages come from different senders, so each was checked against its own sender's settings.

Technical: Both messages have the same DMARC result: Failed. They differ in From domain, SPF, DKIM signatures, Return-Path domain, sending platform, and first relay. The From domains belong to different organizational domains, so each message was judged against a different DMARC record.

### A forwarded failure beside a direct pass

Plain: The two messages got different results. This message: Failed. The other message: Passed. They also differ in the sender's domain, the approved servers check (SPF), the signatures (DKIM), the hidden return address (Return-Path), the server that handed the message over, the receiving system, and whether it was forwarded. This page can't tell which difference decided the result. The two messages come from different senders, so each was checked against its own sender's settings.

Technical: The DMARC results differ. This message: Failed. The other message: Passed. They also differ in From domain, SPF, DKIM signatures, Return-Path domain, first relay, receiver, and forwarding. The headers do not say which difference decided the result. The From domains belong to different organizational domains, so each message was judged against a different DMARC record.

### Two passes that differ

Plain: Both messages got the same result: Passed. They differ in the sender's domain, the approved servers check (SPF), the signatures (DKIM), the hidden return address (Return-Path), the server that handed the message over, and the receiving system.

Technical: Both messages have the same DMARC result: Passed. They differ in From domain, SPF, DKIM signatures, Return-Path domain, first relay, and receiver.

### Neither can be judged

Plain: Both messages got the same result: Can't judge. They differ in the sender's domain, the signatures (DKIM), the hidden return address (Return-Path), and the server that handed the message over.

Technical: Both messages have the same DMARC result: Cannot judge. They differ in From domain, DKIM signatures, Return-Path domain, and first relay.

Second paste unreadable. Plain: The second paste holds nothing this page can read as a message.

## Whole domain links

Plain: These headers show one message. A domain check reads every email setting for shop.example, whichever service sent the message.

Technical: One message shows one sending path. The audit reads the DNS for shop.example itself: SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, BIMI, and DNSSEC. Sendermap lists every service its records authorize or point to.

head: Check the whole domain

audit: Audit

auditAt: at dns-audit.com

map: Map the services that send mail for

## Record check labels

go: Look up the DNS settings

again: Look up again

under: This looks up the DMARC setting, the list of approved servers (SPF), the brand logo setting (BIMI), and the sending server's name as they stand today.

busy: Looking up the DNS settings.

arrived: When the message arrived

today: Looked up today

who: Who fixes it

dmarc: The DMARC setting

spf: The list of approved servers (SPF)

bimi: The brand logo setting (BIMI)

ptr: The sending server's name (reverse DNS)

## On a sample

checks: The signature check and the DNS settings lookup run on your own messages, not on the samples.

## Returned message labels

head: Why the message came back

said: What the server said

todo: What to do

who: Who fixes it

to: Sent to

tech: Technical details

refused: Refused

temporary: Temporary

delayed: Delayed

next: Check the sending domain

more: more not shown

## Returned message readings

g-custom-rule (rcptpolicy, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message violates shop.example email policy. - gcdp abc123 - gsmtp Technical: Gmail applied an administrator's rule. The gcdp tag marks a custom policy a Google Workspace administrator created, and it can sit on the sending or the receiving side. Plain: Gmail turned the message away under a rule a Google Workspace administrator made. The rule may be at the recipient's organization or at the sender's.

g-dmarc-dns (auth, Google, Gmail SMTP errors and codes). Reply: 451 4.7.26 Unauthenticated email from shop.example is not accepted due to domain's DMARC policy, but temporary DNS failures prevent authentication. - gsmtp Technical: Gmail could not complete authentication because of temporary DNS failures, and the From domain's DMARC policy does not accept unauthenticated mail. Plain: Gmail couldn't finish the sender check (DMARC) because a DNS lookup failed for now. The sender's domain asks for unproven mail to be turned away.

g-dmarc (auth, Google, Gmail SMTP errors and codes). Reply: 550-5.7.26 Unauthenticated email from shop.example is not accepted due to domain's 550-5.7.26 DMARC policy. Please contact the administrator of shop.example domain. 550 5.7.26 abc123 - gsmtp Technical: Gmail did not accept the message because it failed DMARC, and the From domain's DMARC policy asks receivers not to accept unauthenticated mail. Plain: Gmail turned the message away because it failed the sender check (DMARC). The sender's own domain asks for failures to be refused.

g-spf-hardfail (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.26 The MAIL FROM domain [bounce.shop.example] has an SPF record with a hard fail policy (-all) but it fails to pass SPF checks with the ip: [203.0.113.9]. - gsmtp Technical: Gmail did not accept the message because the MAIL FROM domain publishes an SPF record ending in -all, and the sending IP does not pass it. Plain: Gmail turned the message away because the sending server isn't on the list of servers allowed to send for the domain. That list tells receivers to refuse all others.

g-unauthenticated (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.26 This mail has been blocked because the sender is unauthenticated. Gmail requires all senders to authenticate with either SPF or DKIM. Authentication results: DKIM = did not pass SPF [shop.example] with ip: [203.0.113.9] = did not pass. - gsmtp Technical: Gmail did not accept the message because neither SPF nor DKIM passed. Gmail requires every sender to authenticate with one of them. Plain: Gmail turned the message away because nothing proved who sent it. Gmail wants every message signed, or sent from a server on the sending domain's allowed list.

g-spf (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.27 This message was blocked because it didn't pass SPF authentication. Gmail requires bulk email senders to authenticate their email with SPF. - gsmtp Technical: Gmail did not accept the message because SPF did not pass. Gmail requires bulk senders to authenticate with SPF. Plain: Gmail turned the message away because the sending server isn't on the list of servers allowed to send for the domain. Gmail requires that of bulk senders.

g-dkim (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.30 This message was blocked because it didn't pass DKIM authentication. Gmail requires bulk email senders to authenticate their email with DKIM. - gsmtp Technical: Gmail did not accept the message because DKIM did not pass. Gmail requires bulk senders to sign with DKIM. Plain: Gmail turned the message away because its digital signature didn't check out. Gmail requires bulk senders to sign their mail.

g-no-dmarc (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.40 Your message was blocked because the sending domain doesn't have a DMARC record or the DMARC record doesn't specify a DMARC policy. - gsmtp Technical: Gmail did not accept the message because the sending domain has no DMARC record, or its record names no policy. Gmail requires one of bulk senders. Plain: Gmail turned the message away because the sending domain has no DMARC setting. Gmail requires one of bulk senders.

g-not-aligned (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.32 Your email was blocked because the From: header (RFC5322) in this message isn't aligned with either the authenticated SPF or DKIM organizational domain. - gsmtp Technical: Gmail did not accept the message because the From domain (RFC5322.From) is not aligned with the authenticated SPF or DKIM organizational domain. Plain: Gmail turned the message away because the domain in the From address doesn't match the domain that signed the message, or the one its server sent for.

g-spf-record (auth, Google, Gmail SMTP errors and codes). Reply: 550 5.7.24 The SPF record of the sending domain has one or more suspicious entries. - gsmtp Technical: Gmail did not accept the message because the SPF record of the sending domain has one or more entries Gmail calls suspicious. Plain: Gmail turned the message away because the sending domain's list of allowed servers holds entries Gmail finds suspicious.

g-ipv6 (sendhost, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message does not meet IPv6 sending guidelines regarding PTR records and authentication. - gsmtp Technical: Gmail did not accept the message because it does not meet Gmail's IPv6 guidelines on PTR records and authentication. Plain: Gmail turned the message away because the sending server's IPv6 address has no name on record (reverse DNS), or the message didn't prove who sent it.

g-ptr (sendhost, Google, Gmail SMTP errors and codes). Reply: 550 5.7.25 This message was blocked because the sending IP address doesn't have a PTR record, or the forwarding DNS entry doesn't reference the sending IP address. - gsmtp Technical: Gmail did not accept the message because the sending IP has no PTR record, or the PTR name's forward DNS does not point back to that IP. Plain: Gmail turned the message away because the sending server's address has no name on record (reverse DNS), or the name doesn't lead back to it.

g-tls-recipient (tlsin, Google, Gmail SMTP errors and codes). Reply: 421 4.7.0 TLS required for RCPT domain, closing connection. - gsmtp Technical: Gmail closed the connection because the recipient's domain requires TLS and the sending server did not use it. Plain: Gmail turned the message away because the recipient's domain accepts only encrypted connections, and the sending server didn't use one.

g-tls (tlsin, Google, Gmail SMTP errors and codes). Reply: 550 5.7.29 This message was blocked because it wasn't sent over a TLS connection. Gmail requires all bulk email senders to use TLS/SSL for SMTP connections. - gsmtp Technical: Gmail did not accept the message because it was not sent over TLS. Gmail requires TLS of bulk senders. Plain: Gmail turned the message away because the sending server didn't use an encrypted connection. Gmail requires one of bulk senders.

g-rate (reputation, Google, Gmail SMTP errors and codes). Reply: 421 4.7.28 Gmail has detected an unusual rate of unsolicited email originating from your DKIM domain shop.example. To protect our users from spam, email sent from your domain has been temporarily rate limited. - gsmtp Technical: Gmail detected an unusual rate of mail, or of unsolicited mail, tied to this sender's IP, netblock, SPF or DKIM domain, or a URL domain, and limited it. Plain: Gmail saw an unusual amount of mail, or of unwanted mail, from this sender and is holding it back.

g-reputation-ip (reputation, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message is likely suspicious due to the very low reputation of the sending IP address. - gsmtp Technical: Gmail did not accept the message because of the very low reputation of the sending IP address. Plain: Gmail turned the message away because the sending server's address has a very poor reputation with Gmail.

g-reputation-domain (reputation, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message is likely suspicious due to the very low reputation of the sending domain. - gsmtp Technical: Gmail did not accept the message because of the very low reputation of the sending domain. Plain: Gmail turned the message away because the sending domain has a very poor reputation with Gmail.

g-content (content, Google, Gmail SMTP errors and codes). Reply: 421 4.7.0 This message is suspicious due to the nature of the content or the links within. - gsmtp Technical: Gmail did not accept the message because of the nature of its content or of the links in it. Plain: Gmail turned the message away because of its content or the links in it.

g-security (content, Google, Gmail SMTP errors and codes). Reply: 552 5.7.0 This message was blocked because its content presents a potential security issue. - gsmtp Technical: Gmail blocked the message because its content presents a potential security issue. Google points to its list of blocked file types. Plain: Gmail blocked the message because something in it, usually an attachment, looks unsafe.

g-unsolicited (reputation, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message is likely unsolicited email. To reduce the amount of spam sent to Gmail, this message has been blocked. - gsmtp Technical: Gmail did not accept the message because it judged it likely unsolicited mail. Plain: Gmail turned the message away because it looks like unwanted mail.

g-format (format, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 This message is not RFC 5322 compliant because it has multiple From: headers. - gsmtp Technical: Gmail did not accept the message because its header fields break RFC 5322: a missing, repeated, or malformed From, Message-ID, or other field. Plain: Gmail turned the message away because it isn't built the way email standards require, for example a missing or doubled From line.

g-direct (sendhost, Google, Gmail SMTP errors and codes). Reply: 550 5.7.1 The IP you're using to send email is not authorized to send email directly to our servers. Use the SMTP relay at your service provider instead. - gsmtp Technical: Gmail did not accept the message because the sending IP is not authorized to send directly to Google's servers. Google says to use the service provider's SMTP relay. Plain: Gmail turned the message away because this kind of internet address may not send straight to Gmail. Google says to send through the email provider's outgoing server.

g-relay (relay, Google, Gmail SMTP errors and codes). Reply: 550 5.7.0 Mail relay denied [203.0.113.9]. Invalid credentials for relay for one of the domains in: shop.example - gsmtp Technical: Google's SMTP relay service refused the message: the sending IP or domain is not registered for relay in the Workspace account, or the account is suspended. Plain: Google's outgoing mail service wouldn't send this message on. The sending device or domain isn't set up in the Google Workspace account.

g-no-user (address, Google, Gmail SMTP errors and codes). Reply: 550-5.1.1 The email account that you tried to reach does not exist. Please try double-checking the recipient's email address for typos. 550 5.1.1 abc123 - gsmtp Technical: Gmail says the email account does not exist. Plain: Gmail says the address doesn't exist.

g-no-domain (domain, Google, Gmail SMTP errors and codes). Reply: 553 5.1.2 We weren't able to find the recipient domain. Please check for any spelling errors. - gsmtp Technical: Google could not find the recipient domain. Plain: Google couldn't find the domain in the address, the part after the @.

g-inactive (mailbox, Google, Gmail SMTP errors and codes). Reply: 550 5.2.1 The email account that you tried to reach is inactive. - gsmtp Technical: Gmail says the email account is inactive. Plain: Gmail says the mailbox is switched off.

g-recipient-rate (rcptrate, Google, Gmail SMTP errors and codes). Reply: 450 4.2.1 The user you are trying to contact is receiving mail at a rate that prevents additional messages from being delivered. - gsmtp Technical: Gmail says the recipient is receiving mail at a rate that prevents more from being delivered. Plain: Gmail says the recipient is getting mail faster than the mailbox allows.

g-full (mailbox, Google, Gmail SMTP errors and codes). Reply: 552 5.2.2 The recipient's inbox is out of storage space and inactive. - gsmtp Technical: Gmail says the recipient's inbox is out of storage space. Plain: Gmail says the recipient's mailbox is full.

g-header-size (format, Google, Gmail SMTP errors and codes). Reply: 552 5.3.4 Your message exceeded Google's message header size limits. - gsmtp Technical: Gmail did not accept the message because its header exceeds Google's limits on total header size, on the number of fields, or on one field. Plain: Gmail turned the message away because the hidden technical lines at the top of the message are larger than Gmail allows.

g-size (size, Google, Gmail SMTP errors and codes). Reply: 552 5.3.4 Your message exceeded Google's message size limits. - gsmtp Technical: Gmail did not accept the message because it exceeds Google's limits on message size or on the number of attachments. Plain: Gmail turned the message away because it's larger than Gmail allows, or has too many attachments.

g-sending-limit (senderlimit, Google, Gmail SMTP errors and codes). Reply: 550 5.4.5 Daily user sending limit exceeded. - gsmtp Technical: Google stopped the message at the sender's own account: the daily sending limit, or the SMTP relay limit, was exceeded. Plain: Google stopped the message at the sender's own account. The account reached its daily sending limit.

g-loop (loop, Google, Gmail SMTP errors and codes). Reply: 554 5.4.6 Message exceeded 50 hops, this may indicate a mail loop. - gsmtp Technical: Google stopped the message after more than 50 Received hops, which may show a mail loop. Plain: Google stopped the message after it passed through more than 50 servers, which usually means it was going in a circle.

g-too-many (recipients, Google, Gmail SMTP errors and codes). Reply: 550 5.5.3 Too many recipients for this sender. - gsmtp Technical: Gmail says the message, or the sender, names too many recipients. Plain: Gmail says the message went to too many addresses at once.

g-login (login, Google, Gmail SMTP errors and codes). Reply: 535 5.7.8 Username and Password not accepted. - gsmtp Technical: Google's submission server did not accept the sign-in: the credentials were refused, or an application-specific password is required. Plain: Google's outgoing mail server didn't accept the user name and password.

g-busy (wait, Google, Gmail SMTP errors and codes). Reply: 421 4.3.0 Temporary System Problem. Try again later. - gsmtp Technical: Gmail reported a temporary problem on its own side and asked the sender to try again later. Plain: Gmail had a temporary problem on its own side and asked for the message to be sent again later.

m-auth-level (auth, Microsoft, Outlook's New Requirements for High Volume Senders). Reply: 550 5.7.515 Access denied, sending domain SHOP.EXAMPLE does not meet the required authentication level. The sender's domain in the 5322.From address doesn't meet the authentication requirements defined for the sender. Spf= Fail , Dkim= Pass , DMARC= Fail [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft did not accept the message because the From domain does not meet its required authentication level. Outlook.com requires SPF and DKIM to pass, and an aligned DMARC record, of domains sending over 5,000 messages a day. Plain: Microsoft turned the message away because the sending domain doesn't prove its mail the way Outlook.com requires. Large senders must sign their mail, list their servers, and publish a DMARC setting.

m-dmarc-reject (auth, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.509 Access denied, sending domain shop.example does not pass DMARC verification and has a DMARC policy of reject. [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft did not accept the message because the From domain (RFC5322.From) does not pass DMARC and its DMARC record carries p=reject. Plain: Microsoft turned the message away because it failed the sender check (DMARC), and the sender's own domain asks for failures to be refused.

m-spf (auth, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.23 The message was rejected because of Sender Policy Framework violation [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft did not accept the message because of an SPF violation: the sending IP is not authorized by the MAIL FROM domain's SPF record. Plain: Microsoft turned the message away because the sending server isn't on the list of servers allowed to send for the domain.

m-ipv6-auth (auth, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 450 4.7.26 Access denied, a message sent over IPv6 [2001:db8::25] must pass either SPF or DKIM validation, this message is not signed [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft did not accept the message because mail sent to it over IPv6 must pass SPF or DKIM, and this message passed neither. Plain: Microsoft turned the message away because nothing proved who sent it, which Microsoft requires of mail arriving over IPv6.

m-ipv6-ptr (sendhost, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.25 Access denied, the sending IPv6 address [2001:db8::25] must have a reverse DNS record [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft did not accept the message because the sending IPv6 address has no reverse DNS record. Plain: Microsoft turned the message away because the sending server's IPv6 address has no name on record (reverse DNS).

m-no-recipient (address, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient pat@receiver.example not found by SMTP address lookup Technical: Microsoft's SMTP address lookup did not find the recipient: the address does not exist in the receiving organization. Plain: Microsoft says the address doesn't exist at the recipient's organization.

m-relay (relay, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.4.1 Relay Access Denied [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: The server that answered does not accept mail for the recipient's domain. Microsoft names a mail server or DNS misconfiguration as the cause. Plain: The mail server that answered doesn't handle mail for the recipient's domain. Microsoft says a server or DNS setup mistake causes this.

m-internal-only (rcptpolicy, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.133 RESOLVER.RST.SenderNotAuthenticatedForGroup; authentication required; Delivery restriction check failed because the sender was not authenticated when sending to this group Technical: The recipient address, a mailbox, group, or public folder, is set up to reject messages sent from outside its organization. Plain: The recipient's address is set to take mail only from inside their own organization.

m-group (rcptpolicy, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.124 RESOLVER.RST.RestrictedToRecipientsPermission; not authorized to send to recipient because the sender isn't on the recipient's list of senders to accept mail from Technical: The sender is not on the allowed-senders list of the distribution group the message went to. Plain: The message went to a group address that only accepts mail from senders on its own list, and the sender isn't on it.

m-account-blocked (senderblocked, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.1.8 Access denied, bad outbound sender AS(42004) Technical: Microsoft blocked the sending account for sending too much spam. Microsoft says this typically means the account was compromised. Plain: Microsoft blocked the sending account for sending too much unwanted mail. Microsoft says this usually means the account was hacked.

m-tenant-blocked (senderblocked, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.708 Service unavailable. Access denied, traffic not accepted from this IP. Technical: Microsoft restricted the sending tenant: most of its traffic was detected as suspicious, or it sent from unregistered domains. Plain: Microsoft restricted the whole sending organization because much of its mail looked suspicious.

m-ip-banned (reputation, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.606 Access denied, banned sending IP [203.0.113.9]. To request removal from this list please visit the delist portal. Technical: Microsoft banned the sending IP address. Its list of codes points to the delist portal for removal. Plain: Microsoft has banned the sending server's address. Microsoft has a removal form called the delist portal.

m-recipient-block (rcptpolicy, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.513 Service unavailable, Client host [203.0.113.9] blocked by receiver.example using Customer Block list (AS16012607) Technical: The recipient's organization blocked the sending IP address, by its own block list. Plain: The recipient's organization has blocked the sending server's address.

m-sending-limit (senderlimit, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.1.90 Your message can't be sent because you've reached your daily limit for message recipients Technical: Microsoft stopped the message at the sender's own account or tenant: a recipient rate limit, a message rate limit, or the tenant's external recipient limit was exceeded. Plain: Microsoft stopped the message at the sender's own account. The account or organization reached a sending limit.

m-recipient-limit (rcptrate, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.2.122 RESOLVER.RST.RecipientRecvLimitExceeded; Recipient's per hour message receive limit exceeded Technical: The recipient exceeded the number of messages a Microsoft 365 mailbox may receive in an hour, from this sender or from all senders. Plain: The recipient's Microsoft mailbox has received more mail in the last hour than it allows.

m-forwarding (senderorg, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.520 Access denied, Your organization does not allow external forwarding. Please contact your administrator for further assistance. AS(7555) Technical: The sending organization's outbound spam filter policy blocked an automatic forward to an outside address. Plain: The message was an automatic forward to an outside address, and the sending organization's settings don't allow those.

m-block-list (senderorg, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.703 Your message can't be delivered because messages to pat@receiver.example are blocked by your organization using Tenant Allow Block List. Technical: The sending organization blocks that address or domain in its own Tenant Allow/Block List. Plain: The sending organization has that address or domain on its own block list.

m-helo (sendhost, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.506 Access Denied, Bad HELO Technical: Microsoft refused the connection because the sending server introduced itself (HELO) with the receiving server's name and not its own. Plain: Microsoft turned the message away because the sending server gave the wrong name for itself when it connected.

m-from (format, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.512 Access denied, message must be RFC 5322 section 3.6.2 compliant Technical: Microsoft did not accept the message because its From field is missing, invalid, or lists several addresses with no Sender field (RFC 5322 3.6.2). Plain: Microsoft turned the message away because its From line is missing, broken, or names several senders.

m-mta-sts (tlsout, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.4.8 MX hosts of receiver.example failed MTA-STS validation Technical: Microsoft, as the sending system, could not validate the recipient domain against its MTA-STS policy: the MX host or its certificate is not what the policy names. Plain: Microsoft, sending the message, couldn't confirm the recipient's mail server is the one their domain says to trust.

m-dane (tlsout, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.323 tlsa-invalid: The domain failed DANE validation Technical: Microsoft, as the sending system, could not validate the recipient domain with DANE: STARTTLS, the certificate, the TLSA record, or DNSSEC failed. Plain: Microsoft, sending the message, couldn't confirm the security settings the recipient's domain publishes for its mail server.

m-expired (network, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 4.4.7 QUEUE.Expired; message expired Technical: The message expired in the sending server's queue: it kept trying, and delivery did not complete in time. Plain: The sending server kept trying for a while and then gave up.

m-loop (loop, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 554 5.4.14 Hop count exceeded - possible mail loop ATTR34 [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft detected a routing loop, which a configuration error causes. Plain: Microsoft stopped the message because it was going around in a circle between mail servers.

m-throttled (reputation, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 451 4.7.650 The mail server [203.0.113.9] has been temporarily rate limited due to IP reputation. (S775) [BN8NAM11FT066.eop-nam11.prod.protection.outlook.com] Technical: Microsoft detected suspicious activity and temporarily restricted the sender while it evaluates further. Plain: Microsoft saw activity it finds suspicious and is holding this sender's mail back for now.

m-forwarded-auth (auth, Microsoft, Email nondelivery reports and SMTP errors in Exchange Online). Reply: 550 5.7.367 Remote server returned not permitted to relay Technical: Microsoft ties this reply to SPF or DKIM failures in forwarded or relayed mail, most often in mail flows with gateways that are not Microsoft's. Plain: Microsoft links this reply to mail that was forwarded or passed through another service and could no longer prove who sent it.

y-no-user (address, Yahoo Sender Hub, SMTP Error Codes). Reply: 554 delivery error: dd This user doesn't have a yahoo.com account (pat@yahoo.com) [-5] - mta123.mail.mud.yahoo.com Technical: Yahoo says the account does not exist. Plain: Yahoo says the address doesn't exist.

y-deferred (reputation, Yahoo Sender Hub, SMTP Error Codes). Reply: 421 4.7.0 [TSS04] Messages from 203.0.113.9 temporarily deferred due to unexpected volume or user complaints Technical: Yahoo temporarily deferred the message (a TS code). Yahoo gives user complaints, spam-like content, a poor IP reputation, and unusual traffic as the reasons. Plain: Yahoo put the message off for now. Yahoo gives complaints from its users, content that looks like spam, a poor sender reputation, or unusual traffic as the reasons.

y-content (content, Yahoo Sender Hub, SMTP Error Codes). Reply: 554 Message not allowed - [PH01] Email not accepted for policy reasons. Technical: Yahoo did not accept the message for its content (a PH code). Yahoo lists viruses, phishing, ransomware, other malicious software, and links to them. Plain: Yahoo turned the message away for what is in it. Yahoo lists viruses, scams, harmful software, and links to them.

t-greylist (wait, RFC 6647, Email Greylisting). Reply: 451 4.7.1 Greylisted, please try again in 300 seconds Technical: The receiving server greylisted the message: it puts off a first attempt from a sender it has not seen and accepts a later one (RFC 6647). Plain: The receiving server put the message off on purpose. It does that to senders it hasn't seen before, and takes the message on a later try.

t-blocklist (reputation, the words of the reply itself). Reply: 554 5.7.1 Service unavailable; Client host [203.0.113.9] blocked using zen.spamhaus.example Technical: The receiving server's reply names a blocklist: the sending IP or domain is listed, and the server refuses listed senders. Plain: The receiving server turned the message away because the sending server or domain is on a blocklist. The server's reply names the list.

t-relay (relay, the words of the reply itself). Reply: 554 5.7.1 <pat@receiver.example>: Relay access denied Technical: The receiving server refused to relay: it does not accept mail for that recipient domain from this client. Plain: The receiving server wouldn't pass the message along. It doesn't handle mail for that address from this sender.

t-dmarc (auth, the words of the reply itself). Reply: 550 5.7.1 Email rejected per DMARC policy for shop.example Technical: The receiving server's reply names DMARC: the message failed it, and the server did not accept the failure. Plain: The receiving server turned the message away because it failed the sender check (DMARC).

t-spf (auth, the words of the reply itself). Reply: 550 5.7.1 SPF check failed for bounce.shop.example Technical: The receiving server's reply names SPF: the sending IP did not pass for the MAIL FROM domain, and the server did not accept that. Plain: The receiving server turned the message away because the sending server isn't on the list of servers allowed to send for the domain.

t-dkim (auth, the words of the reply itself). Reply: 550 5.7.1 Message rejected: DKIM signature invalid Technical: The receiving server's reply names DKIM: the signature did not verify, or none was acceptable, and the server did not accept that. Plain: The receiving server turned the message away because its digital signature didn't check out.

t-rdns (sendhost, the words of the reply itself). Reply: 550 5.7.1 Client host rejected: cannot find your reverse hostname, [203.0.113.9] Technical: The receiving server's reply names reverse DNS: the sending IP has no PTR record the server accepts. Plain: The receiving server turned the message away because the sending server's address has no name on record (reverse DNS).

t-no-user (address, the words of the reply itself). Reply: 550 5.1.1 <pat@receiver.example>: Recipient address rejected: User unknown in virtual mailbox table Technical: The receiving server's reply says the recipient is unknown: no such mailbox exists there. Plain: The receiving server says the address doesn't exist.

t-full (mailbox, the words of the reply itself). Reply: 552 5.2.2 Mailbox full: user is over quota Technical: The receiving server's reply says the recipient's mailbox is full or over its quota. Plain: The receiving server says the recipient's mailbox is full.

t-disabled (mailbox, the words of the reply itself). Reply: 550 5.2.1 This mailbox has been disabled Technical: The receiving server's reply says the mailbox is disabled or inactive. Plain: The receiving server says the mailbox is switched off.

t-size (size, the words of the reply itself). Reply: 552 5.3.4 Message size exceeds fixed maximum message size Technical: The receiving server's reply says the message exceeds its size limit. Plain: The receiving server says the message is too large.

t-rate (rate, the words of the reply itself). Reply: 421 4.7.0 Too many connections from your host, slow down Technical: The receiving server's reply describes a rate limit: too many messages or connections from this sender in a short time. Plain: The receiving server is holding mail from this sender back because too much arrived in a short time.

t-spam (reputation, the words of the reply itself). Reply: 550 5.7.1 Message rejected as spam by Content Filtering Technical: The receiving server's reply says it classed the message as spam. Plain: The receiving server turned the message away as spam.

r-address (address, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.1.1 Requested action not taken Technical: The receiving server returned 550 5.1.1, which the registry lists as Bad destination mailbox address. Plain: The receiving server says the address doesn't exist.

r-domain (domain, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.1.2 Requested action not taken Technical: The receiving server returned 550 5.1.2, which the registry lists as Bad destination system address. Plain: The receiving server says the domain in the address takes no mail.

r-mailbox (mailbox, IANA, SMTP Enhanced Status Codes registry). Reply: 452 4.2.2 Requested action not taken Technical: The receiving server returned 452 4.2.2, which the registry lists as Mailbox full. Plain: The receiving server says the mailbox isn't taking mail right now.

r-size (size, IANA, SMTP Enhanced Status Codes registry). Reply: 552 5.2.3 Requested action not taken Technical: The receiving server returned 552 5.2.3, which the registry lists as Message length exceeds administrative limit. Plain: The receiving server says the message is too large.

r-recipients (recipients, IANA, SMTP Enhanced Status Codes registry). Reply: 452 4.5.3 Requested action not taken Technical: The receiving server returned 452 4.5.3, which the registry lists as Too many recipients. Plain: The receiving server says the message names too many recipients.

r-auth (auth, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.7.20 Requested action not taken Technical: The receiving server returned 550 5.7.20, which the registry lists as No passing DKIM signature found. Plain: The receiving server turned the message away because it couldn't prove who sent it.

r-rdns (sendhost, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.7.25 Requested action not taken Technical: The receiving server returned 550 5.7.25, which the registry lists as Reverse DNS validation failed. Plain: The receiving server turned the message away because of how the sending server presents itself.

r-tls (tlsin, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.7.10 Requested action not taken Technical: The receiving server returned 550 5.7.10, which the registry lists as Encryption needed. Plain: The receiving server accepts only encrypted connections, and the sending server didn't use one.

r-login (login, IANA, SMTP Enhanced Status Codes registry). Reply: 535 5.7.8 Requested action not taken Technical: The receiving server returned 535 5.7.8, which the registry lists as Authentication credentials invalid. Plain: The outgoing mail server didn't accept the sign-in.

r-flood (rate, IANA, SMTP Enhanced Status Codes registry). Reply: 451 4.7.28 Requested action not taken Technical: The receiving server returned 451 4.7.28, which the registry lists as Mail flood detected. Plain: The receiving server is holding mail from this sender back for now.

r-loop (loop, IANA, SMTP Enhanced Status Codes registry). Reply: 554 5.4.6 Requested action not taken Technical: The receiving server returned 554 5.4.6, which the registry lists as Routing loop detected. Plain: The message went around in a circle between mail servers.

r-network (network, IANA, SMTP Enhanced Status Codes registry). Reply: 451 4.4.1 Requested action not taken Technical: The receiving server returned 451 4.4.1, which the registry lists as No answer from host. Plain: The sending server couldn't reach the recipient's mail server in time.

r-busy (wait, IANA, SMTP Enhanced Status Codes registry). Reply: 451 4.4.5 Requested action not taken Technical: The receiving server returned 451 4.4.5, which the registry lists as Mail system congestion. Plain: The receiving server put the message off for now.

r-refused (refused, IANA, SMTP Enhanced Status Codes registry). Reply: 550 5.7.1 Requested action not taken Technical: The receiving server returned 550 5.7.1, which the registry lists as Delivery not authorized, message refused. Plain: The receiving server refused the message and its code doesn't say why.

## Returned message sources

IANA, SMTP Enhanced Status Codes registry: the name of each X.subject.detail code (RFC 3463 and the RFCs that add to it). https://www.iana.org/assignments/smtp-enhanced-status-codes/

RFC 5321, section 4.2.3: the three digit reply codes, with 556 from RFC 7504. https://www.rfc-editor.org/rfc/rfc5321

RFC 3464: the delivery status notification: Final-Recipient, Action, Status, Remote-MTA, Diagnostic-Code. https://www.rfc-editor.org/rfc/rfc3464

Google, Gmail SMTP errors and codes: https://support.google.com/a/answer/3726730

Microsoft, Email nondelivery reports and SMTP errors in Exchange Online: https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online

Microsoft, Outlook's New Requirements for High Volume Senders: the 550 5.7.515 refusal at outlook.com, hotmail.com, and live.com. https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730

Microsoft, Outlook.com postmaster troubleshooting: https://sendersupport.olc.protection.outlook.com/pm/troubleshooting.aspx

Yahoo Sender Hub, SMTP Error Codes: https://senders.yahooinc.com/smtp-error-codes/

## Filter code meanings

Microsoft card note. Technical: Fields of X-Forefront-Antispam-Report that Microsoft does not document are left out; Microsoft says they are for its own diagnostics. In cloud organizations CAT, not SCL, says how the message was filtered. The tenant's threshold decides the BCL action (7 by default, 6 Standard, 5 Strict); it is not in the headers. Plain: Only the parts Microsoft explains publicly are shown. Microsoft's threat category (CAT), not its spam score (SCL), decides where the message went. Each organization sets its own limit for bulk mail, and the headers don't show it.

Microsoft CAT NONE (pass). Technical: Threat category: No threat policy applied. Plain: No threat was detected.

Microsoft CAT SPM (fail). Technical: Threat category: Spam. Plain: Filed as spam.

Microsoft CAT HSPM (fail). Technical: Threat category: High confidence spam. Plain: Filed as spam with high confidence.

Microsoft CAT PHSH (fail). Technical: Threat category: Phishing. Plain: Treated as phishing.

Microsoft CAT HPHSH (fail). Technical: Threat category: High confidence phishing. Plain: Treated as phishing with high confidence.

Microsoft CAT HPHISH (fail). Technical: Threat category: High confidence phishing. Plain: Treated as phishing with high confidence.

Microsoft CAT BULK (warn). Technical: Threat category: Bulk. Plain: Treated as bulk mail, such as a newsletter.

Microsoft CAT SPOOF (fail). Technical: Threat category: Spoofing. Plain: Treated as a forged sender.

Microsoft CAT MALW (fail). Technical: Threat category: Malware. Plain: Malware was found.

Microsoft CAT AMP (fail). Technical: Threat category: Anti-malware policy. Plain: Caught by the malware filter.

Microsoft CAT FTBP (fail). Technical: Threat category: Anti-malware common attachments filter. Plain: Caught by the attachment type filter.

Microsoft CAT SAP (fail). Technical: Threat category: Safe Attachments (Defender for Office 365). Plain: Caught by attachment scanning.

Microsoft CAT DIMP (fail). Technical: Threat category: Domain impersonation (Defender for Office 365). Plain: Looked like it was pretending to be a protected domain.

Microsoft CAT UIMP (fail). Technical: Threat category: User impersonation (Defender for Office 365). Plain: Looked like it was pretending to be a protected person.

Microsoft CAT GIMP (fail). Technical: Threat category: Mailbox intelligence impersonation (Defender for Office 365). Plain: Looked like it was pretending to be someone the recipient usually hears from.

Microsoft CAT BIMP (fail). Technical: Threat category: Brand impersonation (Defender for Office 365). Plain: Looked like it was pretending to be a known brand.

Microsoft CAT INTOS (fail). Technical: Threat category: Intra-organization phishing. Plain: Treated as phishing from inside the organization.

Microsoft CAT OSPM (warn). Technical: Threat category: Outbound spam. Plain: Treated as outgoing spam.

Microsoft SFV NSPM (pass). Technical: Spam filtering marked it as not spam. Plain: Microsoft's spam filter decided this isn't spam.

Microsoft SFV SPM (fail). Technical: Spam filtering marked it as spam. Plain: Microsoft's spam filter decided this is spam.

Microsoft SFV BLK (fail). Technical: Filtering skipped; blocked because the sender is on the user's Blocked Senders list. Plain: The recipient had blocked this sender.

Microsoft SFV SFE (pass). Technical: Filtering skipped; allowed because the sender is on the user's Safe Senders list. Plain: The recipient had marked this sender as safe, so filtering was skipped.

Microsoft SFV SKA (pass). Technical: Filtering skipped: the sender is on an allowed senders or domains list in an anti-spam policy. Plain: An administrator had allowed this sender, so filtering was skipped.

Microsoft SFV SKB (fail). Technical: Marked as spam: the sender matched a blocked senders or domains list in an anti-spam policy. Plain: An administrator had blocked this sender.

Microsoft SFV SKI (pass). Technical: Filtering skipped: the source IP is on the IP Allow List in the connection filter policy. Plain: An administrator had allowed the sending server, so filtering was skipped.

Microsoft SFV SKN (pass). Technical: Filtering bypassed by an Exchange mail flow rule. Plain: A rule set by an administrator let this message skip the spam filter.

Microsoft SFV SKQ (info). Technical: Released from quarantine to the recipients. Plain: The message was held in quarantine and then released.

Microsoft SFV SKS (fail). Technical: Marked as spam before filtering, by a mail flow rule or an on-premises hybrid decision. Plain: A rule set by an administrator marked this message as spam.

Microsoft SCL -1 (pass). Technical: Spam confidence level -1: filtering skipped. Plain: Spam filtering was skipped.

Microsoft SCL 0 (pass). Technical: Spam confidence level 0: not spam. Plain: Not spam.

Microsoft SCL 1 (pass). Technical: Spam confidence level 1: not spam. Plain: Not spam.

Microsoft SCL 2 (info). Technical: Spam confidence level 2 is inside Microsoft's range but has no published meaning, so it is shown as written. Plain: Microsoft recorded a spam score this page can't interpret.

Microsoft SCL 5 (fail). Technical: Spam confidence level 5: spam. Plain: Rated as spam.

Microsoft SCL 6 (fail). Technical: Spam confidence level 6: spam. Plain: Rated as spam.

Microsoft SCL 7 (warn). Technical: Spam confidence level 7. Microsoft gives this value no meaning of its own and says 5 or higher generally means the message is considered bad. Plain: Rated as likely spam.

Microsoft SCL 9 (fail). Technical: Spam confidence level 9: high confidence spam. Plain: Rated as spam with high confidence.

Microsoft SCL 10 (info). Technical: SCL 10 is not in Microsoft's published table, so it is shown as written. Plain: Microsoft recorded a code this page doesn't know. It's shown as written.

Microsoft BCL 0 (pass). Technical: Bulk complaint level 0: not from a bulk sender. Plain: Not bulk mail.

Microsoft BCL 1 (info). Technical: Bulk complaint level 1: a bulk sender that generates few complaints. Plain: Bulk mail from a sender with few complaints.

Microsoft BCL 2 (info). Technical: Bulk complaint level 2: a bulk sender that generates few complaints. Plain: Bulk mail from a sender with few complaints.

Microsoft BCL 3 (info). Technical: Bulk complaint level 3: a bulk sender that generates few complaints. Plain: Bulk mail from a sender with few complaints.

Microsoft BCL 4 (warn). Technical: Bulk complaint level 4: a bulk sender that generates a mixed number of complaints. Plain: Bulk mail from a sender people sometimes complain about.

Microsoft BCL 5 (warn). Technical: Bulk complaint level 5: a bulk sender that generates a mixed number of complaints. Plain: Bulk mail from a sender people sometimes complain about.

Microsoft BCL 6 (warn). Technical: Bulk complaint level 6: a bulk sender that generates a mixed number of complaints. Plain: Bulk mail from a sender people sometimes complain about.

Microsoft BCL 7 (warn). Technical: Bulk complaint level 7: a bulk sender that generates a mixed number of complaints. Plain: Bulk mail from a sender people sometimes complain about.

Microsoft BCL 8 (fail). Technical: Bulk complaint level 8: a bulk sender that generates a high number of complaints. Plain: Bulk mail from a sender people often complain about.

Microsoft BCL 9 (fail). Technical: Bulk complaint level 9: a bulk sender that generates a high number of complaints. Plain: Bulk mail from a sender people often complain about.

Microsoft PCL 1 (pass). Technical: Phishing confidence level 1: Neutral, the content is not likely phishing. Plain: The content didn't look like phishing.

Microsoft PCL 4 (warn). Technical: Phishing confidence level 4: Suspicious, the content is likely phishing. Plain: The content looked like phishing.

Microsoft PCL 9 (info). Technical: PCL 9 is not in Microsoft's published table, so it is shown as written. Plain: Microsoft recorded a code this page doesn't know. It's shown as written.

Microsoft IPV CAL (pass). Technical: Skipped spam filtering: the source IP is on the IP Allow List. Plain: An administrator had allowed the sending server.

Microsoft IPV NLI (pass). Technical: The IP address was not found on any IP reputation list. Plain: The sending server wasn't on any reputation list Microsoft checks.

Microsoft IPV XYZ (info). Technical: IPV XYZ is not in Microsoft's published table, so it is shown as written. Plain: Microsoft recorded a code this page doesn't know. It's shown as written.

Microsoft SRV BULK (warn). Technical: Identified as bulk by spam filtering and the BCL threshold. Plain: Treated as bulk mail.

Microsoft SFTY 9.19 (warn). Technical: Identified as phishing and given the domain impersonation safety tip. Plain: Outlook showed a warning: domain impersonation.

Microsoft SFTY 9.20 (warn). Technical: Identified as phishing and given the user impersonation safety tip. Plain: Outlook showed a warning: user impersonation.

Microsoft SFTY 9.25 (warn). Technical: Identified as phishing and given the first contact safety tip. Plain: Outlook showed a warning: first contact.

Microsoft DIR INB (info). Technical: Direction: inbound message. Plain: Microsoft treated this as inbound mail.

Microsoft DIR OUT (info). Technical: Direction: outbound message. Plain: Microsoft treated this as outbound mail.

Microsoft DIR INT (info). Technical: Direction: internal message. Plain: Microsoft treated this as internal mail.

Microsoft CIP 198.51.100.44 (info). Technical: Connecting IP as Microsoft saw it. Plain: The address of the server that handed the message to Microsoft.

Microsoft CTRY US (info). Technical: Country or region of the connecting IP, which may differ from where the message started. Plain: Where the server that handed it over is.

Microsoft H o1.sender.example (info). Technical: HELO or EHLO name the connecting server gave. Plain: The name the sending server gave itself.

Microsoft PTR o1.sender.example (info). Technical: Reverse DNS of the connecting IP, as Microsoft looked it up. Plain: The name registered for the sending server's address.

Microsoft SFS (13230040) (info). Technical: SFS (13230040) is not in Microsoft's published table, so it is shown as written. Plain: Microsoft recorded a code this page doesn't know. It's shown as written.

Microsoft AuthAs Internal (info). Technical: Treated as internal, authenticated mail. Plain: Microsoft treated this as mail from inside the organization.

Microsoft AuthAs Anonymous (info). Technical: Treated as external, unauthenticated mail. Plain: Microsoft treated this as mail from outside the organization.

Microsoft AuthAs External (info). Technical: Authentication source External. Plain: Microsoft recorded this as authenticated mail from outside the organization.

Microsoft AuthAs Partner (info). Technical: Authentication source Partner. Plain: Microsoft recorded this as mail from a partner organization.

Microsoft AuthSource BN3PEPF0000B077.namprd04.prod.outlook.com (info). Technical: The server that evaluated authentication for the organization. Plain: The Microsoft server that checked who sent this.

Microsoft compauth pass reason=100 (pass). Technical: SPF or DKIM passed and aligns with the From domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=101 (pass). Technical: DKIM signed by the From domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=102 (pass). Technical: SPF passed and the MAIL FROM aligns with the From domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=103 (pass). Technical: The From domain aligns with the PTR record of the source IP. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=104 (pass). Technical: The PTR record of the source IP aligns with the From domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=108 (pass). Technical: An earlier legitimate hop modified the body, so the DKIM signature did not verify. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=109 (pass). Technical: No DMARC record, but the message would pass. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=111 (pass). Technical: DMARC hit an error, but SPF or DKIM aligns with the From domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=112 (pass). Technical: A DNS timeout prevented the DMARC record lookup. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=115 (pass). Technical: Sent from a Microsoft 365 organization where the From domain is an accepted domain. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=116 (pass). Technical: The MX record of the From domain aligns with the PTR record of the connecting IP. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=130 (pass). Technical: An ARC result from a trusted ARC sealer overrode the DMARC result. Plain: Microsoft's own sender check passed.

Microsoft compauth softpass reason=201 (warn). Technical: The PTR of the From domain aligns with the subnet of the connecting IP's PTR. Plain: Microsoft's own sender check gave a soft pass.

Microsoft compauth softpass reason=202 (warn). Technical: The From domain aligns with the domain of the connecting IP's PTR record. Plain: Microsoft's own sender check gave a soft pass.

Microsoft compauth pass reason=501 (pass). Technical: DMARC not enforced: a valid bounce where sender and recipient had prior contact. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=502 (pass). Technical: DMARC not enforced: a valid bounce for a message this organization sent. Plain: Microsoft's own sender check passed.

Microsoft compauth fail reason=601 (fail). Technical: The From domain is one of the organization's accepted domains (self-to-self or intra-org spoofing). Plain: Microsoft's own sender check failed.

Microsoft compauth none reason=905 (info). Technical: DMARC not enforced because of complex routing, such as mail through on-premises Exchange or another service first. Plain: Microsoft's own sender check was bypassed.

Microsoft compauth fail reason=000 (fail). Technical: Explicit authentication failed: DMARC failed and the policy is quarantine or reject. Plain: Microsoft's own sender check failed.

Microsoft compauth fail reason=001 (fail). Technical: Implicit authentication failed: no authentication records, or only weak ones (SPF ~all or ?all, DMARC p=none). Plain: Microsoft's own sender check failed.

Microsoft compauth fail reason=002 (fail). Technical: The organization prohibits this sender and domain pair from sending spoofed mail. Plain: Microsoft's own sender check failed.

Microsoft compauth fail reason=010 (fail). Technical: DMARC failed with quarantine or reject, and the From domain is one of the organization's own accepted domains. Plain: Microsoft's own sender check failed.

Microsoft compauth pass reason=701 (pass). Technical: DMARC not enforced because the organization has a history of legitimate mail from this infrastructure. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=702 (pass). Technical: DMARC not enforced because the organization has a history of legitimate mail from this infrastructure. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=703 (pass). Technical: DMARC not enforced because the organization has a history of legitimate mail from this infrastructure. Plain: Microsoft's own sender check passed.

Microsoft compauth pass reason=704 (pass). Technical: DMARC not enforced because the organization has a history of legitimate mail from this infrastructure. Plain: Microsoft's own sender check passed.

Microsoft compauth softpass reason=299 (warn). Technical: Soft-passed implicit authentication (code 299 has no entry of its own). Plain: Microsoft's own sender check gave a soft pass.

Microsoft compauth none reason=399 (info). Technical: Not checked for composite authentication (code 399 has no entry of its own). Plain: Microsoft's own sender check was skipped.

Microsoft compauth none reason=499 (info). Technical: Bypassed composite authentication (code 499 has no entry of its own). Plain: Microsoft's own sender check was bypassed.

Microsoft compauth fail reason=699 (fail). Technical: Failed implicit authentication (code 699 has no entry of its own). Plain: Microsoft's own sender check failed.

Microsoft compauth pass reason=799 (pass). Technical: Passed implicit authentication (code 799 has no entry of its own). Plain: Microsoft's own sender check passed.

Microsoft compauth none reason=999 (info). Technical: Bypassed composite authentication (code 999 has no entry of its own). Plain: Microsoft's own sender check was bypassed.

Microsoft compauth fail reason=801 (fail). Technical: Reason code 801 is not in Microsoft's published table, so it is shown as written. Plain: Microsoft's own sender check failed. Its reason code isn't one Microsoft explains publicly.

Proofpoint rule notspam (pass). Technical: Classification rule notspam: not spam. Plain: Proofpoint decided this isn't spam.

Proofpoint policy default (info). Technical: Policy route applied. Plain: The Proofpoint rule set that handled the message.

Proofpoint score 0 (info). Technical: score 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint spamscore 0 (info). Technical: spamscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint phishscore 0 (info). Technical: phishscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint bulkscore 0 (info). Technical: bulkscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint malwarescore 0 (info). Technical: malwarescore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint suspectscore 0 (info). Technical: suspectscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint impostorscore 0 (info). Technical: impostorscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint adultscore 0 (info). Technical: adultscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint mlxscore 0 (info). Technical: mlxscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint clxscore 0 (info). Technical: clxscore 0. The customer sets the thresholds, which are not in the headers, so the score is shown as written. Plain: A Proofpoint score of 0. What it leads to is set by the receiving organization.

Proofpoint rule spam (fail). Technical: Classification rule spam: spam. Plain: Proofpoint decided this is spam.

Proofpoint rule custom_rule (info). Technical: Classification rule custom_rule. The customer names its own rules, so it is shown as written. Plain: Proofpoint applied a rule named custom_rule.

Mimecast Spam-Score 4 (info). Technical: Mimecast spam score; higher is worse. Mimecast publishes no scale for it and the customer sets the thresholds. Plain: Mimecast's spam score. Higher is worse.

Mimecast Impersonation-Protect Similar Monitored External Domain (warn). Technical: Impersonation Protect (policy Default) flagged: Similar Monitored External Domain. Plain: Mimecast thought the sender might be pretending to be someone.

Mimecast Bulk-Signature yes (info). Technical: Mimecast bulk signature, shown as written. Plain: Mimecast checked whether this is bulk mail.

Mimecast Impersonation-Protect nothing fired (pass). Technical: Impersonation Protect (policy Default): none of its 1 checks fired. Plain: Mimecast found no sign the sender was pretending to be someone.

Mimecast Impersonation-Protect opaque (info). Technical: Impersonation Protect ran; its value is in a form this page does not read, so it is shown as written. Plain: Mimecast checked whether the sender was pretending to be someone.

Mimecast X-Mimecast-Spam-Signature present (info). Technical: Mimecast handled this message; its other fields carry no documented result. Plain: Mimecast handled this message.

Cisco Anti-Spam-Filtered true (info). Technical: Anti-spam scanning ran on this message. Plain: Cisco scanned this message for spam.

Cisco X-IronPort-Anti-Spam-Result opaque (info). Technical: An encoded anti-spam result. Cisco does not publish how to read it. Plain: Cisco recorded a result in a form only Cisco can read.

Cisco X-IPAS-Result opaque (info). Technical: An encoded anti-spam result. Cisco does not publish how to read it. Plain: Cisco recorded a result in a form only Cisco can read.

Cisco Reputation -3.1 (info). Technical: SenderBase reputation score of the connecting IP, from -10 to +10; lower is worse. The customer's mail policies decide what a score does. Plain: Cisco's reputation score for the sending server. Lower is worse.

Cisco AV E=Sophos;i="6.00" (info). Technical: Anti-virus engine stamp, shown as written. Plain: Cisco scanned this message for viruses.

Cisco X-IronPort-MID 12345 (info). Technical: A Cisco Secure Email field with no documented result, shown as written. Plain: Cisco handled this message.

Barracuda Spam-Status Yes (fail). Technical: Classified as spam: score 7.1, tag level 3.5, block level 6.0. Plain: Barracuda decided this is spam.

Barracuda Spam-Status No (pass). Technical: Classified as not spam: score 0.2, tag level 3.5, block level 6.0. Plain: Barracuda decided this isn't spam.

Barracuda Spam-Status Maybe (info). Technical: Spam-Status Maybe is not in Barracuda's published table, so it is shown as written. Plain: Barracuda recorded a code this page doesn't know. It's shown as written.

Barracuda Spam-Score 1.5 (info). Technical: Barracuda score; the customer sets the thresholds. Plain: Barracuda's spam score.

Barracuda Spam-Flag YES (fail). Technical: Flagged as spam. Plain: Barracuda flagged this as spam.

Barracuda Spam-Flag NO (pass). Technical: Not flagged as spam. Plain: Barracuda didn't flag this as spam.

SpamAssassin X-Spam-Status Yes (fail). Technical: Classified as spam: score 6.2 against a threshold of 5.0. Plain: The filter decided this is spam.

SpamAssassin tests BAYES_99,URIBL_BLOCKED (info). Technical: Rules that matched. Plain: The filter rules this message matched.

SpamAssassin X-Spam-Status No (pass). Technical: Classified as not spam: score 0.1 against a threshold of 5.0. Plain: The filter decided this isn't spam.

SpamAssassin X-Spam-Status Unclear (info). Technical: X-Spam-Status Unclear is not in SpamAssassin's published table, so it is shown as written. Plain: SpamAssassin recorded a code this page doesn't know. It's shown as written.

SpamAssassin X-Spam-Flag YES (fail). Technical: Flagged as spam. Plain: The filter flagged this as spam.

SpamAssassin X-Spam-Score 6.2 (info). Technical: Spam score; the threshold is not in the headers. Plain: The filter's spam score.

SpamAssassin X-Spam-Flag NO (pass). Technical: Not flagged as spam. Plain: The filter didn't flag this as spam.

Rspamd X-Rspamd-Action no action (pass). Technical: No action: the message is not spam. Plain: Rspamd decided this isn't spam.

Rspamd X-Rspamd-Action greylist (warn). Technical: Greylisted: delivery was delayed once. Plain: Rspamd delayed the message once as a test.

Rspamd X-Rspamd-Action add header (fail). Technical: Marked as spam with a header. Plain: Rspamd marked this as spam.

Rspamd X-Rspamd-Action rewrite subject (fail). Technical: Marked as spam in the subject line. Plain: Rspamd marked this as spam in its subject.

Rspamd X-Rspamd-Action soft reject (warn). Technical: Temporarily refused. Plain: Rspamd asked the sender to try again later.

Rspamd X-Rspamd-Action reject (fail). Technical: Rejected as spam. Plain: Rspamd refused this as spam.

Rspamd X-Rspamd-Action quarantine (info). Technical: X-Rspamd-Action quarantine is not in Rspamd's published table, so it is shown as written. Plain: Rspamd recorded a code this page doesn't know. It's shown as written.

Rspamd X-Spamd-Result 16.20 / 15.00 (fail). Technical: Score 16.20 against a reject threshold of 15.00: over it. Plain: Rspamd scored this as spam.

Rspamd X-Spamd-Result 2.10 / 15.00 (info). Technical: Score 2.10 against a reject threshold of 15.00: under it. Lower actions, such as adding a spam header, have their own thresholds, which are not in the headers. Plain: Rspamd scored this below its refusal level.

Rspamd X-Spamd-Result unreadable (info). Technical: X-Spamd-Result unreadable is not in Rspamd's published table, so it is shown as written. Plain: Rspamd recorded a code this page doesn't know. It's shown as written.
