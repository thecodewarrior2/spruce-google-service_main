'use strict';
// A fake reply chain (0.5.33): an email whose subject says it is a reply ("RE: Invoice 4471"), from outside
// the organization or from a sender never seen before, that isn't a reply to anything this mailbox has. A
// common invoice and payroll trick: the "RE:" makes it look like an ongoing conversation. Counted in the
// rules' score (2: with a first-time outside sender it is amber; with anything more, flagged; 1 since 0.6.23 when
// only the mailbox lacks the earlier email).
//
// Two ways to tell, the headers first (no Gmail call): a real reply names the email it answers
// (In-Reply-To, References). One that names nothing is made up. One that names an earlier email is checked
// against the mailbox: Gmail puts a reply in the same conversation (thread) as the email it answers, so a
// thread holding only this email means the mailbox never had the earlier one (threadSize, from the pipeline;
// null when unknown, as for "Check an email").

// "RE:", and the same in other languages ("AW:", "SV:", "Antw:", "RIF:", "RES:", "Odp:", "VS:"), possibly after
// "[EXTERNAL]" and with a count ("RE[2]:").
const REPLY_RE = /^\s*(?:\[[^\]]{1,30}\]\s*)?(?:re|aw|sv|antw|rif|res|odp|vs)\s*(?:\[\d+\])?\s*:/i;

function looksLikeReply(subject) { return REPLY_RE.test(String(subject || '')); }

// facts: mime.readMessage's (subject, inReplyTo, references); ctx: { threadSize, outside, firstTime }. Only for a
// sender from outside or new; a thread of unknown size (null) counts only the headers.
// (0.6.274) A help desk's ticket reply ("RE: [#48213] Printer setup", "Ticket #48213"), from a sender Gmail confirmed: help
// desks (Zendesk, Freshdesk, Zoho Desk…) write "RE:" on their updates without naming the email answered. Counted 0.
const TICKET_RE = /\[\s*(?:#|ticket\s*#?|case\s*#?|request\s*#?|##)\s*\d{3,}\s*#{0,2}\s*\]|\b(?:ticket|case|request)\s*(?:#|no\.?|number)?\s*:?\s*#?\d{4,}\b|##\s*\d{3,}\s*##/i;
function fakeReplySigns(facts, { threadSize = null, outside = true, firstTime = false, verified = false } = {}) {
    if (!looksLikeReply(facts && facts.subject) || !(outside || firstTime)) return [];
    if (verified && TICKET_RE.test(String(facts.subject || ''))) {
        const names0 = [].concat(facts.inReplyTo || [], facts.references || []).filter(Boolean);
        if (!names0.length || threadSize === 1) return [{ weight: 0, kind: 'fake-reply', text: 'Its subject says it is a reply ("RE:") to a support ticket the mailbox has no earlier email of. Help desks write their ticket updates this way; Gmail confirmed the sender, so it isn\'t counted.' }];
        return [];
    }
    const names = [].concat(facts.inReplyTo || [], facts.references || []).map(x => String(x || '').trim()).filter(Boolean);
    if (!names.length) {
        return [{ weight: 2, kind: 'fake-reply', text: 'Its subject says it is a reply ("RE:"), but it doesn\'t answer any email: none is named in its headers. A made-up conversation is a common invoice and payroll trick.' }];
    }
    // (0.6.23) 1, not 2: a real reply chain the reader was copied into partway, or whose earlier emails were deleted or
    // removed by a retention policy, holds only this email too. A reply naming nothing (above) stays 2.
    if (threadSize === 1) {
        return [{ weight: 1, kind: 'fake-reply', text: 'Its subject says it is a reply ("RE:"), but this mailbox has no earlier email in that conversation. A made-up conversation is a common invoice and payroll trick.' }];
    }
    return [];
}

module.exports = { fakeReplySigns, looksLikeReply, REPLY_RE, TICKET_RE };
