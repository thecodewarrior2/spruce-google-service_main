'use strict';
// The service's work, step by step:
//   1. Gmail tells Pub/Sub a mailbox changed ({ emailAddress, historyId }); Pub/Sub pushes it here.
//   2. The messages added to its Inbox since the last change are fetched (raw, as received).
//   3. Each is read (engine/mime) and judged (engine/analyze) like the extension judges an opened
//      email, and the policy (policy.js) decides: move to Spam, record only, or nothing.
//   4. The decision is carried out and recorded for the dashboard (nothing of the email's text is kept:
//      sender, subject and the checks' findings only; see docs/PRIVACY.md).
// Every step is safe to repeat: a message already analyzed is skipped, so a repeated notification does
// nothing twice. One instance at a time judges a message (it claims it first). A message whose check
// failed is tried again (MAX_TRIES in all) when Pub/Sub delivers the notification again: until every
// listed message is done, the mailbox's sync position stays where it was, and it only ever moves forward.
const crypto = require('crypto');
const { readMessage } = require('./engine/mime');
const { analyze, aiReading, senderVerified, sameOrgDomain, platformNotification, shareSource } = require('./engine/analyze');
const { MASS_SHARE, isPlatformDomain } = require('./engine/notifications');
const { decide, isAllowed, suspiciousWhy, STRICT_KINDS, strictKinds, AI_SUSPICIOUS, trashWhy, trashLine, trashKinds, TRASH_KINDS, trashAiKinds, TRASH_AI_KINDS, TRASH_RULES_MIN, TRASH_RULES_MAX } = require('./policy');
const { GoogleApiError } = require('./gmail/client');
const { compareHistoryIds, movesForward } = require('./store/history');
const { buildDigest, mime, isSummary, localParts } = require('./digest');
const A = require('./dashboard/aggregate');
const { looksLikeReply } = require('./engine/replychain');
const training = require('./training');
const spruce = require('./engine/spruce');
const repos = require('./repos');
const { indexOf: recheckIndex, lookFor, foundWords, eventNames, eventHasMessageId, eventType, hashOf: recheckHash } = require('./recheck');
const { checksLevel: currentChecksLevel } = require('./checks-level');
const { variantsOf: lookalikeVariants, weightOf: lookalikeWeight, NEW_DAYS: LOOKALIKE_NEW_DAYS } = require('./lookalike');
const sims = require('./simulations');
// (0.6.289) How an email failed DMARC, when it is the kind a sender's habit is learned for (standing.js dmarcSetupOf: hashes of
// the sending service's domain and its DKIM domains, nothing else): kept on the record, so that a Safe answer on it can make
// that failure the sender's habit at once (Pipeline.standingAnswer).
function dmarcSetupField(facts) {
    try { const s = ST.dmarcSetupOf(spruce.load(), facts); return s ? { dmarcSetup: s } : {}; } catch (e) { return {}; }
}
const { promotionalSigns, aiMarketingSign, personAlone } = require('./promotional');
const remember = require('./remember');
const nearCopy = require('./near-copy');
const answersLog = require('./answers-log');
const StaffNames = require('./staff-names');
const { MailboxHistory, newSender } = require('./mailbox-history');
const ST = require('./standing');
const CF = require('./context-facts');
const Combined = require('./combined');
const timing = require('./timing');
const RQ = require('./review-queues');
const { CopyBodies } = require('./gmail/copy-bodies');
const Perf = require('./dashboard/performance');

const DAY = 24 * 60 * 60 * 1000;
// (0.6.235) The taken-over account alert (watchInsideAccount): the mailboxes an inside email asking for a password or bank
// details with an unknown link must reach in a day, and how many mailboxes and senders a day are counted.
const TAKEOVER_SPREAD = 3, TAKEOVER_BOXES = 50, TAKEOVER_SENDERS = 500;
// (0.6.44) The longest one email of a bulk answer may take (its Gmail calls each give up after 20 s and are tried 3 times).
const BULK_ITEM_MS = 75 * 1000;
// (0.6.26) Spam a person took back out of Spam: that sender's mail isn't moved as spam for them again for SPAM_KEEP_MS;
// when SPAM_SHARED people or more took back the same sender's, for no one (until an admin says to keep moving it).
const SPAM_KEEP_MS = 180 * DAY, SPAM_SHARED = 3, SPAM_RESCUED_MAX = 300;
const BRAND_SENDERS_MAX = 500;
// (0.6.52) Promotional senders an admin chose to keep (Review → Promotional → Keep): at most this many companies.
const PROMO_KEPT_MAX = 3000;
const LEARNED_PHONES_MAX = 1000;   // (0.6.199) numbers learned from safe answers, at most
// (0.6.267) Numbers learned from a company's own mail: a toll-free number in its clean, confirmed mail on PHONE_SIGHT_DAYS
// different days at least PHONE_SIGHT_SPAN apart (state phoneSightings, at most PHONE_SIGHTINGS_MAX numbers being counted).
// A Phishing or Spam answer on the company's email stops it for PHONE_BLOCK_MS; a flagged email from it starts its count over.
const PHONE_SIGHT_DAYS = 3, PHONE_SIGHT_SPAN = 7 * DAY, PHONE_SIGHTINGS_MAX = 3000, PHONE_BLOCK_MS = 30 * DAY;
const UNDO_MS = 60 * 60 * 1000;   // (0.6.39) how long an answer can be undone   // (0.6.29) brand senders the reviewers confirmed, at most
const HOUR = 60 * 60 * 1000;
// (0.6.286) Review's link clicks: the waiting emails of the last days checked hourly, and at most this many copies at once by Check now.
// (0.6.293) Check now reads REVIEW_CLICK_KEYS copies a request (was 25; the dashboard asks again until every copy is read), and
// CLICK_PARALLEL copies are read at once (hourly and Check now; before, one after another). The copies the hourly job follows are
// kept in state (clickWatch): each run reads only the records changed since the run before, CLICK_SCAN_PAGE at a time (the
// cursor less CLICK_WATCH_OVERLAP, for clocks a little apart), at most CLICK_WATCH_MAX copies kept.
const REVIEW_CLICK_DAYS = 3, REVIEW_CLICK_KEYS = 50, CLICK_PARALLEL = 6, CLICK_SCAN_PAGE = 1000, CLICK_WATCH_MAX = 6000, CLICK_WATCH_OVERLAP = 2 * 60 * 1000;
// The re-checked mail whose readers' logs are read (followClicks), and the time a copy is followed.
const RECHECK_CLICK_OUTCOMES = ['moved', 'would-move', 'held', 'not-in-inbox', 'flag'], CLICK_FOLLOW_MS = 3 * DAY;
// (0.6.287) An email someone answered Phishing (not Spam, not Not sure, not safe).
const answeredPhishing = (r) => !!(r && r.markedBy && r.falseAlarm === false && !r.spam && !r.unclear);
// What an earlier check found stays found (Gmail's logs only age out): the earliest open and click of both.
function keptClicks(prev, c) {
    if (!prev || !prev.checkedAt) return c;
    const first = (a, b) => (a && b ? Math.min(a, b) : a || b || null);
    return Object.assign({}, c, { clicked: !!(c.clicked || prev.clicked), clickedAt: first(c.clickedAt, prev.clickedAt),
        opened: !!(c.opened || prev.opened), openedAt: first(c.openedAt, prev.openedAt), named: !!(c.named || prev.named) });
}
const BRAKE_OFF_DAYS = 60;   // (0.6.222) days in enforce mode recommended before the brake is turned off (a recommendation)
const STAFF_SENDER_NAMES = 20;   // (0.6.221) staff names one account may be allowed to sign with (Accounts that send under staff names)
const QUIET_EVERY_MS = 3 * HOUR, QUIET_END_HOUR = 6, QUIET_START_HOUR = 18;   // (0.6.189) the hourly job outside school hours
const LIST_RETRY_MS = 3 * HOUR;   // a phishing list that missed its download is tried again this often (0.5.22)
const ERRORS_ALERT = 25;   // errors in an hour that make an alert (0.5.29)
// Missed changes that make an alert (0.5.31): in 24 hours, or one mailbox in 7 days. The defaults of
// GAPS_ALERT_DAY and GAPS_ALERT_MAILBOX.
const GAPS_DAY = 10, GAPS_MAILBOX = 3;
const MAX_TRIES = 3;   // tries per message before it is left unchecked (and an alert)
// Re-checking delivered mail (0.5.35): queued emails at most, found per list download at most, checked
// at once, and the hourly run's time for them.
// (0.6.82) RECHECK_PARALLEL 24 (was 12), in slots of their own: a re-check mostly waits (Gmail, lookups), so twice as many at once
// check about twice as many an hour; mail arriving keeps its own EMAIL_SLOTS.
const { SPAM_SENDERS_MAX } = require('./shared-lists');
const RECHECK_QUEUE_MAX = 3000, RECHECK_FIND_MAX = 3000, RECHECK_PARALLEL = 24, RECHECK_BUDGET_MS = 40 * 1000;
// (0.6.70) The queue is one Firestore document (1 MiB at most): each entry's site is kept short, and the queue stops taking
// entries well before the limit. And the progress of the re-checks under way (Today): mailboxes counted by a short hash.
const RECHECK_SITE_CHARS = 100, RECHECK_QUEUE_BYTES = 700 * 1024, RECHECK_MAILBOXES_KEPT = 20000;
// How far each action goes: a re-check records an email again only when it now goes further than before.
const RECHECK_RANK = { none: 0, flag: 1, 'would-move': 2, move: 3 };
// After an update that changes the checks (0.5.51): emails queued per hourly run at most (as the queue has room).
const UPDATE_QUEUE_STEP = 1500;
const PROCESS_STARTED = Date.now();   // this instance runs the version it started with: mail after it was judged by it
const PKG_VERSION = require('../package.json').version;
const { cohortKey: A_cohortKey } = require('./dashboard/aggregate');
// The look-alike watch (0.5.36): candidates asked per hourly run.
const LOOKALIKE_BATCH = 80;
const WHERE_WORDS = { archived: 'archived by its reader', spam: 'in Spam', trash: 'in the Trash', inbox: 'in the Inbox' };
// How long a claim keeps other instances off a message: longer than a request may run (the worker's
// timeout is 120 s), so only a claim left by an instance that stopped is taken over.
const CLAIM_LEASE_MS = 5 * 60 * 1000;
// How long a notification waits for messages another instance is judging before it keeps the place.
const WAIT_FOR_OTHERS_MS = 5000;
// How often a mailbox's "last notification" time is written when its history position doesn't move (it
// is written with the position otherwise): Health → Service status and the quiet-mailbox alert (QUIET_HOURS,
// 12 by default) need no more.
const NOTED_EVERY_MS = 10 * 60 * 1000;
// How long a mailbox's sync position may wait when its notifications bring nothing new (handleNotification).
const QUIET_POSITION_MS = 30 * 60 * 1000;
// Senders remembered per instance (about 100 bytes each).
const SENDERS_KEPT = 100000;
// (0.6.76) Sender standing (src/standing.js): pending clean-mail counts written at this many senders at the latest; each
// sender's standing read again after STANDING_CACHE_MS (an answer elsewhere reaches this instance by then).
const COPY_CACHE_MS = 60 * 1000;
const CORRESPONDENT_MIN = 3, CORRESPONDENTS_MS = 6 * 60 * 60 * 1000;
const STANDING_BUF_MAX = 2000, STANDING_CACHE_MS = 2 * 60 * 1000, STANDING_CACHE_MAX = 20000;
// How often the worker writes the day's counters it added up (src/server.js; see Service.count).
const STAT_FLUSH_MS = 5000;
// The daily renewal of the watches (Gmail stops notifying for a mailbox whose watch isn't renewed for 7
// days): RENEW_PARALLEL at a time (users.watch costs 100 quota units: about 400,000 a minute, a third of the
// project's 1,200,000), within RENEW_BUDGET_MS so the run ends before the worker's 120-second timeout,
// new mailboxes and the watches renewed longest ago first. Those left are continued by the hourly job
// (syncFeeds, 0.5.53). One renewed less than RENEW_FRESH_MS ago waits; WATCH_MS is how long a watch lasts.
// (0.6.56) 25 at a time (was 10): 2,500 quota units a second at most, a sixth of the project's per-minute allowance.
// (0.6.281) A watched mailbox with no Gmail notification for QUIET_MS has its sync position read forward (refreshQuietMailboxes):
// Gmail keeps a mailbox's list of changes about a week, and a mailbox whose Inbox didn't change for that long (a holiday, a
// leave) "fell behind" on its next email. Looked for at most once every QUIET_PASS_MS, continued each hour until done.
const QUIET_MS = 3 * 24 * 60 * 60 * 1000, QUIET_PASS_MS = 20 * 60 * 60 * 1000, QUIET_PARALLEL = 10;
const RENEW_PARALLEL = 25, RENEW_BUDGET_MS = 95 * 1000, RENEW_FRESH_MS = 12 * 60 * 60 * 1000, WATCH_MS = 7 * 24 * 60 * 60 * 1000;
// (0.6.56) The mailboxes a run didn't get to are saved (state watchQueue), so the hourly runs continue them without reading
// the directory and every mailbox's record again (a district of 12,000: about 25 directory pages and 12,000 records,
// which used most of the hourly run's 45 seconds). Up to WATCH_QUEUE_MAX addresses (a state document holds 1 MiB); a
// larger remainder, or a queue older than a day or for another scope, is read from the directory again.
const WATCH_QUEUE_MAX = 15000, WATCH_QUEUE_MS = 24 * 60 * 60 * 1000;
// A day in UTC, kept for callers outside the service. The daily counters' key is the day in the
// organization's time zone (this.dayOf, 0.5.27).
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
const hourOf = (ms) => new Date(ms).toISOString().slice(0, 13);
// The Message-ID header without its angle brackets: what Google Workspace's Email log search and the
// security investigation tool look an email up by.
const messageIdOf = (v) => String(v || '').trim().replace(/^<|>$/g, '').slice(0, 300);
// The address in a From header ("Name <a@b>" or "a@b").
const addressOf = (from) => { const m = /<([^<>@\s]+@[^<>\s]+)>/.exec(String(from || '')); return (m ? m[1] : String(from || '').trim()).toLowerCase(); };
// The AI's answer as a record keeps it: the score, the model, the sentences that weighed most (unless
// STORE_AI_QUOTES=off), and why there is no score (an email in a language the model doesn't read).
function aiRecord(ai, cfg) {
    if (!ai) return null;
    const out = { probability: ai.probability, ...(typeof ai.spam === 'number' ? { spam: ai.spam } : {}), model: ai.model,
        reasons: cfg.storeAiQuotes ? (ai.reasons || []).map(r => ({ sentence: String(r.sentence).slice(0, 160), facts: !!r.facts })) : [] };
    if (ai.skipped) { out.skipped = ai.skipped; out.language = ai.language || null; }
    return out;
}

// At most n at once; the others wait their turn, first come first served.

// (0.6.129) What a Spam senders entry matches: 'verified' (an entry without match: every entry before 0.6.129), 'unverified'
// or 'both' (the comment at spamSenderList's state). spamMatchCovers: whether it covers mail Gmail verified (DMARC) or not.
const spamMatchOf = (e) => (e && (e.match === 'unverified' || e.match === 'both') ? e.match : 'verified');
const spamMatchCovers = (e, verified) => { const m = spamMatchOf(e); return m === 'both' || m === (verified ? 'verified' : 'unverified'); };


// (0.6.130) DMARC exceptions (Settings → Sender lists → DMARC exceptions): an admin's deliberate exception for one exact
// address whose mail fails Gmail's DMARC check (a vendor's notifications sent through a service the vendor never set up
// for its domain). It is pinned to what the email it was made from proved instead: a DKIM signature that passed for one
// domain, or SPF passing for one envelope domain. Later mail from that address with the same proof counts as verified
// (facts.auth.dmarc 'pass', facts.auth.dmarcException saying so); a forged copy lacks the proof and is judged as before.
// Every other check still runs (rules, AI, links, threat lists). A pin on a shared sending service (anyone with an account
// there passes its DKIM or SPF) is marked shared: it still counts as verified for the checks, but never makes the sender
// a Trusted sender (viaSharedException).
const SHARED_SENDING = ST.SHARED_SENDING;   // (0.6.273) kept in src/standing.js, which the DMARC habit shares it with
const sharedSending = (d) => { const x = String(d || '').toLowerCase(); return SHARED_SENDING.some(s => x === s || x.endsWith('.' + s)); };
// The proof an email carries besides DMARC, kept on its record: the domains whose DKIM signature passed, and SPF's
// envelope domain when SPF passed. (Domains of mail services, not people.)
const authProofOf = (a) => {
    if (!a) return {};
    const out = {};
    if (a.dkim === 'pass' && (a.dkimDomains || []).length) out.dkimDomains = a.dkimDomains.slice(0, 5).map(d => String(d).toLowerCase());
    if (a.spf === 'pass' && a.spfDomain) out.spfDomain = String(a.spfDomain).toLowerCase();
    if (a.dmarcException) out.dmarcException = a.dmarcException;
    return out;
};
// The pin an exception would use for an email's auth: its DKIM domain (one not of a shared service first), else its SPF
// domain; { kind, domain, shared } or null when nothing passed.
function dmarcPinOf(a) {
    if (!a) return null;
    const dk = a.dkim === 'pass' ? (a.dkimDomains || []).map(d => String(d).toLowerCase()) : [];
    const own = dk.find(d => !sharedSending(d));
    if (own) return { kind: 'dkim', domain: own, shared: false };
    if (a.spf === 'pass' && a.spfDomain && !sharedSending(a.spfDomain)) return { kind: 'spf', domain: String(a.spfDomain).toLowerCase(), shared: false };
    if (dk.length) return { kind: 'dkim', domain: dk[0], shared: true };
    if (a.spf === 'pass' && a.spfDomain) return { kind: 'spf', domain: String(a.spfDomain).toLowerCase(), shared: true };
    return null;
}
const pinHolds = (a, pin) => !!(a && pin && (pin.kind === 'dkim' ? a.dkim === 'pass' && (a.dkimDomains || []).some(d => String(d).toLowerCase() === pin.domain)
    : a.spf === 'pass' && String(a.spfDomain || '').toLowerCase() === pin.domain));
const DMARC_EXCEPTIONS_MAX = 500;
const viaSharedException = (facts) => !!(facts && facts.auth && facts.auth.dmarcException && facts.auth.dmarcException.shared);

class Slots {
    constructor(n) { this.free = n; this.waiting = []; }
    async run(fn) {
        if (this.free > 0) this.free--; else await new Promise(r => this.waiting.push(r));
        try { return await fn(); } finally { const next = this.waiting.shift(); if (next) next(); else this.free++; }
    }
}
// Emails downloaded and checked at once per instance (the worker takes 32 requests at once, most of them
// notifications with nothing new), and of those, how many over LARGE_BYTES (attachments): 12 downloads
// of the largest Gmail sends plus 2 being read fit in the worker's 1 GiB.
const EMAIL_SLOTS = 12, LARGE_SLOTS = 2, LARGE_BYTES = 4 * 1024 * 1024;
// (0.6.6) Re-scans (an admin's button: each reads the email from Gmail and runs every check and the AI again):
// RESCAN_SLOTS at once per instance, at most RESCAN_QUEUE_MAX more waiting, and one email again only
// RESCAN_COOLDOWN_MS after its last re-scan (kept on its record, so every instance knows).
const RESCAN_SLOTS = 2, RESCAN_QUEUE_MAX = 8, RESCAN_COOLDOWN_MS = 30 * 1000;
// (0.6.209) The most of an email's original sent to the page (an email with large attachments is cut there: the rest is
// their encoded content).
const ORIGINAL_MAX = 3 * 1024 * 1024;
// (0.6.7) Switching the service off (stopAll): Gmail told STOP_PARALLEL mailboxes at a time, within STOP_BUDGET_MS.
const STOP_PARALLEL = 10, STOP_BUDGET_MS = 80 * 1000;
// Runs fn over items, n at a time, until stop() says so.
async function pool(items, n, fn, stop = () => false) {
    let i = 0;
    const worker = async () => { while (i < items.length && !stop()) { const item = items[i++]; await fn(item); } };
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
}
// (0.6.67) A record someone already decided on: an admin's answer (or Not sure), its reader's own move, a brake's hold
// waiting for an admin, an admin's Keep in Review → Promotional, or its reader's report with Gmail's Report phishing. The
// re-checks (after an update, a list, an hour, a day) never judge it again.
const settled = (r) => !!r && (r.falseAlarm != null || !!r.markedBy || !!r.unclear || !!r.userPlaced || !!r.held || !!r.promoKept || !!r.userReported);
// (0.6.176) Answered only by the service itself (a remembered answer, a released campaign, a near copy's answer: autoAnswered),
// with no person's decision since: the re-checks still look at it, and strong evidence found later (a phishing list, a
// dangerous link) outweighs the answer it repeated. An admin's own answer clears autoAnswered (mark).
const autoOnly = (r) => !!r && !!r.autoAnswered && !r.unclear && !r.userPlaced && !r.held && !r.promoKept && !r.userReported;
const reviewed = (r) => settled(r) && !autoOnly(r);
// (0.6.59) What the service took a record for, in a few words (Remembered answers' "Was" column).
function verdictOf(rec) {
    if (!rec) return 'unknown';
    if (rec.trigger === 'spam') return rec.action === 'move' ? 'Spam (moved)' : 'Spam';
    if (rec.action === 'move') return 'Phishing (moved)';
    if (rec.action === 'would-move') return 'Phishing (would move)';
    if (rec.action === 'flag') return 'Suspicious';
    if (rec.action === 'promo') return 'Promotional';
    return 'Not flagged';
}
// (0.6.159) A near-copy answer in words: "it.madeup@… answered a near copy (93% alike) Phishing on 2026-12-03".
const ANSWER_WORDS = { safe: 'Safe', phishing: 'Phishing', spam: 'Spam' };
const nearWhy = (a) => `${a.by} answered a near copy of it (${a.alike}% alike, from the same sender) ${ANSWER_WORDS[a.answer] || a.answer}${a.answeredAt ? ` on ${new Date(a.answeredAt).toISOString().slice(0, 10)}` : ''}`;
// What a record answered by itself carries: the answer, who gave it (the admin whose answer it repeats) and how. A near-copy
// answer can be undone like an admin's (Undo, within UNDO_MS: back in Review, back in the Inbox if it was moved).
function autoAnswerFields(a, now) {
    if (a.kind !== 'near') return { falseAlarm: true, markedBy: a.by, autoAnswered: { kind: a.kind, at: now } };
    return { falseAlarm: a.answer === 'safe', spam: a.answer === 'spam', markedBy: a.by,
        autoAnswered: { kind: 'near', at: now, answer: a.answer, alike: a.alike, answeredAt: a.answeredAt || null, answeredKey: a.key || null, id: a.id || null },
        undo: { at: now, by: 'a near-copy answer', falseAlarm: null, spam: false, unclear: false, markedBy: null, state: 'inbox' } };
}
// Sender addresses are remembered as a hash only (as the extension's senderHistoryKey).
const senderHash = (address) => crypto.createHash('sha256').update(String(address || '').toLowerCase()).digest('hex').slice(0, 16);
const recordKey = (user, messageId) => `${user}|${messageId}`;

// Emails of one campaign share a sender domain and a subject once numbers, the recipient's name and
// spacing are taken out ("Invoice 4471 for alex" ~ "Invoice 9920 for sam").
function campaignOf(senderDomain, subject, user) {
    const local = String(user || '').split('@')[0].toLowerCase();
    let s = String(subject || '').toLowerCase().normalize('NFKC');
    // The recipient's mailbox name and its parts ("rowan.mockley", "rowan", "mockley").
    for (const part of [local, ...local.split(/[._-]+/)].filter(p => p.length >= 3)) s = s.split(part).join('');
    s = s.replace(/^(re|fw|fwd)\s*:\s*/g, '').replace(/[0-9]+/g, '#').replace(/[^\p{L}#]+/gu, ' ').trim().slice(0, 120);
    const key = crypto.createHash('sha256').update(`${senderDomain}|${s}`).digest('hex').slice(0, 12);
    return { key, label: `${senderDomain}: ${s || '(no subject)'}`.slice(0, 160) };
}

// (0.6.67) What Google refusing an Admin SDK read means, and what to do: { why, fix }. A refused token: the scope isn't on the
// service's domain-wide delegation entry; (Alert Center) the API isn't turned on; a 401/403: the admin's role lacks the
// privilege. Gmail's logs (0.5.39, Settings → Link clicks) and the Alert Center (0.6.60, Settings → User reports) say which.
const DELEGATION = 'Admin console → Security → Access and data control → API controls → Manage Domain Wide Delegation → the service\'s client ID → Edit: add';
function googleProblem(e, admin, g) {
    const msg = String((e && e.message) || e || '');
    if (/token for .*(unauthorized_client|access_denied|invalid_grant)|domain-wide delegation set up/i.test(msg)) return {
        why: `Google didn't give the service access to ${g.what}: the scope ${g.scope} isn't on its domain-wide delegation entry (or the account doesn't exist).`,
        fix: `${DELEGATION} https://www.googleapis.com/auth/${g.scope} to the line, then Authorize. Test again in a few minutes.` };
    if (g.disabled && /SERVICE_DISABLED|has not been used in project|is disabled/i.test(msg)) return g.disabled;
    if (g.denied.test(msg)) return { why: g.deniedWhy(admin), fix: g.deniedFix(admin) };
    return { why: `Google answered: ${msg.replace(/\s+/g, ' ').slice(0, 200)}`, fix: g.doc };
}
const REPORTS_PROBLEM = { what: 'Gmail\'s logs', scope: 'admin.reports.audit.readonly', doc: 'docs/INSTALL.md, "Link clicks".', denied: /not authorized to read activity records|HTTP 40[13]\b/i,
    deniedWhy: (a) => `${a} isn't allowed to read Google's activity reports: its admin role doesn't have the Reports privilege.`,
    deniedFix: (a) => `Admin console → Account → Admin roles → the role ${a} has (the directory admin's is "SPRUCE group reader") → Privileges → Admin console privileges → tick Reports → Save. Test again in a few minutes (role changes take a little while).` };
const ALERTS_PROBLEM = { what: 'its Alert Center', scope: 'apps.alerts', doc: 'docs/INSTALL.md, "User reports".', denied: /HTTP 40[13]\b|permission|not authorized/i,
    disabled: { why: 'The Alert Center API isn\'t turned on in the service\'s Google Cloud project.', fix: 'Run deploy/install.sh again (Settings → Update can\'t: it turns on alertcenter.googleapis.com), or in Cloud Shell: gcloud services enable alertcenter.googleapis.com. Test again in a few minutes.' },
    deniedWhy: (a) => `${a} (DIRECTORY_ADMIN) isn't allowed to read the Alert Center: its admin role doesn't have the Alert Center privilege.`,
    deniedFix: (a) => `Admin console → Account → Admin roles → the role ${a} has (SPRUCE group reader) → Privileges → Admin console privileges → Security → Alert Center → tick View access → Save. Test again in a few minutes (role changes take a little while).` };
const reportsProblem = (e, admin) => googleProblem(e, admin, REPORTS_PROBLEM);
const alertsProblem = (e, admin) => googleProblem(e, admin, ALERTS_PROBLEM);

// The new entries of the lists' downloads, taken out of feeds.sync's answer (they don't go into the
// hourly job's response or the dashboard's): [{ name, kind, entries }].
function takeAdded(out) {
    const added = [];
    for (const f of (out && out.feeds) || []) {
        // (0.6.170) Server addresses are looked for in delivered mail only for Lumu's (they count in the headers, header-intel.js;
        // ThreatFox's only show on the delivering server, at weight 0: re-checking for them would change nothing)
        if (Array.isArray(f.added)) { if (f.added.length && (f.kind !== 'ip' || f.id === 'lumuips')) added.push({ name: f.name, kind: f.kind, entries: f.added }); f.added = f.added.length; }
    }
    return added;
}

// "Watching 3 mailboxes. spruce-pilot@…: 5 entries, 3 people watched; left out: 1 not active, 1 outside
// your domains (elsewhere.example). 1 couldn't be watched (see the error)."
function watchSummary({ ok, failed, stopped, groups, extra, ou, orgDomains, renewed = null, left = 0, domain = null }) {
    const n = (k, one, many = `${one}s`) => `${k} ${k === 1 ? one : many}`;
    const parts = [`Watching ${n(ok, 'mailbox', 'mailboxes')}.`];
    if (renewed !== null && left) parts.push(`Renewed now: ${renewed}${left ? `; ${left} more within the next hours (each hourly run continues; a watch lasts 7 days; new mailboxes and the oldest watches first)` : ''}.`);
    if (domain !== null) parts.push(`The whole domain (Settings → Mailboxes): ${n(domain, 'active mailbox', 'active mailboxes')} of ${orgDomains.join(', ')} in the directory.`);
    for (const g of groups) {
        const out = [];
        if (g.inactive) out.push(`${g.inactive} not active (suspended or archived)`);
        if (g.outside) out.push(`${g.outside} outside your domains (${g.outsideDomains.join(', ')}; ORG_DOMAINS is ${orgDomains.join(', ')})`);
        if (g.everyone) out.push(`${n(g.everyone, '"all users in the organization" entry', '"all users in the organization" entries')}, which ${g.everyone === 1 ? "isn't" : "aren't"} expanded: add people or groups instead`);
        parts.push(`${g.group}: ${n(g.entries, 'entry', 'entries')}${g.groups ? ` (${n(g.groups, 'group')} inside it, whose members are listed too)` : ''}, ${n(g.people, 'person', 'people')} to watch${out.length ? `; left out: ${out.join(', ')}` : ''}.`);
    }
    if (ou) parts.push(`Plus the users of ${ou}.`);
    if (extra) parts.push(`Plus ${n(extra, 'address', 'addresses')} from PILOT_USERS.`);
    if (failed) parts.push(`${n(failed, 'mailbox', 'mailboxes')} couldn't be watched (see the errors).`);
    if (stopped) parts.push(`Stopped watching ${n(stopped, 'mailbox', 'mailboxes')} no longer ${domain !== null ? 'in the domain' : 'in the pilot'}.`);
    return parts.join(' ');
}

// --- The policy settings an admin can change on the dashboard (Settings, with the project ID) ----------
// The settings in POLICY_KEYS (the mode, the AI lines, the optional services, the allowlists, the brake
// (0: automatic), the time zone, how long records are kept, who is watched…) come from deploy/settings.env
// (the services' environment). A change on the dashboard is kept in Firestore (state/policy-<key>: { value, env, before,
// by, at }) and applies to every instance within POLICY_REFRESH_MS. It records the settings.env value it
// replaced (env): when settings.env later has another value for the same setting (changed, then
// install.sh), that one is newer and applies. The most recent change wins, wherever it was made.
// (0.6.193) The sub-labels of SPRUCE/Moved: what a moved email was classified as.
const MOVED_CLASSES = require('./labels').MOVED_SUBLABELS;   // before 0.6.266: SPRUCE/Moved's sub-labels, still taken off
const POLICY_KEYS = ['yaraScan', 'mode', 'aiThreshold', 'aiSuspicious', 'aiScansInside', 'aiMovesInside', 'safeBrowsing', 'spamhaus', 'abusech', 'lumu', 'suspiciousLabel', 'ignoreSuspicious', 'senderStanding', 'recheck', 'brakePerHour', 'timeZone', 'allowDomains', 'allowAddresses', 'allowLinkDomains', 'retentionDays', 'watchScope', 'releasesRepo', 'modelRepo', 'strictSpam', 'recheckAfterUpdateHours', 'followLinks', 'nearCopyAnswers', 'landingPage', 'certWatch', 'answersLogDays', 'pictureChecks', 'adultPictures', 'trashAi', 'trashAiKinds', 'trashRules', 'trashKinds', 'labels'];
// (0.6.95) How far back an update's re-check goes (Settings → Policy): off, or these many hours.
const UPDATE_RECHECK_HOURS = [0, 6, 12, 24, 48, 72];
const LIST_KEYS = ['allowDomains', 'allowAddresses', 'allowLinkDomains'];
// (0.6.59; 0.6.65) Settings → Policy → Skip review (policy.js strictWhy).
const L = require('./labels');
const TRASH_AI_WORDS = { phishing: 'phishing', spam: 'spam', adult: 'adult content and sextortion' };
const TRASH_WORDS = { lists: 'threat lists and dangerous links', spam: 'spam', adult: 'adult content and sextortion' };
const STRICT_WORDS = { 'forged-headers': 'forged headers', 'spam-headers': 'spam headers', 'sender-listed': 'sender on a threat list', 'dmarc-fail': 'failed sender check', 'dmarc-missing': 'no DMARC', 'dangerous-links': 'dangerous links' };
const MAX_ALLOWED = 500;
// (0.6.59) Spam learning: the longest run, and how sure the AI's spam answer must be (outside promotional mail).
const SPAM_LEARN_MAX_DAYS = 30, SPAM_LEARN_SURE = 0.99;
// (0.6.63; one table since 0.6.67) The two brakes: the domain-wide one, and spam's own (trigger 'spam' counts only there).
// state: on while set; resumedAt: when an admin last resumed (a new hourly counter); counter: the moveCounts bucket's prefix;
// held: the record's tag for what it held.
const BRAKES = {
    all: { state: 'brake', resumedAt: 'brakeResumedAt', counter: '', held: 'brake', alert: 'brake', heldWords: 'the brake is on', what: 'Moving', heldWhat: 'emails',
        alertText: (count, limit) => `${count} emails were moved within the hour (limit ${limit}). Moving has stopped in every mailbox: from now on, emails that would be moved stay in the Inbox, like any other email, until an admin resumes on the dashboard (Today), which can also move them then.` },
    spam: { state: 'spamBrake', resumedAt: 'spamBrakeResumedAt', counter: 'spam|', held: 'spam-brake', alert: 'spam-brake', heldWords: 'moving spam is paused, its own brake is on', what: 'Moving spam', heldWhat: 'spam emails',
        alertText: (count, limit) => `${count} emails were moved as spam within the hour (spam's own limit: ${limit}). Moving spam has stopped in every mailbox until an admin resumes it on the dashboard (Today). Phishing is still moved as usual. If a sender on Spam senders or Spam learning sent this much, that may be expected; if the AI's spam answer did, look at what it moved first.` }
};
// (0.6.60) The Alert Center's alert type for Gmail's "Report phishing" (source "Gmail phishing", data MailPhishing).
const USER_REPORT_TYPE = 'User reported phishing';
const DOMAIN_RE = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// A list as kept: lower case, no repeats, sorted (from a list, or text with one entry per line or
// separated by commas or semicolons: an entry with a space in it is reported whole).
const asList = (v) => [...new Set((Array.isArray(v) ? v : String(v || '').split(/[\r\n,;]+/)).map(x => String(x).trim().toLowerCase()).filter(Boolean))].sort();
const POLICY_REFRESH_MS = 30 * 1000;
const NEW_MAILBOX_DAYS = 30;   // (0.6.96) youngMailbox
const IMPORTED_DAYS = 8;       // (0.6.97) checkMessageNow: older mail added to a mailbox was imported, not delivered
const MIN_KEEP_DAYS = 14, MAX_KEEP_DAYS = 365;   // retentionDays (config.js says the same)
// Marks a configuration whose envPolicy was taken here (Service's constructor), so it is taken only once.
const OWN_ENV = Symbol('envPolicy of this configuration');
// Two values of one setting are the same: lists in any order or spelling, numbers as numbers (a number
// from settings.env may be text).
const sameSetting = (a, b) => (Array.isArray(a) || Array.isArray(b) ? asList(a).join(',') === asList(b).join(',')
    : typeof a === 'number' || typeof b === 'number' ? Number(a) === Number(b) : String(a) === String(b));
// (0.5.73) Domains that can't be allowed link domains: sites where anyone can put up a page (a phishing page there
// is listed as its own subdomain, so allowing the platform would hide all of them), link shorteners (any address
// behind them), and suffixes under which anyone registers (co.uk). The big brands' own domains (google.com) and
// personal mail services are never listed whole anyway (feeds.js sanitize), and cloud-storage hosts only page by
// page (vendor/spruce/shared.js cloudStoragePage). This guards what an admin types; it judges no email.
const OPEN_HOSTING = require('./engine/gap-signs').OPEN_HOSTING;   // (0.6.275) kept with the user-page-lure sign
function linkDomainRefused(x, E) {
    const reg = E.registrableDomain(x) || x;
    if (OPEN_HOSTING.has(x) || OPEN_HOSTING.has(reg)) return x === reg || OPEN_HOSTING.has(x) ? `${x} hosts other people's sites: a phishing page there is listed by its own address, and allowing ${x} would hide all of them.`
        : `${x} is a site on ${reg}, where anyone can put up a page: its links are judged as they are found.`;
    if (E.publicShorteners.includes(x) || E.publicShorteners.includes(reg)) return `${x} is a link shortener: allowing it would let any address behind its links through.`;
    if (/^(co|com|net|org|gov|edu|ac|ne|or|go|gob|nic|mil|sch)\.[a-z]{2}$/.test(x) || !x.includes('.')) return `${x} is a suffix many sites share, not one site.`;
    if (E.isPersonalMailDomain(reg) || E.PROTECTED_DOMAINS.has(reg)) return `${x} is never listed whole by the phishing lists (only single pages are), so there is nothing to allow.`;
    try { if (E.cloudStoragePage(`https://${x}/x`)) return `${x} is a cloud-storage host, where anyone can put up a page: the lists match it page by page only, so there is nothing to allow.`; } catch (e) { /* not one */ }
    return '';
}
function validTimeZone(z) { try { new Intl.DateTimeFormat('en-US', { timeZone: z }); return true; } catch (e) { return false; } }
// The value as stored, or an error (status 400) saying what is allowed. now: the settings in force, for
// the checks between them: orgDomains (the organization's own domains, which can't be allowlisted, or a
// staff account taken over would never be moved), and the two AI lines (the suspicious line is never
// above the move threshold).
function policyValue(key, v, now = {}) {
    const orgDomains = Array.isArray(now) ? now : now.orgDomains || [];
    const bad = (msg) => { throw Object.assign(new Error(msg), { status: 400 }); };
    if (LIST_KEYS.includes(key)) {
        const items = asList(v);
        if (items.length > MAX_ALLOWED) bad(`At most ${MAX_ALLOWED} entries.`);
        // (0.6.246) A link site may be *.site.example: its subdomains' listings passed over too (src/link-sites.js).
        if (key === 'allowLinkDomains') {
            const subs = new Set(items.filter(x => x.startsWith('*.')).map(x => x.slice(2)));
            for (let i = items.length - 1; i >= 0; i--) if (subs.has(items[i])) items.splice(i, 1);
        }
        for (const x0 of items) {
            const x = key === 'allowLinkDomains' ? x0.replace(/^\*\./, '') : x0;
            const domain = key === 'allowAddresses' ? x.split('@')[1] || '' : x;
            if (key === 'allowAddresses' && !/^[^\s@]+@[^\s@]+$/.test(x)) bad(`"${x.slice(0, 80)}" isn't an email address.`);
            if (!DOMAIN_RE.test(domain)) bad(`"${x.slice(0, 80)}" isn't a domain${key === 'allowAddresses' ? ' at the end of an address' : ''}.`);
            if (key === 'allowDomains' && orgDomains.some(d => x === d || x.endsWith(`.${d}`) || d.endsWith(`.${x}`))) bad(`${x} is your organization's own domain: it can't be on Trusted senders, or a staff account taken over would never be moved. Add single addresses instead.`);
            if (key === 'allowLinkDomains') {
                if (orgDomains.some(d => x === d || x.endsWith(`.${d}`) || d.endsWith(`.${x}`))) bad(`${x} is your organization's own domain: the phishing lists already flag its links only by the exact page listed, never the whole site.`);
                const why = linkDomainRefused(x, spruce.load());
                if (why) bad(why);
            }
        }
        return items;
    }
    if (key === 'releasesRepo' || key === 'modelRepo') {
        const s = String(v === null || v === undefined ? '' : v).trim();
        const why = repos.problem(s);
        if (why) bad(`${key === 'releasesRepo' ? 'The release repository' : 'The model repository'}: ${why}`);
        return s;
    }
    if (key === 'mode') return v === 'monitor' || v === 'enforce' ? v : bad('The mode is monitor or enforce.');
    if (key === 'strictSpam') {
        const items = asList(v);
        const wrong = items.filter(x => !strictKinds([x]).length);
        return wrong.length ? bad(`Skip review takes ${STRICT_KINDS.join(', ')} (or none).`) : strictKinds(items);
    }
    if (key === 'watchScope') return v === 'pilot' || v === 'domain' ? v : bad('Who is checked is the pilot or the whole domain.');
    if (key === 'senderStanding') { const t = String(v || '').trim().toLowerCase(); return ['off', 'show', 'on'].includes(t) ? t : bad('Sender standing is off, show or on.'); }
    // (0.6.159) Near-copy answers: all (Mark safe, Phishing and Spam carry), not-safe (Phishing and Spam only) or off.
    if (key === 'adultPictures') { const t = String(v || '').trim().toLowerCase(); return ['off', 'on'].includes(t) ? t : bad('Adult pictures are off or on.'); }
    if (key === 'pictureChecks') { const t = String(v || '').trim().toLowerCase(); return ['quick', 'full'].includes(t) ? t : bad('Picture checks are quick or full.'); }
    if (key === 'nearCopyAnswers') { const t = String(v || '').trim().toLowerCase(); return ['all', 'not-safe', 'off'].includes(t) ? t : bad('Near-copy answers are all, not-safe (Phishing and Spam only) or off.'); }
    // (0.6.111) Follow links: off, short (short links only) or all; true/false as on (short) and off.
    if (key === 'followLinks') { if (v === true) return 'short'; if (v === false) return 'off'; const t = String(v || '').trim().toLowerCase(); return ['off', 'short', 'all'].includes(t) ? t : bad('Follow links is off, short (short links only) or all.'); }
    const pc = (x) => `${Math.round(Number(x) * 1000) / 10}%`;
    if (key === 'aiThreshold') {
        const n = Number(v), floor = typeof now.aiSuspicious === 'number' ? now.aiSuspicious : 0.5;
        return Number.isFinite(n) && n > 0.5 && n >= floor && n <= 1 ? Math.round(n * 1000) / 1000
            : bad(`The AI move threshold is from the suspicious line (${pc(floor)}) to 100%. To go lower, lower the suspicious line first.`);
    }
    // (0.6.264) Send to Trash: the AI's line starts at the move line and only goes up from it (a later, higher move line
    // raises it in force: policy.js trashLine); 0 or off turns it off. A rules score from the move line (5); kinds from TRASH_KINDS.
    if (key === 'trashAi') {
        if (v === false || v === null || /^\s*(off|0)?\s*$/i.test(String(v))) return 0;
        const n = Number(v), floor = typeof now.aiThreshold === 'number' ? now.aiThreshold : 0.9;
        return Number.isFinite(n) && n >= floor && n <= 1 ? Math.round(n * 1000) / 1000
            : bad(`The AI's Trash line starts at the AI move level (${pc(floor)}) and goes up to 100%, or is off. Mail the AI scores below the move level isn't moved at all.`);
    }
    if (key === 'trashRules') {
        if (v === false || v === null || /^\s*(off|0)?\s*$/i.test(String(v))) return 0;
        const n = Number(v);
        return Number.isInteger(n) && n >= TRASH_RULES_MIN && n <= TRASH_RULES_MAX ? n
            : bad(`The rules' Trash score is a whole number from ${TRASH_RULES_MIN} (where the rules move mail) to ${TRASH_RULES_MAX}, or off.`);
    }
    if (key === 'labels') {
        const items = asList(v), wrong = items.filter(x => !L.LABEL_KINDS.includes(String(x).toLowerCase()));
        return wrong.length ? bad(`Gmail labels are ${L.LABEL_KINDS.join(', ')} (or none).`) : L.labelList(items);
    }
    if (key === 'trashAiKinds') {
        const items = asList(v), wrong = items.filter(x => !TRASH_AI_KINDS.includes(String(x).toLowerCase()));
        if (wrong.length) return bad(`The AI's Trash line applies to ${TRASH_AI_KINDS.join(', ')}.`);
        const out = trashAiKinds(items, false);
        return out.length ? out : bad('Choose at least one kind for the AI\'s Trash line (or turn the line off).');
    }
    if (key === 'trashKinds') {
        const items = asList(v), wrong = items.filter(x => !TRASH_KINDS.includes(String(x).toLowerCase()));
        return wrong.length ? bad(`Send to Trash takes ${TRASH_KINDS.join(', ')} (or none).`) : trashKinds(items);
    }
    if (key === 'aiSuspicious') {
        const n = Number(v), ceiling = typeof now.aiThreshold === 'number' ? now.aiThreshold : 1;
        return Number.isFinite(n) && n >= 0.5 && n <= ceiling ? Math.round(n * 1000) / 1000
            : bad(`The AI suspicious line is from 50% to the move threshold (${pc(ceiling)}). To go higher, raise the move threshold first.`);
    }
    if (key === 'aiScansInside' || key === 'aiMovesInside' || key === 'safeBrowsing' || key === 'spamhaus' || key === 'abusech' || key === 'lumu' || key === 'suspiciousLabel' || key === 'ignoreSuspicious' || key === 'recheck' || key === 'landingPage' || key === 'certWatch' || key === 'yaraScan') {
        if (v === true || v === false) return v;
        const t = String(v).trim().toLowerCase();
        return ['on', 'true', 'yes', '1'].includes(t) ? true : ['off', 'false', 'no', '0'].includes(t) ? false
            : bad({ yaraScan: 'The YARA scan of attachments is on or off.', landingPage: 'Landing page is on or off.', certWatch: 'Certificate logs is on or off.', aiScansInside: 'Whether the AI reads mail from inside is on or off.', aiMovesInside: 'Whether the AI alone moves mail from inside is on or off.', safeBrowsing: 'Google Safe Browsing is on or off.', suspiciousLabel: 'The Suspicious label is on or off.', ignoreSuspicious: 'Ignore suspicious is on or off.', recheck: 'Re-checking delivered mail is on or off.', spamhaus: 'Spamhaus is on or off.', abusech: 'abuse.ch is on or off.', lumu: 'Lumu is on or off.' }[key]);
    }
    // (0.6.222) 'off' (kept as -1): the domain-wide brake is off.
    if (key === 'brakePerHour') { if (/^\s*off\s*$/i.test(String(v)) || Number(v) === -1) return -1; const n = Number(v); return n === 0 || (Number.isInteger(n) && n >= 10 && n <= 100000) ? n : bad('The brake is automatic, off, or a whole number of moves an hour from 10 to 100,000.'); }
    if (key === 'timeZone') { const z = String(v || '').trim(); return z && validTimeZone(z) ? z : bad('The time zone is an IANA name, for example America/New_York.'); }
    if (key === 'retentionDays') { const n = Number(v); return Number.isInteger(n) && n >= MIN_KEEP_DAYS && n <= MAX_KEEP_DAYS ? n : bad(`Records are kept a whole number of days, from ${MIN_KEEP_DAYS} to ${MAX_KEEP_DAYS}.`); }
    if (key === 'recheckAfterUpdateHours') { const n = Number(v); return UPDATE_RECHECK_HOURS.includes(n) ? n : bad('The re-check after an update goes back 0 (off), 6, 12, 24, 48 or 72 hours.'); }
    // (0.6.164) How long the answers log keeps each answer for Health → Proposed weights (src/answers-log.js).
    if (key === 'answersLogDays') { const n = answersLog.validDays(v); return n !== null ? n : bad(`Answers are kept for Proposed weights a whole number of days, from ${answersLog.MIN_DAYS} to ${answersLog.MAX_DAYS}.`); }
    return bad('That setting can\'t be changed on the dashboard.');
}
// (0.6.264) Send to Trash in force, in a sentence (Activity, after a change).
function trashSummary(cfg) {
    const parts = [], line = trashLine(cfg), kinds = trashKinds(cfg.trashKinds);
    if (line) parts.push(`the AI scores ${Math.round(line * 1000) / 10}% or more (${trashAiKinds(cfg.trashAiKinds).map(k => TRASH_AI_WORDS[k]).join(', ')})`);
    if (Number(cfg.trashRules)) parts.push(`the rule checks score ${cfg.trashRules} or more`);
    for (const k of kinds) parts.push(TRASH_WORDS[k]);
    if (!parts.length) return 'nothing goes to the Trash; moved mail goes to Spam.';
    return `outside mail that is moved goes to its reader's Trash instead of Spam when ${parts.join('; ')}${cfg.mode === 'enforce' ? '' : ' (monitor mode: recorded as "would be trashed", nothing moved)'}. Gmail empties the Trash after 30 days; Release brings an email back.`;
}
function policyWords(key, v) {
    if (LIST_KEYS.includes(key)) { const l = asList(v); return l.length ? (l.length > 5 ? `${l.length} entries` : l.join(', ')) : 'none'; }
    if (key === 'mode') return v === 'enforce' ? 'enforce' : 'monitor';
    if (key === 'strictSpam') { const l = strictKinds(v); return l.length ? l.map(x => STRICT_WORDS[x] || x).join(', ') : 'off'; }
    if (key === 'releasesRepo' || key === 'modelRepo') return String(v || '').trim() ? repos.shown(v) : 'not set';
    if (key === 'watchScope') return v === 'domain' ? 'the whole domain' : 'the pilot';
    if (key === 'senderStanding') return v === 'on' ? 'on' : v === 'off' ? 'off' : 'show only';
    if (key === 'adultPictures') return v === 'on' ? 'on' : 'off';
    if (key === 'pictureChecks') return v === 'full' ? 'full (every picture read for QR codes and words)' : 'quick (QR codes first)';
    if (key === 'nearCopyAnswers') return v === 'off' ? 'off' : v === 'not-safe' ? 'Phishing and Spam answers only' : 'all answers';
    if (key === 'followLinks') return v === 'all' ? 'all links' : v === 'short' ? 'short links only' : 'off';
    if (key === 'aiThreshold' || key === 'aiSuspicious') return `${Math.round(Number(v) * 1000) / 10}%`;
    if (key === 'trashAi') return Number(v) ? `${Math.round(Number(v) * 1000) / 10}%` : 'off';
    if (key === 'trashRules') return Number(v) ? `${Number(v)} points` : 'off';
    if (key === 'labels') { const l = L.labelList(v); return l.length ? l.map(x => L.LABEL_WORDS[x]).join(', ') : 'none'; }
    if (key === 'trashAiKinds') return trashAiKinds(v).map(x => TRASH_AI_WORDS[x]).join(', ');
    if (key === 'trashKinds') { const l = trashKinds(v); return l.length ? l.map(x => TRASH_WORDS[x]).join(', ') : 'none'; }
    if (key === 'brakePerHour') return Number(v) === -1 ? 'off (moving never stops on its own)' : Number(v) ? `${Number(v).toLocaleString('en-US')} moves an hour` : 'automatic (half the watched mailboxes, at least 100)';
    if (key === 'retentionDays' || key === 'answersLogDays') return `${Number(v)} days`;
    if (key === 'recheckAfterUpdateHours') return Number(v) ? (Number(v) % 24 ? `the last ${Number(v)} hours` : `the last ${Number(v) / 24} day${Number(v) === 24 ? '' : 's'}`) : 'off';
    if (key === 'aiScansInside' || key === 'aiMovesInside' || key === 'safeBrowsing' || key === 'spamhaus' || key === 'abusech' || key === 'lumu' || key === 'suspiciousLabel' || key === 'ignoreSuspicious' || key === 'recheck' || key === 'landingPage' || key === 'certWatch' || key === 'yaraScan') return v ? 'on' : 'off';
    return String(v);
}

// (0.6.3) A copy its mailbox's own owner sent: Gmail's SENT label, or the owner's own address with nothing showing it
// was ever delivered (no receiving server's verification, no Received line: mail from anyone else always has both).
// Their own mail, never judged: the AI read a student's sent replies as "outside" mail.
function ownSentCopy(user, msg, facts) {
    if (((msg && msg.labelIds) || []).includes('SENT')) return true;
    const me = String(user || '').toLowerCase();
    return !!me && String((facts && facts.senderAddress) || '').toLowerCase() === me && !(facts && facts.auth) && !/^received:/im.test(String((facts && facts.rawHead) || ''));
}

// (0.6.78) Why a re-check failed, in a few plain words and never with an address (Today's re-check card).
function recheckErrorKind(msg) {
    const t = String(msg || '');
    if (/no answer from Gmail within/.test(t)) return 'Gmail gave no answer';
    if (/signJwt/.test(t)) return 'signing in as the service failed (IAM)';
    let m = /token for [^:]*: HTTP (\d{3})/.exec(t);
    if (m) { const why = (/(invalid_grant|unauthorized_client|access_denied)/.exec(t) || [])[1]; return `Google refused to sign in to the mailbox (HTTP ${m[1]}${why ? `, ${why}` : ''})`; }
    m = /HTTP (\d{3})/.exec(t);
    if (m) return `Gmail answered HTTP ${m[1]}${/failedPrecondition/i.test(t) ? ' (mailbox not available)' : /rateLimit/i.test(t) ? ' (too many requests)' : ''}`;
    if (/abort|timeout/i.test(t)) return 'no answer in time';
    return 'another error';
}

// (0.6.105) A link's registrable domain (for a campaign dismissal's links), or ''.
function linkDomainOf(E, u) {
    try { const h = new URL(String(u || '')).hostname.toLowerCase(); return (E.registrableDomain(h) || h); } catch (e) { return ''; }
}

class Service {
    // statFlushMs: the day's counters of checked emails are added up here and written at most this often
    // (one write for all of them; 0, as in the tests: each at once). The worker uses STAT_FLUSH_MS.
    constructor({ cfg, store, gmail, intel = null, now = () => Date.now(), log = console, waitForOthersMs = WAIT_FOR_OTHERS_MS, statFlushMs = 0, checksLevel = currentChecksLevel }) {
        this.cfg = cfg; this.store = store; this.gmail = gmail; this.intel = intel; this.now = now; this.log = log;
        this.checksLevel = checksLevel;   // (0.5.51) package.json's checksLevel; the tests give another
        this.waitForOthersMs = waitForOthersMs;
        this.statFlushMs = statFlushMs; this.statBuf = new Map(); this.statFlushedAt = Date.now();
        // (0.6.243) Health → Performance: Gmail's slow or busy answers, and where each lookup's answer came from, as the
        // day's counters (numbers only).
        const tally = (field) => { this.count(this.dayOf(this.now()), field).catch(() => {}); };
        if (gmail && typeof gmail === 'object') gmail.onTrouble = (kind) => tally(`gmailTrouble_${kind}`);
        timing.setSink((step, from) => { const f = Perf.reuseField(step, from); if (f) tally(f); });
        // What deploy/settings.env says (the environment), before any change made on the dashboard
        // (loadConfig keeps it; a configuration made by hand, as in the tests, gets it here).
        // A plain copy (Object.assign({}, cfg, { mode })) takes its own values, not the original's.
        if (!Object.isFrozen(cfg) && !cfg[OWN_ENV]) {
            cfg.envPolicy = Object.fromEntries(POLICY_KEYS.map(k => [k, cfg[k]]));
            Object.defineProperty(cfg, OWN_ENV, { value: true });
        }
        this.policyState = {}; this.policyReadAt = 0;
        // Kept per instance, as they never change once known: when each sender was first seen (a hash, as
        // in Firestore), and the campaigns whose alert has been sent.
        this.installedAt = null; this.senderSeen = new Map(); this.alerted = new Set();
        this.mailboxHistory = new MailboxHistory({ gmail, store, now, log });   // (0.6.98) a sender's history from Gmail
        // (0.6.76) Sender standing: clean mail's counts and profiles, added up and written with the day's counters; and each
        // sender's standing as read, for STANDING_CACHE_MS.
        this.standingBuf = new Map(); this.standingCache = new Map();
        this.phoneBuf = new Map(); this.phoneResets = new Set();   // (0.6.267) phone numbers seen in a company's own mail
        // (0.6.85) Campaign copies counted here and not yet written, and the shared counts as read (COPY_CACHE_MS).
        this.copyBuf = new Map(); this.copyParts = new Map();
        this._correspondents = null; this._correspondentsP = null; this.correspondentCache = new Map();
        this.emailSlots = new Slots(EMAIL_SLOTS); this.recheckSlots = new Slots(RECHECK_PARALLEL); this.largeSlots = new Slots(LARGE_SLOTS); this.rescanSlots = new Slots(RESCAN_SLOTS);
    }
    // The day an instant falls on in the organization's time zone (TIME_ZONE, Settings → Policy).
    dayOf(ms) { return A.dayIn(ms, this.cfg.timeZone); }
    // A large email (over LARGE_BYTES) is read and judged LARGE_SLOTS at a time.
    readAndJudge(user, msg, opts) {
        const go = async () => this.judge(user, msg, await this.withDmarcException(await readMessage(msg.raw, { ownDomains: this.cfg.orgDomains })), opts);
        return msg.raw && msg.raw.length > LARGE_BYTES ? this.largeSlots.run(go) : go();
    }
    // A day's counter of checked emails (scanned, moved, …): written at once, or added up and written with
    // the others every statFlushMs (a busy instance writes once every few seconds, not once per email, and
    // a campaign makes no counter document hot). Counts are written on the next email after that, and when
    // the instance stops (flushStats, from server.js).
    async count(day, field) {
        if (!this.statFlushMs) return this.store.incStat(day, field);
        const k = `${day}|${field}`;
        this.statBuf.set(k, (this.statBuf.get(k) || 0) + 1);
        if (Date.now() - this.statFlushedAt >= this.statFlushMs) await this.flushStats();
    }
    // (0.6.253) A counter by hour of the day (Health → Performance, By hour): prefix + the hour in the organization's time zone.
    async countHour(prefix) {
        const t = this.now();
        return this.count(this.dayOf(t), `${prefix}${Perf.hourIn(t, this.cfg.timeZone)}`).catch(() => {});
    }
    // (0.6.253) A new worker instance readies what the first emails would otherwise wait for, before it takes any (server.js:
    // Cloud Run's startup probe asks /healthz until then): the threat lists, Google's Safe Browsing lists, the Tranco list,
    // the AI model, and one made-up email from inside judged as "Check an email" judges (nothing stored or moved; its lookups count in Performance → Answers reused),
    // which reads the staff names, sender lists and other shared settings this instance keeps. Never fails: what couldn't be
    // read is read on the first email, as before. → how long it took, in ms.
    async warm() {
        const started = Date.now();
        const i = this.intel || {};
        const quiet = (p) => Promise.resolve().then(p).catch(() => null);
        await Promise.all([
            quiet(() => i.feeds && i.feeds.ready()),
            quiet(() => i.sbLists && this.cfg.safeBrowsing && i.sbLists.ready({ any: true })),
            quiet(() => i.tranco && i.tranco.lookupFn()),
            quiet(() => { const E = spruce.load(); return E && E.model && typeof E.model.ready === 'function' ? E.model.ready() : null; })
        ]);
        const own = (this.cfg.orgDomains || [])[0];
        if (own) {
            const raw = [`From: Start-up check <warm-up@${own}>`, `To: warm-up@${own}`, 'Subject: Start-up check', `Date: ${new Date(this.now()).toUTCString()}`,
                `Message-ID: <warm-up-${started}@${own}>`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', '',
                'The service checks this made-up email once as it starts, so the first real ones don\'t wait.', ''].join('\r\n');
            await quiet(() => this.checkPasted(raw));
        }
        return Date.now() - started;
    }
    // (0.6.137) What judges email now (Health → Statistics): this build's version, its checks level and the AI model.
    versionStamp() {
        let model = '';
        try { const E = spruce.load(); model = `${E.modelInfo.name} ${E.modelInfo.version}`; } catch (e) { /* no model loaded */ }
        return { app: PKG_VERSION, checks: this.checksLevel(), model };
    }
    // A day's per-version counter ('vs__<cohort>' checked; 'va_<action>__<cohort>'), and the cohort in the registry
    // (state statCohorts: { key: { checks, model, app: [versions], first, last } }), written at most every 6 hours an
    // instance. Kept with the days' counters: they outlive the records (RETENTION_DAYS).
    async countVersion(day, prefix) {
        const v = this.versionStamp();
        const key = A_cohortKey(v);
        if (!key) return;
        await this.count(day, `${prefix}__${key}`);
        const seen = this.cohortSeen || (this.cohortSeen = new Map());
        const now = this.now();
        if (seen.has(key) && now - seen.get(key) < 6 * 60 * 60 * 1000) return;
        seen.set(key, now);
        try {
            const all = (await this.store.getState('statCohorts')) || {};
            const c = all[key] || { checks: v.checks, model: v.model, app: [], first: now };
            if (!c.app.includes(v.app)) c.app = [...c.app, v.app].slice(-20);
            c.last = now;
            all[key] = c;
            const keys = Object.keys(all);
            if (keys.length > 200) for (const k of keys.sort((a, b) => (all[a].last || 0) - (all[b].last || 0)).slice(0, keys.length - 200)) delete all[k];
            await this.store.setState('statCohorts', all);
        } catch (e) { this.log.error('statistics versions:', e); }
    }
    async flushStats() {
        await this.flushStanding().catch((e) => this.log.error('sender standing:', e));
        await this.flushPhones().catch((e) => this.log.error('phone numbers seen:', e));
        await this.flushCopies().catch((e) => this.log.error('campaign copies:', e));
        if (!this.statBuf.size) return;
        const buf = this.statBuf;
        this.statBuf = new Map(); this.statFlushedAt = Date.now();
        const byDay = new Map();
        for (const [k, n] of buf) { const [day, field] = k.split('|'); byDay.set(day, Object.assign(byDay.get(day) || {}, { [field]: n })); }
        for (const [day, counts] of byDay) {
            try { await this.store.incStats(day, counts); }
            catch (e) {   // kept for the next try
                for (const [f, n] of Object.entries(counts)) this.statBuf.set(`${day}|${f}`, (this.statBuf.get(`${day}|${f}`) || 0) + n);
                this.log.error('writing the day\'s counters:', e);
            }
        }
    }
    // (0.6.76) Sender standing (src/standing.js). Clean mail from a sender Gmail confirmed (DMARC), outside the organization,
    // not a free-mail domain, adds to its sender's history and profile: added up per sender and day here, written with the
    // day's counters (at once when statFlushMs is 0). Only one-way hashes.
    async learnStanding(facts, result, { relay = false, now, day }) {
        if ((this.cfg.senderStanding || 'off') === 'off' || relay || !result || result.inside || result.status !== 'clean' || !result.verified || !facts.auth || facts.auth.dmarc !== 'pass') return;
        const E = spruce.load();
        const reg = ST.senderDomain(E, facts, this.cfg.orgDomains);
        if (!reg) return;
        const key = ST.keyOf(reg), id = `${key}|${day}`;
        const d = this.standingBuf.get(id) || { key, first: now, now, day, n: 0, prof: {} };
        d.n++; d.now = now; d.prof = ST.mergeProfile(d.prof, ST.profileOf(E, facts, result));
        this.standingBuf.set(id, d);
        if (!this.statFlushMs || this.standingBuf.size >= STANDING_BUF_MAX) await this.flushStanding();
    }
    // (0.6.273) A sender's usual DMARC failure (src/standing.js dmarcSetupOf). An email failing that way, with nothing else
    // against it (no other sign worth 2 or more, no flagged link, the AI below its suspicious line), adds to the sender's
    // habit; an email that passes DMARC, or a stricter or removed DMARC record, drops it. Written at once: only mail from
    // such senders (and the one email that ends a habit) writes. Whether or not Sender standing is on: it judges nothing else.
    async learnDmarcHabit(facts, result, standingDoc, { relay = false, now, day }) {
        if (relay || !result || result.inside) return;
        const E = spruce.load();
        const reg = ST.senderDomain(E, facts, this.cfg.orgDomains);
        if (!reg) return;
        const key = ST.keyOf(reg);
        if (standingDoc && ST.dmarcHabitEnds(E, facts, standingDoc.dmarcHabit)) {
            await this.store.updateStanding(key, (old) => ST.dropDmarcHabit(old));
            this.standingCache.delete(key);
            return;
        }
        const setup = ST.dmarcSetupOf(E, facts);
        if (!setup) return;
        if (standingDoc && standingDoc.phishAt && !(standingDoc.safe && standingDoc.safe.at > standingDoc.phishAt)) return;
        const isDmarc = (x) => /^It failed its sender's verification \(DMARC\)/.test(String((x && x.text) || ''));
        const other = (result.signals || []).filter(x => x && !isDmarc(x) && !['outside-org', 'first-time'].includes(x.kind)).reduce((a, x) => a + (x.weight || 0), 0);
        const p = result.ai && typeof result.ai.probability === 'number' ? result.ai.probability : 0;
        const st = result.strictSigns || {};
        if (other >= 2 || (result.links || []).length || (result.confirmedBy || []).length || p >= (this.cfg.aiSuspicious || 0.65)
            || (st.forgedHeaders || []).length || (st.spamHeaders || []).length || st.senderListed || result.spamSender) return;
        await this.store.updateStanding(key, (old) => ST.addDmarcHabit(old, setup, { now, day }));
        this.standingCache.delete(key);
    }
    async flushStanding() {
        if (!this.standingBuf.size) return;
        const buf = [...this.standingBuf.values()];
        this.standingBuf = new Map();
        await pool(buf, 8, async (d) => {
            try { await this.store.updateStanding(d.key, (old) => ST.addTo(old, d)); this.standingCache.delete(d.key); }
            catch (e) { this.log.error('sender standing:', e); }
        });
    }
    // (0.6.85) How many copies of a campaign (campaignOf: the sender's domain and the subject) the organization got today,
    // this one included when add: the shared count (read at most every COPY_CACHE_MS per part) plus this instance's copies
    // not yet written. For the AI's next input format (src/context-facts.js recipients); null when the store can't count.
    async copiesSoFar(campaignKey, day, { add = false } = {}) {
        if (!this.store.getCopiesPart || !campaignKey) return null;
        const id = `${day}|${campaignKey}`;
        if (add) this.copyBuf.set(id, (this.copyBuf.get(id) || 0) + 1);
        const pid = `${day}|${campaignKey.slice(0, 2)}`;
        let c = this.copyParts.get(pid);
        if (!c || this.now() - c.at >= COPY_CACHE_MS) {
            const doc = await this.store.getCopiesPart(day, campaignKey).catch(() => null);
            if (!doc) return (this.copyBuf.get(id) || 0) || null;
            if (this.copyParts.size >= 256) this.copyParts.delete(this.copyParts.keys().next().value);
            c = { at: this.now(), doc, buf: new Map() };
            this.copyParts.set(pid, c);
        }
        // (written since the part was read: counted in c.buf, so a flush doesn't make them vanish until the next read)
        return (c.doc[`c_${campaignKey}`] || 0) + (c.buf.get(campaignKey) || 0) + (this.copyBuf.get(id) || 0);
    }
    async flushCopies() {
        if (!this.copyBuf.size || !this.store.addCopies) return;
        const buf = this.copyBuf;
        this.copyBuf = new Map();
        const byDay = new Map();
        for (const [id, n] of buf) {
            const [day, key] = id.split('|');
            byDay.set(day, Object.assign(byDay.get(day) || {}, { [key]: n }));
            const c = this.copyParts.get(`${day}|${key.slice(0, 2)}`);
            if (c) c.buf.set(key, (c.buf.get(key) || 0) + n);
        }
        for (const [day, counts] of byDay) await this.store.addCopies(day, counts, this.now());
    }
    // (0.6.85) The sender's standing record for the AI's history fact: null when none, undefined when there is no sender
    // domain to look up (free mail, inside) or the read failed.
    async standingDocFor(facts) {
        try {
            const reg = ST.senderDomain(spruce.load(), facts, this.cfg.orgDomains);
            const doc = reg ? await this.standingNow(ST.keyOf(reg)) : undefined;
            // (0.6.133) A platform's own notification domain (google.com, docusign.net…) sends every share, invitation and
            // assignment of anyone: a Phishing answer on one of them (a fake share through Google's real notification) was
            // about the person sharing, not the platform, and told the AI of every later Classroom, Drive or Calendar
            // notification that "an admin answered phishing before". Such a note, recorded before 0.6.133, is left out.
            return doc && doc.phishAt && isPlatformDomain(facts && facts.senderAddress) ? Object.assign({}, doc, { phishAt: null, phishBy: null }) : doc;
        } catch (e) { return undefined; }
    }
    async standingNow(key) {
        const c = this.standingCache.get(key);
        if (c && this.now() - c.at < STANDING_CACHE_MS) return c.doc;
        const doc = await this.store.getStanding(key);
        if (this.standingCache.size >= STANDING_CACHE_MAX) this.standingCache.delete(this.standingCache.keys().next().value);
        this.standingCache.set(key, { at: this.now(), doc });
        return doc;
    }
    // What standing does to a decision: { decision, note }. note (kept on the email's record): the sender's key and the
    // email's profile (hashes), the standing found and why, its effect; null when standing can't apply (the AI isn't the
    // only thing that objects, the sender check didn't pass, a free-mail sender…). Off: nothing. Show: the decision stands,
    // its why says what standing would have done. On: suspicious → not flagged ('clear'); moved → Review ('review').
    async applyStanding(facts, result, decision, { relay = false, now }) {
        const mode = this.cfg.senderStanding || 'off';
        if (mode === 'off' || ST.whyNotEligible(result, facts, decision, { relay })) return { decision, note: null };
        const E = spruce.load();
        const reg = ST.senderDomain(E, facts, this.cfg.orgDomains);
        if (!reg) return { decision, note: null };
        const key = ST.keyOf(reg), prof = ST.profileOf(E, facts, result);
        const s = ST.standingFor(await this.standingNow(key), prof, now) || { kind: null, ok: false, why: 'the sender has no standing yet (no clean mail from it so far)' };
        const note = { key, prof, kind: s.kind, ok: s.ok, why: s.why, mode, effect: s.ok ? ST.effectOf(decision) : null };
        if (!s.ok) return { decision, note };
        if (mode === 'show') return { decision: Object.assign({}, decision, { why: `${decision.why}; sender standing (show only) would have ${note.effect === 'clear' ? 'left it unflagged' : 'sent it to Review instead of moving it'}: ${s.why}` }), note };
        if (note.effect === 'clear') return { decision: { action: 'none', trigger: null, why: '' }, note };
        return { decision: { action: 'flag', trigger: decision.trigger, why: `${decision.why}; not moved: only the AI objects and the sender has standing (${s.why}), so it waits in Review`, standing: true }, note };
    }
    // An admin's answer and the sender's standing: Mark safe on an email standing could have changed gives its sender
    // standing (and its profile, the outline of how it mails); Phishing ends it. { key, prev } for Undo, or null.
    async standingAnswer(rec, by, kind) {
        if (rec && !rec.inside && rec.sender && rec.auth && rec.auth.dmarc === 'fail') return this.dmarcHabitAnswer(rec, by, kind);
        if (!rec || rec.inside || !(rec.auth && rec.auth.dmarc === 'pass') || !rec.sender) return null;
        if (kind === 'safe' && !(rec.standing && rec.standing.prof)) return null;
        // (0.6.133) Nor a Phishing answer on a platform's notification: it is about the person who shared, not the platform.
        if (kind !== 'safe' && isPlatformDomain(rec.sender.address)) return null;
        const reg = ST.senderDomain(spruce.load(), { senderAddress: rec.sender.address }, this.cfg.orgDomains);
        if (!reg) return null;
        const key = (rec.standing && rec.standing.key) || ST.keyOf(reg), now = this.now();
        let prev = null;
        await this.store.updateStanding(key, (old) => {
            const d = Object.assign({ first: now, last: now, lastDay: null, days: 0, count: 0, prof: {} }, old || {});
            prev = { safe: d.safe || null, phishAt: d.phishAt || null, phishBy: d.phishBy || null };
            if (kind === 'safe') { d.safe = { at: now, by, key: rec.key }; d.prof = ST.mergeProfile(d.prof, rec.standing.prof); }
            else { d.phishAt = now; d.phishBy = by; delete d.dmarcHabit; }   // (0.6.273) a Phishing answer also ends its usual DMARC failure
            return d;
        });
        this.standingCache.delete(key);
        return { key, prev };
    }
    // (0.6.289) An answer on an email that failed DMARC, which gives its sender no standing (it may not be theirs). Mark safe on
    // one that failed the way a habit is learned for (rec.dmarcSetup: p=none, through the sender's own, unshared mail service)
    // makes that failure the sender's habit at once: its next emails failing the same way count it 1, not 3 (analyze.js),
    // unless a Phishing answer about the sender stands. Phishing ends any habit of the sender. { key, prevHabit } for Undo.
    async dmarcHabitAnswer(rec, by, kind) {
        if (kind === 'safe' && !rec.dmarcSetup) return null;
        if (kind !== 'safe' && isPlatformDomain(rec.sender.address)) return null;
        const reg = ST.senderDomain(spruce.load(), { senderAddress: rec.sender.address }, this.cfg.orgDomains);
        if (!reg) return null;
        const key = ST.keyOf(reg), now = this.now();
        let prevHabit = null, changed = false;
        await this.store.updateStanding(key, (old) => {
            prevHabit = (old && old.dmarcHabit) || null;
            if (kind === 'safe') { changed = true; return ST.answerDmarcHabit(old, rec.dmarcSetup, { now, day: this.dayOf(now), by }); }
            if (!prevHabit) return old || null;
            changed = true;
            return ST.dropDmarcHabit(old);
        });
        this.standingCache.delete(key);
        return changed ? { key, prevHabit, habit: true } : null;
    }
    async standingUndo(u) {
        if (!u || !u.key) return;
        if (u.habit) {
            await this.store.updateStanding(u.key, (old) => {
                const d = Object.assign({}, old || {});
                if (u.prevHabit) d.dmarcHabit = u.prevHabit; else delete d.dmarcHabit;
                return d;
            });
            this.standingCache.delete(u.key);
            return;
        }
        await this.store.updateStanding(u.key, (old) => (old ? Object.assign({}, old, { safe: u.prev.safe, phishAt: u.prev.phishAt, phishBy: u.prev.phishBy }) : null));
        this.standingCache.delete(u.key);
    }
    // When a sender was first seen: Firestore's answer (a transaction on senders/{hash}) the first time on
    // this instance, then this instance's copy.
    async firstSeen(hash, now) {
        if (this.senderSeen.has(hash)) return this.senderSeen.get(hash);
        const first = await this.store.senderFirstSeen(hash, now);
        if (this.senderSeen.size >= SENDERS_KEPT) this.senderSeen.delete(this.senderSeen.keys().next().value);
        this.senderSeen.set(hash, first);
        return first;
    }

    // Reads the dashboard's changes (at most every POLICY_REFRESH_MS, or now with force) and applies the
    // ones still in force to this.cfg, which every check reads when it runs.
    async refreshPolicy({ force = false } = {}) {
        if (!force && Date.now() - this.policyReadAt < POLICY_REFRESH_MS) return this.policyState;
        this.policyReadAt = Date.now();
        let rows;
        try { rows = await Promise.all(POLICY_KEYS.map(k => this.store.getState(`policy-${k}`))); }
        catch (e) { this.log.error('reading the policy changed on the dashboard:', e); return this.policyState; }
        // (0.6.67) A row saved by an older version is read in today's terms (Skip review's 0.6.59 names), once, here: its
        // value and the settings.env value it replaced, so comparing it with settings.env and every reader of cfg agree.
        this.policyState = Object.fromEntries(POLICY_KEYS.map((k, i) => [k, rows[i] && k === 'strictSpam' ? Object.assign({}, rows[i], { value: strictKinds(rows[i].value), env: strictKinds(rows[i].env) }) : rows[i] || null]));
        this.applyPolicy();
        return this.policyState;
    }
    // The values in force: the dashboard's where still in force, settings.env's otherwise.
    applyPolicy() {
        const env = this.cfg.envPolicy;
        const values = Object.fromEntries(POLICY_KEYS.map(k => { const o = this.policyState[k]; return [k, o && sameSetting(o.env, env[k]) ? o.value : env[k]]; }));
        if (typeof this.cfg.setPolicyValues === 'function') this.cfg.setPolicyValues(values);   // (loadConfig's)
        else Object.assign(this.cfg, values);
    }
    // For Settings: each setting's value in force, and where it comes from.
    policyInfo() {
        return Object.fromEntries(POLICY_KEYS.map(k => {
            const o = this.policyState[k], kept = !!(o && sameSetting(o.env, this.cfg.envPolicy[k]));
            return [k, { value: this.cfg[k], env: this.cfg.envPolicy[k], changed: kept ? { by: o.by, at: o.at, before: o.before } : null,
                replaced: o && !kept ? { by: o.by, at: o.at, value: o.value } : null }];
        }));
    }
    // A change made on the dashboard (the server checks the project ID, and the agreement for enforce mode).
    // In force at once here, everywhere within POLICY_REFRESH_MS; noted in Activity → What admins did (not
    // emailed, 0.5.28: an alert is a problem).
    // (0.6.72) Settings → Backup: the settings the Policy page changes, and the caches of saved settings forgotten after an
    // import (every other instance reads them again within a minute, as after any change).
    policyKeys() { return POLICY_KEYS.slice(); }
    forgetSettingsCaches() {
        this._dmarcExc = null;   // (0.6.130)
        for (const k of ['_spamSenders', '_spamRemoved', '_senderListTest', '_remembered', '_brandSenders', '_promoKept', '_promoSpam', '_spamLearning', '_userReportsOn', '_learnedKeys', '_near']) this[k] = null;
        this.lookalikeCache = null; this.scopeCache = null;
    }
    // (0.6.222) opts.early: the admin ticked "I understand" to turn the brake off before the recommended 60 days in enforce mode.
    async setPolicy(key, raw, by, { early = false } = {}) {
        if (!POLICY_KEYS.includes(key)) throw Object.assign(new Error('That setting can\'t be changed on the dashboard.'), { status: 400 });
        const value = policyValue(key, raw, { orgDomains: this.cfg.orgDomains, aiThreshold: this.cfg.aiThreshold, aiSuspicious: this.cfg.aiSuspicious });
        await this.refreshPolicy({ force: true });
        const before = key === 'labels' ? L.labelsOn(this.cfg) : this.cfg[key];
        if (sameSetting(before, value)) return { key, value, unchanged: true };
        // (0.6.222) The brake off: recommended only after BRAKE_OFF_DAYS in enforce mode. A recommendation, not a rule (someone
        // tripping the brake on purpose can't be made to wait): before then, the admin ticks "I understand", and the record says so.
        const brakeOff = key === 'brakePerHour' && value === -1, brakeBackOn = key === 'brakePerHour' && before === -1 && value !== -1;
        const enf = brakeOff ? await this.enforceInfo() : null, tooEarly = !!(enf && (enf.days === null || enf.days < BRAKE_OFF_DAYS));
        if (brakeOff && tooEarly && !early) throw Object.assign(new Error(`The service has ${enf.days === null ? 'not run in enforce mode' : `run ${enf.days} day${enf.days === 1 ? '' : 's'} in enforce mode`}; ${BRAKE_OFF_DAYS} are recommended before the brake is turned off. Tick "I understand" to turn it off anyway.`), { status: 400 });
        const rec = { value, env: this.cfg.envPolicy[key], before, by, at: this.now() };
        await this.store.setState(`policy-${key}`, rec);
        this.policyState[key] = rec; this.applyPolicy();
        if (brakeOff) await this.store.setState('brakeOff', { by, at: rec.at, early: tooEarly, days: enf.days });
        if (brakeBackOn) await this.store.setState('brakeOff', null);
        if (key === 'mode') await this.store.setState('enforceSince', value === 'enforce' ? { at: rec.at } : null);
        if (brakeOff) {
            const text = `${by} turned the brake off on the dashboard (confirmed with the project ID${tooEarly ? `, before the recommended ${BRAKE_OFF_DAYS} days in enforce mode: ${enf.days === null ? 'not in enforce mode' : `${enf.days} day${enf.days === 1 ? '' : 's'}`}` : ''}): moving never stops on its own now. An alert still says when more than ${(await this.brakeLimit()).toLocaleString('en-US')} emails are moved in one hour. Spam keeps its own brake. If nobody in your team did this, turn it back on (Settings → Policy → Safety brake).`;
            await this.alert('brake-off', text, { by, policy: key });
            return { key, value, before, early: tooEarly };
        }
        const how = key === 'watchScope' ? 'confirmed with the project ID and their own address, and agreed' : key === 'mode' && value === 'enforce' ? 'confirmed with the project ID, and agreed' : 'confirmed with the project ID';
        const listChange = () => {
            const was = asList(before), now = asList(value);
            const added = now.filter(x => !was.includes(x)), removed = was.filter(x => !now.includes(x));
            const part = (verb, l) => (l.length ? `${verb} ${l.length > 10 ? `${l.length} entries` : l.join(', ')}` : '');
            const changes = [part('added', added), part('removed', removed)].filter(Boolean).join('; ');
            if (key === 'allowLinkDomains') return `${by} changed the allowed link domains on the dashboard (${how}): ${changes}. A phishing list's listing of their whole domain no longer flags links to them, nor are they called a brand's look-alike, in anyone's mail (a listing of the exact page or of another of their subdomains still does; the other link checks still apply).`;
            return `${by} changed Trusted senders (${key === 'allowDomains' ? 'domains' : 'addresses'}) on the dashboard (${how}): ${changes}. Mail from them is never moved when Gmail's DMARC check passes for it.`;
        };
        const text = LIST_KEYS.includes(key) ? listChange()
            : key === 'releasesRepo' ? `${by} changed the release repository on the dashboard (${how}), from ${policyWords(key, before)} to ${policyWords(key, value)}: Settings → Update now offers the versions there, and an update installs them.`
            : key === 'modelRepo' ? `${by} changed the model repository on the dashboard (${how}), from ${policyWords(key, before)} to ${policyWords(key, value)}: the next build downloads the AI model's files from there (each version's pinned files only).`
            : key === 'watchScope' ? (value === 'domain'
                ? `${by} switched the service to the whole domain on the dashboard (${how}): every active mailbox of ${this.cfg.orgDomains.join(', ')} is watched and checked from the next re-read of the directory (started now), not only the pilot. The mode (${this.cfg.mode}) and the brakes apply to all of them.`
                : `${by} switched the service back to the pilot on the dashboard (${how}): only the pilot's mailboxes are checked; the others' watches are stopped at the next re-read (started now).`)
            : key === 'aiScansInside' ? `${by} turned ${value ? 'on' : 'off'} the AI for mail from inside the organization on the dashboard (${how}): ${value ? `the AI reads it too now; its score alone ${this.cfg.aiMovesInside ? `moves it at ${policyWords('aiThreshold', this.cfg.aiThreshold)} or more ("Let the AI alone move staff email" is on)` : 'still doesn\'t move it'}` : this.cfg.aiMovesInside ? 'but "Let the AI alone move staff email" is on and needs it, so the AI keeps reading inside mail until that is off' : 'the rule checks alone read it now (its links, its headers and the rest)'}.`
            : key === 'aiMovesInside' ? (value
                ? `${by} turned on "Let the AI alone move staff email" on the dashboard (${how}): an email from inside the organization that the AI scores ${policyWords('aiThreshold', this.cfg.aiThreshold)} or more is ${this.cfg.mode === 'enforce' ? 'moved to Spam' : 'recorded as "would move" (monitor mode)'} on the AI score alone, as outside mail is. The AI reads inside mail for it.`
                : `${by} turned off "Let the AI alone move staff email" on the dashboard (${how}): the AI score alone no longer moves mail from inside the organization; the rules still can (a staff account taken over).${this.cfg.aiScansInside ? '' : ' The AI stops reading inside mail ("AI reads staff email" is off).'}`)
            : key === 'followLinks' ? (value === 'all'
                ? `${by} set Follow links to all links on the dashboard (${how}): every link in an outside email (but unsubscribe, sign-in, one-time links and mailing services' click tracking, except up to 2 tracker links an email whose text shows another site: 0.6.219) is followed through its redirects by the service itself, and where it ends is checked like any link. The service asks each site for its headers (and, from 0.6.135, reads up to 64 KB of a web page at the end as text, never run, for a redirect written in it: a meta refresh or a written-out script address), so the sites a link passes through, the sender's own included, see a request from Google Cloud: a sender may learn the email arrived. Trusted senders and mail from inside are never followed; at most 5 links an email, 300 requests an hour, 100 to one site, each answer kept a day.`
                : value === 'short' ? `${by} set Follow links to short links only on the dashboard (${how}): where a short link (bit.ly, tinyurl…) in an outside email leads is asked of the short-link service by the service itself, and the destination is checked like any link; the page it leads to is never opened. Unsubscribe, sign-in and one-time links, mailing services' click tracking, Trusted senders and mail from inside are never followed; at most 5 links an email, 300 requests an hour, each answer kept a day.`
                : `${by} turned off Follow links on the dashboard (${how}): links are judged by their own host again, and nothing is followed.`)
            : key === 'landingPage' ? (value
                ? `${by} turned on Landing page on the dashboard (${how}): ${this.cfg.followLinks === 'short' || this.cfg.followLinks === 'all' ? 'the' : 'once Follow links is on, the'} page a followed link in an outside email ends on is asked for once (one GET, at most 5 seconds and 512 KB, no cookies, nothing run, no form sent, nothing else on it fetched) and read for a password field, a sign-in form sending elsewhere, the brand it names and whether its site is that brand's, and a parked or error page. A sign-in address Follow links never follows (login, verify…) is read without its query string, never when its path looks like it carries a one-time code. Only those answers are kept (a day); the signs they make weigh 0 (measured, not counted). The page's site sees a request from Google Cloud.`
                : `${by} turned off Landing page on the dashboard (${how}): no page a link leads to is read any more.`)
            : key === 'yaraScan' ? (value
                ? `${by} turned on the YARA scan of attachments on the dashboard (${how}): YARAify's public rules (abuse.ch) are downloaded once a day and run on attached files inside the service; no file is sent anywhere (with the abuse.ch key, only a file's fingerprint is looked up).`
                : `${by} turned off the YARA scan of attachments on the dashboard (${how}): attached files aren't scanned with YARA rules any more.`)
            : key === 'certWatch' ? (value
                ? `${by} turned on Certificate logs on the dashboard (${how}): ${this.cfg.lookalikeWatch ? 'once a day' : 'once the look-alike watch is on (LOOKALIKE_WATCH), once a day'}, crt.sh (a public search of the Certificate Transparency logs) is asked for new certificates whose names contain your domain's name; a domain whose own name imitates yours joins Settings → Look-alikes, marked "found in certificate logs", with the same alert and sign as one the DNS watch finds. Only your domain's name is sent, to crt.sh.`
                : `${by} turned off Certificate logs on the dashboard (${how}): crt.sh isn't asked any more; the look-alikes it found stay on the list.`)
            : key === 'suspiciousLabel' ? (value
                ? `${by} turned on the Suspicious label on the dashboard (${how}): from now on, an email that is suspicious but not moved gets the label ${this.cfg.suspiciousLabelName} in its mailbox, so its reader sees it, in monitor mode too${this.cfg.adultLabelName ? `; adult content and sextortion, moved or not, get ${this.cfg.adultLabelName}` : ''}. Nothing is moved by it.`
                : `${by} turned off the Suspicious label on the dashboard (${how}): no more emails get it; the ones that have it keep it.`)
            : key === 'senderStanding' ? (value === 'on'
                ? `${by} turned on sender standing on the dashboard (${how}): where only the AI objects to an email from a sender with standing (one that has mailed you the same way for a month, or one an admin marked safe), it is no longer marked suspicious, and it goes to Review instead of being moved. Every other check judges it as before.`
                : value === 'off' ? `${by} turned off sender standing on the dashboard (${how}): the AI's score judges every email as before, and nothing more is learned about senders.`
                : `${by} set sender standing to show only on the dashboard (${how}): what it would change is recorded and shown, and nothing changes.`)
            : key === 'adultPictures' ? (value === 'on'
                ? `${by} turned on the adult-picture check on the dashboard (${how}): up to 6 pictures an email are looked at by a small picture model for explicit adult content. It can be wrong (much bare skin: beach photos, babies, art, health pictures); a picture alone never makes an email suspicious, and it counts only when the email's words also say adult content or sextortion.`
                : `${by} turned off the adult-picture check on the dashboard (${how}): pictures are no longer looked at for adult content.`)
            : key === 'pictureChecks' ? (value === 'full'
                ? `${by} set picture checks to Full on the dashboard (${how}): every picture in every email is read in full for QR codes, and the words in up to 6 pictures an email are read for the scam checks. This costs more computer time.`
                : `${by} set picture checks to Quick on the dashboard (${how}): pictures shown in an email get a quick look for QR codes; they are read in full only when the email turns out suspicious or worse, or is only pictures.`)
            : key === 'nearCopyAnswers' ? (value === 'off'
                ? `${by} turned off near-copy answers on the dashboard (${how}): an answer covers only identical copies again (and a dismissed campaign); the near-copy answers kept stay listed until they expire or are removed, and aren't used.`
                : value === 'not-safe' ? `${by} set near-copy answers to Phishing and Spam answers only on the dashboard (${how}): a near copy of an email answered Phishing or Spam, from the same sender organization with Gmail confirming it, is answered the same way; a Mark safe covers only identical copies again.`
                : `${by} turned on near-copy answers for all answers on the dashboard (${how}): a near copy of an answered email (the same template with other numbers, dates or names), from the same sender organization with Gmail confirming it, gets the same answer; a Mark safe only when the copy has no sign the answered email didn't have and leads nowhere new.`)
            : key === 'ignoreSuspicious' ? (value
                ? `${by} turned on Ignore suspicious on the dashboard (${how}): emails that are suspicious but not moved are still checked, recorded and looked at again later (and moved if they then should be), but Review no longer lists them (no Suspicious tab) and they get no Suspicious label.`
                : `${by} turned off Ignore suspicious on the dashboard (${how}): Review lists suspicious emails that weren't moved again (Review → Suspicious)${this.cfg.suspiciousLabel ? `, and new ones get the label ${this.cfg.suspiciousLabelName}` : ''}.`)
            : key === 'safeBrowsing' ? (value
                ? `${by} turned on Google Safe Browsing on the dashboard (${how}): the addresses of the links in each email are now also looked up with Google (without the part after "#", and one-time links without their query), within 30 seconds everywhere.`
                : `${by} turned off Google Safe Browsing on the dashboard (${how}): links are no longer sent to Google. The saved key stays in Secret Manager until it is removed.`)
            : key === 'trashAi' || key === 'trashAiKinds' || key === 'trashRules' || key === 'trashKinds' ? `${by} changed Send to Trash (${({ trashAi: 'the AI\'s Trash line', trashAiKinds: 'what the AI\'s Trash line applies to', trashRules: 'the rules\' Trash score', trashKinds: 'the kinds sent to the Trash' })[key]}) from ${policyWords(key, before)} to ${policyWords(key, value)} on the dashboard (${how}): ${trashSummary(this.cfg)}`
            : key === 'labels' ? (() => {
                const off = L.labelList(before).filter(k => !value.includes(k)), on = value.filter(k => !L.labelList(before).includes(k));
                const names = (l) => l.map(k => L.labelNames(this.cfg)[k]).filter(Boolean).join(', ');
                return `${by} changed the Gmail labels on the dashboard (${how}), from ${policyWords(key, before)} to ${policyWords(key, value)}${on.length ? `: new mail now gets ${names(on)}${this.cfg.mode === 'enforce' ? '' : ' (in monitor mode too)'}` : ''}${off.length ? `${on.length ? ';' : ':'} ${names(off)} ${off.length === 1 ? 'is' : 'are'} no longer added, and ${off.length === 1 ? 'is' : 'are'} being taken out of every watched mailbox` : ''}.`;
            })()
            : key === 'mode'
            ? (value === 'enforce' ? `${by} switched to enforce mode on the dashboard (${how}): from now on, emails the policy flags are moved to Spam.`
                : `${by} switched to monitor mode on the dashboard (${how}): nothing is moved from now on, and emails already moved stay in Spam.`)
            : brakeBackOn ? `${by} turned the brake back on on the dashboard (confirmed with the project ID): ${policyWords(key, value)}, then moving stops everywhere until an admin resumes.`
            : `${by} changed ${({ aiThreshold: 'the AI move threshold', aiSuspicious: 'the AI suspicious line', aiScansInside: 'whether the AI reads mail from inside the organization', aiMovesInside: 'whether the AI alone moves mail from inside the organization', brakePerHour: 'the brake', timeZone: 'the time zone', retentionDays: 'how long records are kept', answersLogDays: 'how long answers are kept for Proposed weights', strictSpam: 'Skip review' })[key]} from ${policyWords(key, before)} to ${policyWords(key, value)} on the dashboard (${how}).`
              + (key === 'timeZone' ? ' The weekly summary uses it now; the nightly jobs move to it the next time deploy/install.sh runs.' : '')
              + (key === 'retentionDays' ? (value < before ? ` Records older than ${value} days are deleted over the next hours, the oldest first.`
                  : ` Records saved from now on are kept ${value} days; the ones already saved keep the date they had (${before} days after they arrived).`) : '')
              + (key === 'answersLogDays' ? (value < before ? ` Answers older than ${value} days are deleted from the answers log over the next hours; Health → Proposed weights rests on the last ${value} days.`
                  : ` The answers still in the log are kept until they are ${value} days old; those already deleted (older than ${before} days) don't come back.`) : '');
        await this.adminNotice('settings', text, { policy: key });
        // (0.6.266) A label turned off leaves every watched mailbox (the first ones now, the rest by the hourly job).
        if (key === 'labels') { const off = L.labelList(before).filter(k => !value.includes(k)); if (off.length) await this.startLabelRemoval(off, by).catch(e => this.log.error('label removal:', e)); }
        return { key, value, before };
    }

    // A Pub/Sub notification. Returns a summary (for logs and tests).
    async handleNotification({ emailAddress, historyId }) {
        await this.refreshPolicy();
        const user = String(emailAddress || '').toLowerCase();
        if (!user || !historyId) return { ignored: 'malformed' };
        // The mailbox's state, read once (whether it is watched, and where its history was read up to).
        const u = (await this.store.getUser(user)) || {};
        if (!u.watched && (u.stoppedAt || !this.cfg.pilotUsers.includes(user))) return { ignored: 'not watched' };
        // When Gmail last notified: written with the sync position (one write, not two); when that doesn't
        // move, at most every NOTED_EVERY_MS.
        const noted = { lastNotification: this.now() };
        const note = async () => { if (this.now() - (Number(u.lastNotification) || 0) >= NOTED_EVERY_MS) await this.store.putUser(user, noted); };
        if (!u.historyId) { await this.store.raiseHistoryId(user, String(historyId), noted); return { started: true }; }
        let added;
        try { added = await this.gmail.addedSince(user, u.historyId); }
        catch (e) {
            if (e instanceof GoogleApiError && e.status === 404) {
                // Too long since the last change we know of (Gmail keeps about a week): start again from now.
                // Checking goes on from now, and the Inbox mail since the last notification (at most a
                // week) is caught up on, a little with each later notification (backfillStep).
                const p = await this.gmail.profile(user);
                const after = Math.max(Number(u.lastNotification) || 0, this.now() - 7 * DAY);
                await this.store.putUser(user, Object.assign({ historyId: String(p.historyId), backfill: { after, pageToken: null, checked: 0 } }, noted));
                // (0.5.32: said plainly, as the alert does; "missed" read as "emails missed")
                await this.store.addEvent({ kind: 'gap', missed: true, user, text: `The service fell behind on ${user}'s mailbox: Gmail no longer had the list of what changed there since the service last looked (it keeps about a week). New mail is checked from now on, and the mail still in the Inbox since ${new Date(after).toISOString().slice(0, 16).replace('T', ' ')} UTC is being checked too, a batch at a time; mail deleted or moved out of the Inbox meanwhile isn't. Not a problem when it happens now and then (docs/ALERTS.md, "The service fell behind").` });
                await this.gapCheck(user).catch(e => this.log.error('counting the gaps:', e));
                return { resynced: true };
            }
            throw e;
        }
        const results = [];
        // Anything left to do (a failed try, a message another instance is still on): the sync position
        // stays, so this part of the history is read again (held: the server asks Pub/Sub to deliver the
        // notification again later).
        let hold = false;
        // Emails the service moved that the user took back to the Inbox.
        const listedAsNew = new Set(added.ids);
        const inboxedAt = added.inboxedAt || {};
        for (const id of added.inboxed || []) {
            try {
                const r = await this.userReleased(user, id, { at: inboxedAt[id], listedAsNew: listedAsNew.has(id) });
                // Not one the service recorded: maybe one it never checked (the user took it out of Spam).
                if (r && r.noRecord && !listedAsNew.has(id)) await this.checkUnseenInbox(user, id);
            } catch (e) { this.log.error(`user release ${user} ${id}:`, e); }
        }
        const busy = [];
        for (const id of added.ids) {
            let r;
            try { r = await this.processMessage(user, id); }
            catch (e) {
                if (!e.gaveUp) hold = true;
                const why = String(e && e.message || e).slice(0, 300);
                await this.store.incStat(this.dayOf(this.now()), 'errors');
                await this.store.addEvent({ kind: 'error', user, text: e.gaveUp
                    ? `A message couldn't be checked after ${MAX_TRIES} tries and was left where it is: ${why}`
                    : `A message couldn't be checked (try ${e.tries || 1} of ${MAX_TRIES}; it is tried again in a minute or so): ${why}` });
                this.log.error(`process ${user} ${id}:`, e);
                // An email left unchecked is a gap in the protection: the admins are told (0.5.29, once a day).
                if (e.gaveUp) await this.alertDaily('unchecked-mail', `An email to ${user} couldn't be checked after ${MAX_TRIES} tries and was left in the mailbox unchecked (${why.slice(0, 160)}). Any more today are listed in Health → Activity → Errors and gaps.`).catch(() => {});
                await this.gmailTrouble(e, user);
                continue;
            }
            if (r && r.busy) busy.push(id);
            else if (r) results.push(r);
        }
        if (busy.length && !(await this.othersDone(user, busy))) hold = true;
        // Nothing new for the Inbox (the user read or archived something; two thirds of notifications): the
        // sync position can wait up to QUIET_POSITION_MS, as the next notification reads the history from
        // where it is (2 quota units). No write, no transaction.
        const nothingNew = !added.ids.length && !(added.inboxed || []).length && !added.more && !u.backfill;
        if (hold || !movesForward(String(added.historyId), u.historyId)) await note();
        else if (nothingNew && this.now() - (Number(u.lastNotification) || 0) < QUIET_POSITION_MS) { /* written later */ }
        else await this.store.raiseHistoryId(user, String(added.historyId), noted);
        if (u.backfill) { try { await this.backfillStep(user, u.backfill); } catch (e) { this.log.error(`backfill ${user}:`, e); } }
        if (this.log.info) this.log.info(`notification: ${added.ids.length} new in the Inbox, ${results.length} checked${hold ? ', some left to try again' : ''}`);
        return Object.assign({ processed: results.length, results }, hold ? { held: true } : {}, added.more ? { more: true } : {});
    }

    // Messages another instance had: done within WAIT_FOR_OTHERS_MS? (Two notifications for one email
    // usually come together, and each would otherwise keep the place for the other.)
    async othersDone(user, ids) {
        const until = Date.now() + this.waitForOthersMs;
        let left = ids;
        for (;;) {
            const done = await Promise.all(left.map(id => this.store.seen(user, id)));
            left = left.filter((id, i) => !done[i]);
            if (!left.length) return true;
            if (Date.now() >= until) return false;
            await new Promise(r => setTimeout(r, 200));
        }
    }

    // One message: claimed, judged, then marked done. A failed try lets it go to be tried again (up to
    // MAX_TRIES), and throws with e.tries and e.gaveUp. { busy: true }: another instance has it.
    async processMessage(user, id) {
        const claim = await this.store.claim(user, id, this.now(), CLAIM_LEASE_MS);
        if (claim.done) return null;
        if (claim.busy) return { busy: true };
        let out;
        try { out = await this.checkMessage(user, id, claim.tries, { moving: !!claim.moving }); }
        catch (e) {
            const err = e instanceof Error ? e : new Error(String(e));
            err.tries = claim.tries;
            err.gaveUp = claim.tries >= MAX_TRIES;
            // (0.6.243) Health → Performance: a try that failed (tried again later), or an email given up on after its last try
            await this.count(this.dayOf(this.now()), err.gaveUp ? 'checkGaveUp' : 'checkFailed').catch(() => {});
            try {
                if (err.gaveUp) await this.store.markSeen(user, id, { failed: true });
                else await this.store.unclaim(user, id);
            } catch (e2) { /* the claim runs out by itself (CLAIM_LEASE_MS) */ }
            throw err;
        }
        await this.store.markSeen(user, id, (out && out.recheckIndex) || {});
        return out;
    }

    // A share from outside (a platform's notification for a person outside, or an outside email linking a
    // document, form or signature request: notifications.js shareSource): how many of the organization's
    // people the same outside account reached this hour (store.shareReach, by hashes). Reaching MASS_SHARE
    // is the usual sign of an account taken over elsewhere: an alert, once per account and hour.
    async countShare(facts, user, now) {
        const src = shareSource(facts, this.cfg.orgDomains);
        if (!src) return 0;
        try {
            const r = await this.store.shareReach(senderHash(src.address), senderHash(user), now, MASS_SHARE);
            if (r.crossed) {
                await this.alert('mass-share', `${src.address} (outside your organization) sent the same ${src.relay ? `${src.relay.via} share` : 'share or signature request'} to ${r.count} of your people within the hour. If it's phishing, Mail → Campaigns → open it → Confirm phishing moves every copy.`);
            }
            return r.count;
        } catch (e) {
            this.log.error(JSON.stringify({ message: `Couldn't count an outside share: ${String(e && e.message || e).slice(0, 200)}` }));
            return 0;
        }
    }

    // "Check an email" (dashboard): an email an admin pasted (its original, from Gmail's "Show original")
    // or uploaded, judged as on arrival with the same lookups, in the current mode, brakes aside.
    // Nothing is stored, moved or counted. The answer has a record's shape, for the same view.
    async checkPasted(raw, { by = '' } = {}) {
        const facts = await this.withDmarcException(await readMessage(Buffer.from(String(raw), 'utf8'), { ownDomains: this.cfg.orgDomains }));
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        // Judged for the recipient in the organization, if the email names one; else for the admin.
        const mailbox = (facts.to || []).find(a => this.cfg.orgDomains.includes(a.split('@')[1])) || by;
        const result = await analyze(facts, { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), knownPhones: await this.knownPhonesMap(), reportedPhone: await this.reportedLookup(), learnedPhones: await this.learnedPhonesMap(), historySince: await this.historySince(), mailbox, orgDomains: this.cfg.orgDomains, allowLinkDomains: await this.allowLinkDomainsNow(), trusted: allowlisted && verified, firstTime: false, intel: this.intel, colleagues: await this.colleagueNames(), isTrusted: (a) => isAllowed(this.cfg, a), classroom: await this.classroomContext(), follow: this.linkFollower(), mailRecords: this.mailRecordsReader(), selfNameHash: this.selfNameHash(mailbox), aiInside: this.aiReadsInside(), lookalikes: await this.lookalikeMap(), brandSenders: await this.brandSenderSet(), correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache });
        result.allowlistedUnverified = allowlisted && !verified;
        await this.selfProof(mailbox, facts, result);
        let decision = decide(result, this.cfg, {});
        // (a phishing-training email is let through, unchecked, on arrival: said so, 0.5.44)
        const training = await this.trainingOf(facts);
        if (training) decision = { action: 'none', trigger: null, why: `a phishing-training email (${training.name}): let through unchecked, as set in Settings → Phishing training. The checks below show what they would find` };
        const trainingMiss = training ? [] : await this.trainingMissOf(facts);
        // (0.6.35) A sender on Spam senders: straight to Spam, as on arrival.
        const spamSender = training ? null : await this.spamSenderFor(mailbox, facts, result, allowlisted).catch(() => null);
        if (spamSender) decision = { action: this.cfg.mode === 'enforce' ? 'move' : 'would-move', trigger: 'spam', decidedBy: 'spam-senders', why: `spam: ${spamSender.key} is on Settings → Sender lists → Spam senders (added by ${spamSender.by})` };   // (0.6.32) why a rule's header didn't make it training
        const domain = (facts.senderAddress.split('@')[1] || '').toLowerCase();
        return {
            pasted: true, training: training ? training.name : null, trainingMiss, spamSender: spamSender ? spamSender.key : null, key: null, messageId: null, rfc822MessageId: messageIdOf(facts.messageIdHeader), user: mailbox,
            receivedAt: facts.date || null, processedAt: this.now(),
            sender: { name: facts.senderName.slice(0, 200), address: facts.senderAddress.slice(0, 320), domain }, subject: facts.subject.slice(0, 300),
            status: result.status, score: result.score, signals: result.signals.slice(0, 30), links: result.links.slice(0, 20), checks: result.checks || null, ...(result.route ? { route: result.route } : {}),
            ai: result.ai ? { probability: result.ai.probability, model: result.ai.model, reasons: (result.ai.reasons || []).map(r => ({ sentence: String(r.sentence).slice(0, 160), facts: !!r.facts })) } : null,
            auth: facts.auth ? Object.assign({ dmarc: facts.auth.dmarc, spf: facts.auth.spf, dkim: facts.auth.dkim }, facts.auth.headerFrom ? { headerFrom: facts.auth.headerFrom } : {}, facts.auth.derived ? { derived: facts.auth.derived } : {}, facts.auth.gmailDmarc ? { gmailDmarc: facts.auth.gmailDmarc, tamper: facts.auth.tamper || [] } : {}, facts.auth.arcForward ? { arcForward: facts.auth.arcForward } : {}, authProofOf(facts.auth)) : null,
            attachments: facts.attachments.slice(0, 10).map(a => ({ name: a.name.slice(0, 120), type: a.type })),
            attachmentFindings: (result.attachmentFindings || []).slice(0, 12),
            action: decision.action, trigger: decision.trigger, why: decision.why, mode: this.cfg.mode,
            evidence: decision.action === 'none' ? null : result.strong ? 'strong' : 'weak', confirmedBy: result.confirmedBy || []
        };
    }

    // (0.6.113) Settings → Google Classroom (state/classroom): the teacher groups and student groups (Google Groups of the
    // organization's own domains) and the outside domains whose classes are allowed. Only Google Classroom's own invitation
    // emails are judged by them (notifications.js classroomInviteSigns). Read at most once a minute.
    async classroomSettings() {
        const c = this._classroomSettings;
        if (c && this.now() - c.read < 60 * 1000) return c.value;
        const st = await this.store.getState('classroom').catch(() => null);
        const value = { teacherGroups: [], studentGroups: [], allowedDomains: [], by: null, at: null };
        if (st) for (const k of ['teacherGroups', 'studentGroups', 'allowedDomains']) value[k] = Array.isArray(st[k]) ? st[k] : [];
        if (st) Object.assign(value, { by: st.by || null, at: st.at || null });
        this._classroomSettings = { value, read: this.now() };
        return value;
    }
    async setClassroom(body = {}, by) {
        const E = require('./engine/spruce').load();
        const items = (v) => (Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/)).map(x => String(x).trim().toLowerCase().replace(/\.$/, '')).filter(Boolean);
        const own = (d) => this.cfg.orgDomains.some(o => d === o || d.endsWith(`.${o}`));
        const groups = (v, what) => {
            const out = [...new Set(items(v))];
            for (const g of out) if (!/^[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(g) || !own(g.split('@')[1])) return { error: `${what}: ${g} isn't a group address of your own domains (${this.cfg.orgDomains.join(', ')}).`, status: 400 };
            return out.length > 10 ? { error: `${what}: at most 10 groups.`, status: 400 } : out;
        };
        const teacherGroups = groups(body.teacherGroups, 'Teacher groups');
        if (teacherGroups.error) return teacherGroups;
        const studentGroups = groups(body.studentGroups, 'Student groups');
        if (studentGroups.error) return studentGroups;
        if (teacherGroups.some(g => studentGroups.includes(g))) return { error: 'A group can\'t be both a teacher group and a student group.', status: 400 };
        const allowedDomains = [...new Set(items(body.allowedDomains).map(d => d.replace(/^@/, '').replace(/^\*\./, '')))];
        for (const d of allowedDomains) {
            if (!E.SENDER_DOMAIN_RE.test(d)) return { error: `Allowed Classroom domains: ${d} isn't a domain.`, status: 400 };
            if (E.isPersonalMailDomain(d)) return { error: `Allowed Classroom domains: ${d} is a personal mail provider, everyone's: a class run from a personal account is never allowed this way.`, status: 400 };
        }
        if (allowedDomains.length > 200) return { error: 'Allowed Classroom domains: at most 200.', status: 400 };
        const before = await this.classroomSettings();
        const value = { teacherGroups, studentGroups, allowedDomains, by, at: this.now() };
        await this.store.setState('classroom', value);
        this._classroomSettings = null; this._classroomGroups = null;
        const list = (a) => (a.length ? a.join(', ') : 'none');
        await this.adminNotice('settings', `${by} changed Settings → Google Classroom: teacher groups ${list(teacherGroups)}; student groups ${list(studentGroups)}; allowed Classroom domains ${list(allowedDomains)} (before: ${list(before.teacherGroups)}; ${list(before.studentGroups)}; ${list(before.allowedDomains)}). Only Google Classroom's invitation emails are judged by these.`);
        return { ok: true, settings: value };
    }
    // (0.6.113) The members of the teacher and student groups (with the members of groups inside them), read as DIRECTORY_ADMIN
    // every 12 hours (after a failure, every hour) and again when the settings change. Addresses are kept in memory only;
    // state/classroomGroups keeps the counts, when, and any error, for the settings page.
    async classroomGroups() {
        const s = await this.classroomSettings();
        if (!s.teacherGroups.length && !s.studentGroups.length) return null;
        const key = JSON.stringify([s.teacherGroups, s.studentGroups]);
        const now = this.now(), c = this._classroomGroups;
        if (c && c.key === key && now - c.at < (c.error ? HOUR : 12 * HOUR)) return c;
        if (!this.cfg.directoryAdmin || !this.gmail || typeof this.gmail.groupMembers !== 'function') {
            this._classroomGroups = { key, at: now, teachers: null, students: null, error: 'DIRECTORY_ADMIN isn\'t set: the groups can\'t be read (deploy/settings.env).' };
            return this._classroomGroups;
        }
        if (this._classroomLoading) return this._classroomLoading;
        this._classroomLoading = (async () => {
            const read = async (groups) => { const out = new Set(); for (const g of groups) for (const u of await this.gmail.groupMembers(this.cfg.directoryAdmin, g, this.cfg.orgDomains)) out.add(String(u).toLowerCase()); return out; };
            try {
                const teachers = s.teacherGroups.length ? await read(s.teacherGroups) : null;
                const students = s.studentGroups.length ? await read(s.studentGroups) : null;
                this._classroomGroups = { key, at: now, teachers, students, error: null };
            } catch (e) {
                const error = String(e && e.message || e).slice(0, 300);
                this._classroomGroups = { key, at: now, teachers: c && c.key === key ? c.teachers : null, students: c && c.key === key ? c.students : null, error };
                this.log.warn(JSON.stringify({ message: `Couldn't read the Google Classroom groups: ${error}` }));
            } finally { this._classroomLoading = null; }
            const g = this._classroomGroups;
            await this.store.setState('classroomGroups', { at: now, teachers: g.teachers ? g.teachers.size : null, students: g.students ? g.students.size : null, error: g.error }).catch(() => {});
            return g;
        })();
        return this._classroomLoading;
    }
    // (0.6.113) What the Classroom check is given: { allowedDomains, teachers, students, teacherNames } (teacherNames: the
    // teachers' names as colleague-name hashes, from the directory, for an invitation that shows only a name).
    async classroomContext() {
        const s = await this.classroomSettings();
        const g = await this.classroomGroups().catch(() => null);
        // (0.6.116) ownAllowed: the organization's own domains on the list, the only ones of yours that may run classes (none
        // listed: all of yours may, as before).
        const own = (d) => (this.cfg.orgDomains || []).some(o => d === o || d.endsWith(`.${o}`));
        const out = { allowedDomains: s.allowedDomains, ownAllowed: s.allowedDomains.filter(own), teachers: (g && g.teachers) || null, students: (g && g.students) || null, teacherNames: null, studentNames: null };
        const col = this.colleagues;
        if (out.teachers && col && col.byEmail) {
            if (!this._teacherNames || this._teacherNames.teachers !== out.teachers || this._teacherNames.byEmail !== col.byEmail) {
                this._teacherNames = { teachers: out.teachers, byEmail: col.byEmail, names: new Set([...out.teachers].map(t => col.byEmail.get(t)).filter(Boolean)) };
            }
            out.teacherNames = this._teacherNames.names;
            // (0.6.220) And as the staff-name check compares names (titles left out), with each surname's count among the
            // teachers, for an invitation signed "Ms. Madeup" (notifications.js classroomInviteSigns).
            const st = col.staff;
            if (st && st.byEmail) {
                if (!this._teacherStaff || this._teacherStaff.teachers !== out.teachers || this._teacherStaff.staff !== st) {
                    const surnames = new Map();
                    for (const t of out.teachers) { const sh = st.surname && st.surname.get(t); if (sh) surnames.set(sh, (surnames.get(sh) || 0) + 1); }
                    this._teacherStaff = { teachers: out.teachers, staff: st, names: new Set([...out.teachers].map(t => st.byEmail.get(t)).filter(Boolean)), surnames };
                }
                out.teacherStaffNames = this._teacherStaff.names;
                out.teacherSurnames = this._teacherStaff.surnames;
            }
        }
        // (0.6.121) The students' names too: a Classroom notification about one of them (a late submission, a comment) is
        // about someone of yours.
        if (out.students && col && col.byEmail) {
            if (!this._studentNames || this._studentNames.students !== out.students || this._studentNames.byEmail !== col.byEmail) {
                this._studentNames = { students: out.students, byEmail: col.byEmail, names: new Set([...out.students].map(t => col.byEmail.get(t)).filter(Boolean)) };
            }
            out.studentNames = this._studentNames.names;
        }
        return out;
    }
    // The colleague-name check's list: the full name of everyone in the directory, kept only as one-way hashes
    // (the extension's colleagueNameHash: "Notreal, Avery" = "Avery Notreal"), in memory, read again every 12 hours
    // (after a failure, every hour). Off (null) without DIRECTORY_ADMIN or with COLLEAGUE_NAMES=off; a
    // failed read (no Users → Read privilege or no admin.directory.user.readonly scope) keeps the last list
    // and is noted in state/colleagueNames for Health → Service status, never alerted. Emails checked
    // while it is being read wait for the same read.
    async colleagueNames() {
        if (!this.cfg.colleagueNames || !this.cfg.directoryAdmin || !this.gmail || typeof this.gmail.userNames !== 'function') return null;
        const now = this.now(), c = this.colleagues;
        if (c && now - c.at < (c.error ? HOUR : 12 * HOUR)) return c.hashes;
        if (this.colleaguesLoading) return this.colleaguesLoading;
        this.colleaguesLoading = (async () => {
            try {
                const E = require('./engine/spruce').load();
                const names = await this.gmail.userNames(this.cfg.directoryAdmin);
                // Each { name, email } (or a name alone): only one-way hashes are kept, in memory.
                const people = names.map(n => (typeof n === 'string' ? { name: n, email: '' } : n || {}));
                const hashes = new Set(people.map(p => E.colleagueNameHash(p.name)).filter(Boolean));
                const byEmail = new Map(people.filter(p => p.email).map(p => [String(p.email).toLowerCase(), E.colleagueNameHash(p.name)]).filter(([, h]) => h));
                // (0.6.94) Each address's (and alias's) own name, hashed, for a staff name on another staff account (staff-names.js).
                const staff = StaffNames.staffDirectory(people);
                const createdAt = new Map(people.filter(p => p.email && typeof p.createdAt === 'number').map(p => [String(p.email).toLowerCase(), p.createdAt]));
                const aliases = new Map(people.filter(p => p.email).map(p => [String(p.email).toLowerCase(), [].concat(p.aliases || []).map(a => String(a).toLowerCase())]));
                this.colleagues = { hashes, byEmail, staff, createdAt, aliases, at: now, error: null };
                await this.store.setState('colleagueNames', { at: now, names: hashes.size, error: null }).catch(() => {});
            } catch (e) {
                const error = String(e && e.message || e).slice(0, 300);
                this.colleagues = { hashes: c ? c.hashes : null, byEmail: c ? c.byEmail : null, staff: c ? c.staff : null, createdAt: c ? c.createdAt : null, aliases: c ? c.aliases : null, at: now, error };
                await this.store.setState('colleagueNames', { at: now, names: c && c.hashes ? c.hashes.size : 0, error }).catch(() => {});
                if (!c || !c.error) this.log.warn(JSON.stringify({ message: `Couldn't read the directory's names for the colleague-name check: ${error}` }));
            } finally { this.colleaguesLoading = null; }
            return this.colleagues.hashes;
        })();
        return this.colleaguesLoading;
    }

    // (0.6.94) The directory's names by address (staff-names.js), and the accounts an admin allowed to send under staff names
    // (state staffNameSenders: address → { by, at }), read at most once a minute. Both given to every check (analyze ctx).
    staffDirectory() { return (this.colleagues && this.colleagues.staff) || null; }
    // (0.6.96) The end of the learning period after the install (installedAt + FIRST_SEEN_LEARNING_DAYS): senders first seen
    // before then get no history for the AI (context-facts.js checkFacts). (0.6.96) A mailbox created less than
    // NEW_MAILBOX_DAYS ago (the directory's creationTime: a new hire, a new Workspace) has no earlier mail: its conversations
    // count as unknown, for the rules' fake-reply check and the AI (youngMailbox).
    async historySince() {
        const at = this.installedAt || (this.installedAt = (await this.store.getState('installedAt').catch(() => null)) || null);
        return typeof at === 'number' ? at + this.cfg.firstSeenLearningDays * DAY : null;
    }
    // (0.6.97) The conversation can't be judged from this mailbox: it is new (youngMailbox), or the email reached it without
    // naming it on To or Cc (a group it was just added to, Bcc, an alias the directory doesn't list, a forward): the
    // mailbox may never have had the earlier emails though the conversation is real.
    threadUnknown(user, facts) {
        if (this.youngMailbox(user)) return true;
        const u = String(user || '').toLowerCase();
        const mine = new Set([u, ...(((this.colleagues && this.colleagues.aliases) || new Map()).get(u) || [])]);
        const p = (facts && facts.people) || {};
        const named = [...(p.to || []), ...(p.cc || [])].map(x => String((x && x.address) || '').toLowerCase()).filter(Boolean);
        return !named.some(a => mine.has(a));
    }
    youngMailbox(user) {
        const c = this.colleagues, at = c && c.createdAt && c.createdAt.get(String(user || '').toLowerCase());
        return typeof at === 'number' && this.now() - at < NEW_MAILBOX_DAYS * DAY;
    }
    async staffNameSendersSet() {
        if (!this._staffSenders || this.now() - this._staffSenders.at > 60000) this._staffSenders = { at: this.now(), all: (await this.store.getState('staffNameSenders').catch(() => null)) || {} };
        // (0.6.221) Address → the Set of name hashes it may sign with, or null (an allowance from before 0.6.221: every name).
        return new Map(Object.entries(this._staffSenders.all).map(([a, v]) => [a, v && Array.isArray(v.names) ? new Set(v.names) : null]));
    }
    // (0.6.199) Settings → Sender lists → Known phone numbers (state knownPhones: number → { label, by, at }): numbers whose
    // owner your admins know (a vendor's support line, your own offices), so a "call this number" email that gives only those
    // isn't counted (src/engine/phones.js). Read at most once a minute; given to every check (ctx.knownPhones).
    // (0.6.199) The FTC's reported numbers (src/intel/ftc.js): (number) → { count, days } or null; null with no key saved.
    async ftcLookup() {
        const f = this.intel && this.intel.ftc;
        if (!f) return null;
        try { return (await this.intel.keys.ftc.get()) ? await f.lookupFn() : null; } catch (e) { return null; }
    }
    // (0.6.199) Both lists together (the FTC's with a key, the FCC's always): (number) → { ftc, fcc, days } or null.
    async reportedLookup() {
        const [ftc, fcc] = await Promise.all([this.ftcLookup(), (async () => { try { return this.intel && this.intel.fcc ? await this.intel.fcc.lookupFn() : null; } catch (e) { return null; } })()]);
        if (!ftc && !fcc) return null;
        return (n) => {
            const a = ftc && ftc(n), b = fcc && fcc(n);
            return a || b ? { ftc: a ? a.count : 0, fcc: b ? b.count : 0, days: (a || b).days, count: (a ? a.count : 0) + (b ? b.count : 0) } : null;
        };
    }
    async ftcStep({ budgetMs = 20000 } = {}) {
        const f = this.intel && this.intel.ftc;
        return f ? f.step({ budgetMs }) : null;
    }
    async knownPhonesMap() {
        if (!this._knownPhones || this.now() - this._knownPhones.at > 60000) this._knownPhones = { at: this.now(), all: (await this.store.getState('knownPhones').catch(() => null)) || {} };
        return new Map(Object.entries(this._knownPhones.all).map(([n, v]) => [n, String((v && v.label) || 'a known number')]));
    }
    async knownPhoneList() {
        const all = (await this.store.getState('knownPhones')) || {};
        const builtIn = [...require('./engine/phones').KNOWN].map(([number, label]) => ({ number, label, builtIn: true }));
        const learned = (await this.store.getState('learnedPhones')) || {};
        return { list: Object.entries(all).map(([number, v]) => ({ number, label: v.label, by: v.by, at: v.at })).sort((a, b) => (b.at || 0) - (a.at || 0)), builtIn,
            learned: Object.entries(learned).map(([id, v]) => ({ id, number: v.number, domain: v.domain, by: v.by, at: v.at, key: v.key || null, from: v.from || 'answer', days: v.days || null, since: v.since || null })).sort((a, b) => (b.at || 0) - (a.at || 0)) };
    }
    // (0.6.199) Numbers learned from safe answers (state learnedPhones: "number@domain" → { number, domain, by, at, key }): a
    // "call this number" email marked safe, from an outside company's own domain Gmail confirmed, teaches its toll-free
    // numbers as that domain's own (src/engine/phones.js learnablePhones). They count only in that domain's confirmed mail.
    async learnedPhonesMap() {
        if (!this._learnedPhones || this.now() - this._learnedPhones.at > 60000) this._learnedPhones = { at: this.now(), all: (await this.store.getState('learnedPhones').catch(() => null)) || {} };
        const m = new Map();
        for (const v of Object.values(this._learnedPhones.all)) if (v && v.number && v.domain) m.set(v.number, [...(m.get(v.number) || []), v.domain]);
        return m;
    }
    async learnPhones(rec, by) {
        const P = require('./engine/phones');
        const senderDomain = ST.senderDomain(spruce.load(), { senderAddress: rec && rec.sender && rec.sender.address }, this.cfg.orgDomains);
        const platform = !!(rec && rec.sender && (isPlatformDomain(rec.sender.address) || require('./engine/callback').PAY_SERVICES.has(senderDomain || '')));
        const { numbers } = P.learnablePhones(rec, { senderDomain, platform, reported: await this.reportedLookup() });
        if (!numbers.length) return [];
        const all = Object.assign({}, (await this.store.getState('learnedPhones')) || {});
        const added = [];
        for (const n of numbers) {
            const id = `${n}@${senderDomain}`;
            if (all[id]) continue;
            if (Object.keys(all).length >= LEARNED_PHONES_MAX) break;
            all[id] = { number: n, domain: senderDomain, by, at: this.now(), key: rec.key };
            added.push(id);
        }
        if (!added.length) return [];
        await this.store.setState('learnedPhones', all);
        this._learnedPhones = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} marked safe an email from ${senderDomain} that gives ${added.length === 1 ? 'a toll-free number' : `${added.length} toll-free numbers`} to call: learned as ${senderDomain}'s own (Settings → Sender lists → Known phone numbers).` });
        return added;
    }
    // Taken off: Undo, an admin's Remove, or a Phishing or Spam answer on mail from that domain giving the number.
    async forgetLearnedPhones(ids, by, why = '', { block = true } = {}) {
        const all = Object.assign({}, (await this.store.getState('learnedPhones')) || {});
        const gone = (ids || []).filter(id => all[id]);
        if (!gone.length) return { error: 'That number isn\'t on the list.', status: 404 };
        const fromMail = gone.filter(id => all[id].from === 'mail');
        for (const id of gone) delete all[id];
        await this.store.setState('learnedPhones', all);
        this._learnedPhones = null;
        // (0.6.267) A number learned from a company's own mail and removed isn't learned from its mail again (a Phishing or
        // Spam answer instead stops its domain for PHONE_BLOCK_MS: blockPhonesOf).
        if (block && fromMail.length) {
            const st = (await this.store.getState('phoneSightings')) || {};
            const seen = Object.assign({}, st.seen || {}), blocked = Object.assign({}, st.blocked || {});
            for (const id of fromMail) { blocked[id] = true; delete seen[id]; }
            await this.store.setState('phoneSightings', { seen, blocked });
        }
        if (why) await this.store.addEvent({ kind: 'settings', text: `${by} ${why}: ${gone.map(id => id.replace('@', ' from ')).join(', ')}.` });
        return { ok: true, removed: gone };
    }
    async unlearnPhonesOf(rec, by) {
        const senderDomain = ST.senderDomain(spruce.load(), { senderAddress: rec && rec.sender && rec.sender.address }, this.cfg.orgDomains);
        const sg = ((rec && rec.signals) || []).find(x => x && x.kind === 'callback-numbers' && Array.isArray(x.phones));
        if (!senderDomain || !sg) return null;
        const ids = sg.phones.map(n => `${n}@${senderDomain}`);
        const all = (await this.store.getState('learnedPhones')) || {};
        if (!ids.some(id => all[id])) return null;
        return this.forgetLearnedPhones(ids, by, 'answered Phishing or Spam on an email giving a number learned from a safe answer, so it was taken off');
    }
    // (0.6.267) Numbers learned from a company's own mail. A clean email from an outside company's own domain that Gmail
    // confirmed (the same senders a safe answer teaches: src/engine/phones.js learnablePhones) notes the toll-free numbers it
    // gives, once a day each; on PHONE_SIGHT_DAYS days at least PHONE_SIGHT_SPAN apart, a number is learned as that domain's
    // own (learnedPhones, from: 'mail'), and counts only in that domain's confirmed mail. Never from a personal account, a
    // platform or payment service, mail from inside or forwarded, or a number the FTC's or FCC's complaints named.
    async notePhoneSightings(facts, result, { relay = false, now, day }) {
        if (relay || !result || result.inside || result.status !== 'clean' || !result.verified || !facts.auth || facts.auth.dmarc !== 'pass') return;
        const P = require('./engine/phones');
        const domain = ST.senderDomain(spruce.load(), facts, this.cfg.orgDomains);
        if (!domain || isPlatformDomain(facts.senderAddress) || require('./engine/callback').PAY_SERVICES.has(domain)) return;
        let numbers = P.numbersIn(`${facts.subject || ''}\n${String(facts.visibleText || '').slice(0, 20000)}`).filter(n => P.tollFree(n) && !P.KNOWN.has(n));
        if (!numbers.length) return;
        const [known, learned, reported] = await Promise.all([this.knownPhonesMap(), this.learnedPhonesMap(), this.reportedLookup()]);
        numbers = numbers.filter(n => !known.has(n) && !(learned.get(n) || []).includes(domain) && !(typeof reported === 'function' && reported(n)));
        for (const n of numbers.slice(0, 5)) {
            const id = `${n}@${domain}`;
            if (!this.phoneBuf.has(`${id}|${day}`)) this.phoneBuf.set(`${id}|${day}`, { id, number: n, domain, day, at: now });
        }
        if (!this.statFlushMs || this.phoneBuf.size >= 500) await this.flushPhones();
    }
    // A flagged email from a company starts its numbers' count over.
    async notePhoneFlag(facts) {
        const domain = ST.senderDomain(spruce.load(), facts, this.cfg.orgDomains);
        if (!domain) return;
        this.phoneResets.add(domain);
        if (!this.statFlushMs) await this.flushPhones();
    }
    async flushPhones() {
        if (!this.phoneBuf.size && !this.phoneResets.size) return;
        const buf = [...this.phoneBuf.values()], resets = this.phoneResets;
        this.phoneBuf = new Map(); this.phoneResets = new Set();
        const now = this.now();
        const st = (await this.store.getState('phoneSightings')) || {};
        const seen = Object.assign({}, st.seen || {}), blocked = Object.assign({}, st.blocked || {});
        for (const k of Object.keys(blocked)) if (blocked[k] !== true && !(blocked[k] > now)) delete blocked[k];
        for (const k of Object.keys(seen)) if (resets.has(seen[k].domain)) delete seen[k];
        for (const b of buf) {
            if (resets.has(b.domain) || blocked[b.domain] || blocked[b.id]) continue;
            const e = seen[b.id] || { number: b.number, domain: b.domain, days: [], first: b.at };
            if (!e.days.includes(b.day)) e.days = [...e.days, b.day].slice(-10);
            e.first = Math.min(e.first || b.at, b.at); e.last = Math.max(e.last || 0, b.at);
            seen[b.id] = e;
        }
        // Ready: learned, and no longer counted.
        const ready = Object.entries(seen).filter(([, e]) => e.days.length >= PHONE_SIGHT_DAYS && e.last - e.first >= PHONE_SIGHT_SPAN);
        const added = [];
        if (ready.length) {
            const all = Object.assign({}, (await this.store.getState('learnedPhones')) || {});
            for (const [id, e] of ready) {
                delete seen[id];
                if (all[id]) continue;
                if (Object.keys(all).length >= LEARNED_PHONES_MAX) break;
                all[id] = { number: e.number, domain: e.domain, by: 'its own mail', from: 'mail', days: e.days.length, since: e.first, at: now, key: null };
                added.push(all[id]);
            }
            if (added.length) { await this.store.setState('learnedPhones', all); this._learnedPhones = null; }
        }
        const keys = Object.keys(seen);
        if (keys.length > PHONE_SIGHTINGS_MAX) for (const k of keys.sort((a, b) => (seen[a].last || 0) - (seen[b].last || 0)).slice(0, keys.length - PHONE_SIGHTINGS_MAX)) delete seen[k];
        await this.store.setState('phoneSightings', { seen, blocked });
        for (const x of added) await this.store.addEvent({ kind: 'settings', text: `A toll-free number in ${x.domain}'s own mail (confirmed by Gmail, nothing flagged, on ${x.days} days over ${Math.round((now - x.since) / DAY)} days) was learned as ${x.domain}'s own: ${require('./engine/phones').shown(x.number)} (Settings → Sender lists → Known phone numbers).` });
        return added;
    }
    // A Phishing or Spam answer on a company's email: its numbers learned from its mail are taken off, and none is counted or
    // learned from its mail for PHONE_BLOCK_MS.
    async blockPhonesOf(rec, by) {
        const domain = ST.senderDomain(spruce.load(), { senderAddress: rec && rec.sender && rec.sender.address }, this.cfg.orgDomains);
        if (!domain) return null;
        await this.flushPhones();
        const st = (await this.store.getState('phoneSightings')) || {};
        const seen = Object.assign({}, st.seen || {}), blocked = Object.assign({}, st.blocked || {});
        for (const k of Object.keys(seen)) if (seen[k].domain === domain) delete seen[k];
        if (blocked[domain] !== true) blocked[domain] = this.now() + PHONE_BLOCK_MS;
        await this.store.setState('phoneSightings', { seen, blocked });
        const all = (await this.store.getState('learnedPhones')) || {};
        const ids = Object.keys(all).filter(id => all[id] && all[id].from === 'mail' && all[id].domain === domain);
        return ids.length ? this.forgetLearnedPhones(ids, by, `answered Phishing or Spam on an email from ${domain}, so the numbers learned from its own mail were taken off`, { block: false }) : null;
    }
    async addKnownPhone(number, label, by) {
        const n = require('./engine/phones').normalize(number);
        const l = String(label || '').replace(/\s+/g, ' ').trim().slice(0, 80);
        if (!n) return { error: 'That isn\'t a North American phone number (10 digits, area code first).', status: 400 };
        if (!l) return { error: 'Say whose number it is (the company or office it reaches).', status: 400 };
        const all = Object.assign({}, (await this.store.getState('knownPhones')) || {});
        if (!all[n] && Object.keys(all).length >= 500) return { error: 'The list is full (500 numbers): remove some first.', status: 409 };
        all[n] = { label: l, by, at: this.now() };
        await this.store.setState('knownPhones', all);
        this._knownPhones = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} added a known phone number (${l}): a "call this number" email that gives only known numbers isn't counted as the callback scam (Settings → Sender lists → Known phone numbers).` });
        return { ok: true, number: n };
    }
    async removeKnownPhone(number, by) {
        const n = require('./engine/phones').normalize(number);
        const all = Object.assign({}, (await this.store.getState('knownPhones')) || {});
        if (!n || !all[n]) return { error: 'That number isn\'t on the list.', status: 404 };
        const label = all[n].label;
        delete all[n];
        await this.store.setState('knownPhones', all);
        this._knownPhones = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} removed a known phone number (${label}).` });
        return { ok: true };
    }
    async staffNameSenderList() {
        const all = (await this.store.getState('staffNameSenders')) || {};
        // (0.6.221) names: how many staff names the account may sign with (null: every name, an allowance from before 0.6.221).
        return Object.entries(all).map(([company, v]) => ({ company, by: v.by, at: v.at, names: Array.isArray(v.names) ? v.names.length : null, namesAt: v.namesAt || v.at }))
            .sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    // (0.6.221) Allowed for one name (nameHash, the one-way hash staff-names.js gives; never the name itself): the account's
    // mail signed with that name isn't counted as posing as a colleague; another name still is. At most STAFF_SENDER_NAMES
    // names an account. An allowance from before 0.6.221 (no names) covers every name and is left as it is.
    // Returns { address, name, created } when something was added, else null.
    // (0.6.278) Mark safe on an email one of whose links was called a brand's look-alike (wal-mart.com, Walmart's own): that
    // link's domain goes on the allowed link domains (Settings → Sender lists), where the look-alike check passes it over in
    // everyone's mail from now on (the other link checks still apply). An admin's answer only (not a moderator's, nor one the
    // service gave itself); never the organization's own domains or a domain the list refuses (linkDomainRefused). Undo takes
    // off what it added. Returns the domains added.
    // One at a time (a bulk answer marks ten at once): each reads the list the one before wrote.
    allowLookalikeLinks(rec, by) { return this.linksInTurn(() => this.allowLookalikeLinks0(rec, by)); }
    unallowLookalikeLinks(domains, by) { return this.linksInTurn(() => this.unallowLookalikeLinks0(domains, by)); }
    linksInTurn(fn) { const p = (this._linksTurn || Promise.resolve()).then(fn, fn); this._linksTurn = p.catch(() => {}); return p; }
    async allowLookalikeLinks0(rec, by) {
        const E = spruce.load();
        const found = new Set();
        for (const l of rec.links || []) {
            const m = /^look-alike domain: (\S+) /.exec(String((l && l.reason) || ''));
            if (!m) continue;
            const host = m[1].toLowerCase().replace(/\.+$/, '');
            const reg = E.registrableDomain(host) || host;
            if (reg && DOMAIN_RE.test(reg)) found.add(reg);
        }
        if (!found.size) return [];
        await this.refreshPolicy({ force: true });
        const before = asList(this.cfg.allowLinkDomains || []);
        const have = require('./link-sites').linkSiteDomains(before);
        const org = (this.cfg.orgDomains || []).map(d => String(d).toLowerCase());
        const add = [...found].filter(d => !have.some(h => d === h || d.endsWith(`.${h}`))
            && !org.some(o => d === o || d.endsWith(`.${o}`) || o.endsWith(`.${d}`)) && !linkDomainRefused(d, E)).slice(0, 5);
        if (!add.length || before.length + add.length > MAX_ALLOWED) return [];
        const value = before.concat(add);
        const row = { value, env: this.cfg.envPolicy.allowLinkDomains, before, by, at: this.now() };
        await this.store.setState('policy-allowLinkDomains', row);
        this.policyState.allowLinkDomains = row; this.applyPolicy();
        await this.store.addEvent({ kind: 'policy', by, text: `${by} marked an email from ${rec.sender && rec.sender.address} to ${rec.user} safe, whose link${add.length === 1 ? '' : 's'} to ${add.join(', ')} ${add.length === 1 ? 'was' : 'were'} called a look-alike of a well-known brand: added to the allowed link domains (Settings → Sender lists), so ${add.length === 1 ? 'it isn\'t' : 'they aren\'t'} called a look-alike again in anyone's mail. The other link checks still apply. Undo on the email, or remove ${add.length === 1 ? 'it' : 'them'} there, takes ${add.length === 1 ? 'it' : 'them'} off.` });
        return add;
    }
    // (0.6.278) Undo: off the allowed link domains again (only those still there).
    async unallowLookalikeLinks0(domains, by) {
        await this.refreshPolicy({ force: true });
        const before = asList(this.cfg.allowLinkDomains || []);
        const value = before.filter(x => !domains.includes(x));
        if (value.length === before.length) return;
        const row = { value, env: this.cfg.envPolicy.allowLinkDomains, before, by, at: this.now() };
        await this.store.setState('policy-allowLinkDomains', row);
        this.policyState.allowLinkDomains = row; this.applyPolicy();
        await this.store.addEvent({ kind: 'policy', by, text: `${by} undid a Mark safe answer: ${domains.join(', ')} taken off the allowed link domains.` });
    }
    async addStaffNameSender(address, by, nameHash = '') {
        const a = String(address || '').toLowerCase(), n = /^[0-9a-f]{16}$/.test(String(nameHash || '')) ? String(nameHash) : '';
        const all = Object.assign({}, (await this.store.getState('staffNameSenders')) || {});
        if (!a) return null;
        const had = all[a];
        if (had && !Array.isArray(had.names)) return null;                       // every name already
        if (had && (!n || had.names.includes(n) || had.names.length >= STAFF_SENDER_NAMES)) return null;
        if (!had && Object.keys(all).length >= 500) return null;
        all[a] = had ? Object.assign({}, had, { names: [...had.names, n], namesAt: this.now() }) : Object.assign({ by, at: this.now() }, n ? { names: [n], namesAt: this.now() } : {});
        await this.store.setState('staffNameSenders', all);
        this._staffSenders = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} marked safe an email from ${a} signed with another staff member's name: ${a}'s mail signed with that name isn't checked for it again${n ? '; another staff name still is' : ''} (Settings → Sender lists → Accounts that send under staff names).` });
        return { address: a, name: n, created: !had };
    }
    // name: (0.6.221) only that name's allowance (an Undo of the Mark safe that added it); the account goes when it has none left.
    async removeStaffNameSender(address, by, { quiet = false, name = '' } = {}) {
        const a = String(address || '').toLowerCase();
        const all = Object.assign({}, (await this.store.getState('staffNameSenders')) || {});
        if (!all[a]) return { error: 'That account isn\'t on the list.', status: 404 };
        if (name && Array.isArray(all[a].names) && all[a].names.length > 1) all[a] = Object.assign({}, all[a], { names: all[a].names.filter(x => x !== name) });
        else delete all[a];
        await this.store.setState('staffNameSenders', all);
        this._staffSenders = null;
        if (!quiet) await this.store.addEvent({ kind: 'settings', text: `${by} removed ${a} from Accounts that send under staff names: its mail is checked for another staff member's name again.` });
        return { ok: true, list: await this.staffNameSenderList() };
    }
    // The recipient's own name's hash (colleagueNames), or ''.
    // (0.6.111) The link follower (src/intel/follow.js) when Settings → Policy → Follow links is short or all; else null.
    // (0.6.111) Bound to the setting's mode ('short' or 'all') and the organization's own domains (never followed).
    linkFollower() {
        const mode = this.cfg.followLinks;
        if (mode !== 'short' && mode !== 'all') return null;
        if (!this._follower) this._follower = (this.intel && this.intel.follower) || require('./intel/follow').createFollower({ engine: spruce.load(), store: this.store, log: this.log, now: () => this.now() });
        const f = this._follower, opts = { mode, orgDomains: this.cfg.orgDomains || [] };
        // (0.6.161) Settings → Policy → Landing page (src/intel/landing.js): the page a followed link ends on, read once, never run.
        let landing;
        if (this.cfg.landingPage) {
            if (!this._landing) this._landing = (this.intel && this.intel.landing) || require('./intel/landing').createLandingReader({ engine: spruce.load(), follower: f, store: this.store, log: this.log, now: () => this.now(),
                onRead: () => this.count(this.dayOf(this.now()), 'landingRead') });
            const L = this._landing;
            // (0.6.231) readForm too: without it the Google Forms a link leads to (0.6.227, 0.6.229) were never read outside the tests.
            landing = { PER_EMAIL: L.PER_EMAIL, read: (u, x) => L.read(u, Object.assign({}, opts, x)), readForm: (u) => L.readForm(u) };
        }
        // (0.6.163) signInOnly: whether Follow links refuses a link only for its sign-in words (its landing page may then be read
        // as a sign-in address: src/intel/landing.js); only with Landing page on.
        return { mode, PER_EMAIL: f.PER_EMAIL, eligible: (u, t, x) => f.eligible(u, t, Object.assign({}, opts, x)), follow: (u, t, x) => f.follow(u, t, Object.assign({}, opts, x)),
            ...(landing ? { landing, signInOnly: (u, t, x) => typeof f.refusal === 'function' && f.refusal(u, t, Object.assign({}, opts, x)) === 'sign-in-words' } : {}) };
    }
    // (0.6.162) The sender's mail records (src/intel/mailrecords.js): MX of the sender's and Reply-To domains, and BIMI and DMARC
    // when Gmail confirmed the sender, from Cloudflare's public resolver; weight-0 signs only. null without the network checks
    // (tests, or no way to reach DNS): nothing is looked up.
    mailRecordsReader() {
        if (this._mailRecords !== undefined) return this._mailRecords;
        const own = this.intel && this.intel.mailRecords;
        this._mailRecords = own || (this.intel && this.intel.http ? require('./intel/mailrecords').createMailRecords({ http: this.intel.http, store: this.store, engine: spruce.load(), log: this.log, now: () => this.now() }) : null);
        return this._mailRecords;
    }
    // (0.6.161) aiFacts5.linkSitesNew (src/context-facts.js): for each of the email's first link sites (registrable domains; never
    // the organization's own, a big brand's or a free-mail service's, which the re-check index leaves out), whether an earlier
    // email to the organization, received in the re-check window (RECHECK_DAYS), had it: the re-check index (src/recheck.js)
    // holds each delivered email's link sites as hashes (its sender's and Reply-To domains too). Only for an outside email being
    // recorded, one small query a site; null when re-checking is off or the store can't say. Nothing is decided on it.
    async linkSitesNew(result, msg, user) {
        const f5 = result && result.aiFacts5;
        if (!f5 || result.inside || !this.cfg.recheck || !this.store.findIndexed) return;
        const E = spruce.load(), org = this.cfg.orgDomains || [];
        const sites = (result.linkDomains || []).map(d => String(d || '').toLowerCase()).filter(d => d.includes('.') && !org.some(o => d === o || d.endsWith(`.${o}`))
            && !(E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(d)) && !E.isPersonalMailDomain(d)).slice(0, CF.LINK_SITES);
        if (!sites.length) { f5.linkSitesNew = []; return; }
        const rx = Number(msg && msg.internalDate) || this.now(), since = rx - (this.cfg.recheckDays || 7) * DAY;
        try {
            f5.linkSitesNew = await Promise.all(sites.map(async (site) => {
                const got = await this.store.findIndexed([`d${recheckHash(site)}`], since, 5);
                return { site, first: !got.some(g => g.receivedAt < rx && !(g.user === user && g.id === (msg && msg.id))) };
            }));
        } catch (e) { f5.linkSitesNew = null; }
    }
    // (0.6.128) The reader's own name on a personal account (result.selfPersonal): proven theirs when they have written to that
    // account from this mailbox (mailbox-history.js readerWrote); then the AI's score alone doesn't even leave it for review
    // (policy.js). The account: a platform share's person, or the sender.
    async selfProof(user, facts, result) {
        if (!result || !result.selfPersonal || !this.mailboxHistory || typeof this.mailboxHistory.readerWrote !== 'function') return;
        const relay = platformNotification(facts, this.cfg.orgDomains);
        const address = String((relay && relay.address) || facts.senderAddress || '').toLowerCase();
        if (!address) return;
        const wrote = await this.mailboxHistory.readerWrote(user, address, senderHash(address), senderHash(user)).catch(() => null);
        if (wrote) result.selfProven = true;
    }
    selfNameHash(user) { const c = this.colleagues; return (c && c.byEmail && c.byEmail.get(String(user || '').toLowerCase())) || ''; }

    // Whether the AI model reads mail from inside the organization (verified: your domains, DMARC passing):
    // AI_SCANS_INSIDE (Settings → Policy), off by default; AI_MOVES_INSIDE needs it, so it counts too.
    aiReadsInside() { return !!(this.cfg.aiScansInside || this.cfg.aiMovesInside); }

    // "Show more" on an email's AI opinion: what the model reads of it, sentence by sentence, each with how far
    // it leans toward phishing, so an admin can decide with the surrounding text. Read from Gmail now (the
    // service stores no email text), with addresses, phone numbers and long numbers already replaced as the
    // model sees them; nothing is stored or moved, and Activity notes who looked.
    async aiContext(key, by) {
        const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
        const rec = await this.store.getRecord(key);
        if (!rec || !rec.user || !rec.messageId) fail(404, 'That email isn\'t recorded.');
        let msg;
        try { msg = await this.gmail.raw(rec.user, rec.messageId); }
        catch (e) { if (e && e.status === 404) fail(404, 'The email is no longer in the mailbox (deleted for good): its text can\'t be read.'); throw e; }
        if (!msg || !msg.raw || !msg.raw.length) fail(404, 'The email is no longer in the mailbox: its text can\'t be read.');
        // (0.6.120) With the facts the AI was given when the email arrived (rec.aiContext: the sender's history with you, the
        // conversation, how many of your people got it, Gmail's category), so "the AI now" reads what it read then. Without
        // them a Classroom notification scored 98% on arrival and 32% here, and the two numbers couldn't be compared.
        const facts = await this.withDmarcException(await readMessage(msg.raw, { ownDomains: this.cfg.orgDomains }));
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        const result = await analyze(facts, { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), knownPhones: await this.knownPhonesMap(), reportedPhone: await this.reportedLookup(), learnedPhones: await this.learnedPhonesMap(), historySince: await this.historySince(), mailbox: rec.user, orgDomains: this.cfg.orgDomains, allowLinkDomains: await this.allowLinkDomainsNow(), trusted: allowlisted && verified, firstTime: false, intel: this.intel, keepAiFacts: true, extraFacts: rec.aiContext || null, colleagues: await this.colleagueNames(), selfNameHash: this.selfNameHash(rec.user), classroom: await this.classroomContext(), aiInside: this.aiReadsInside(), lookalikes: await this.lookalikeMap(), brandSenders: await this.brandSenderSet(), correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache });
        const skipped = result.ai && result.ai.skipped;
        // (0.5.66) The whole email: every sentence of its visible text (the service reads at most about 20,000
        // characters of any email), not only the 8,000 the model is given; the model's own cut of a long text keeps
        // its start and end, so the score is the same.
        const reading = !skipped && result.language.english ? await aiReading(Object.assign({}, result.aiFacts, { bodyText: String(facts.visibleText || '') })) : null;
        await this.store.addEvent({ kind: 'check', user: rec.user,
            text: `${by} opened an email (the whole email and what the AI reads of it) to ${rec.user} from ${(rec.sender && rec.sender.domain) || 'an unknown sender'} (read from Gmail just now; nothing stored).` });
        // (0.6.6) The email itself, whatever the AI did with it (it skips mail from inside and other languages, and a
        // picture or an attachment has no text for it): as received, read from Gmail now, never stored. Text only:
        // the page never renders its HTML, loads its pictures or makes its links clickable.
        const cut = (t, n) => { t = String(t || ''); return t.length > n ? `${t.slice(0, n)}…` : t; };
        const ppl = (l) => (l || []).slice(0, 50).map(p => ({ name: cut(p.name, 200), address: cut(p.address, 320) }));
        const email = {
            subject: cut(facts.subject, 1000), date: facts.date || null,
            from: { name: cut(facts.senderName, 200), address: facts.senderAddress }, to: ppl(facts.people && facts.people.to), cc: ppl(facts.people && facts.people.cc),
            replyTo: ppl(facts.people && facts.people.replyTo),
            text: cut(facts.visibleText, 20000), quoted: cut(facts.quotedText, 20000), hidden: cut(facts.hiddenText, 5000),
            links: (facts.links || []).slice(0, 200).map(l => ({ text: cut(l.text, 300), href: cut(l.href, 2000), hidden: !!l.hidden })),
            attachments: (facts.attachments || []).slice(0, 50).map(a => ({ name: cut(a.name, 300), type: cut(a.type, 100), size: a.size || 0 })),
            pictures: facts.pictures || 0
        };
        return { language: result.language, reading, skipped: skipped || null, email };
    }

    // (0.6.209) The email's window, for an admin: the email as Gmail has it (its original: every header and part, like
    // Gmail's "Show original"), and its attachments and pictures inspected (src/file-inspect.js). Read from Gmail now,
    // never stored; nothing in them is opened, shown or run. Activity notes who looked.
    async readForAdmin(key, what) {
        const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
        const rec = await this.store.getRecord(key);
        if (!rec || !rec.user || !rec.messageId) fail(404, 'That email isn\'t recorded.');
        let msg;
        try { msg = await this.gmail.raw(rec.user, rec.messageId); }
        catch (e) { if (e && e.status === 404) fail(404, `The email is no longer in the mailbox (deleted for good): ${what} can't be read.`); throw e; }
        if (!msg || !msg.raw || !msg.raw.length) fail(404, `The email is no longer in the mailbox: ${what} can't be read.`);
        return { rec, raw: msg.raw };
    }
    async emailOriginal(key, by) {
        const { rec, raw } = await this.readForAdmin(key, 'its original');
        const text = raw.slice(0, ORIGINAL_MAX).toString('utf8');
        await this.store.addEvent({ kind: 'check', user: rec.user,
            text: `${by} viewed the original of an email (every header and part) to ${rec.user} from ${(rec.sender && rec.sender.domain) || 'an unknown sender'} (read from Gmail just now; nothing stored).` });
        return { original: text, bytes: raw.length, cut: raw.length > ORIGINAL_MAX };
    }
    async inspectAttachments(key, by) {
        const { rec, raw } = await this.readForAdmin(key, 'its attachments');
        const facts = await readMessage(raw, { ownDomains: this.cfg.orgDomains });
        const hl = this.intel && this.intel.hashLookup;
        const out = await require('./file-inspect').inspectFiles(facts.attachmentFiles || [], { lookup: hl ? (shas) => hl.lookup(shas) : null });
        const bad = out.files.filter(f => f.verdict === 'danger').length, odd = out.files.filter(f => f.verdict === 'warn').length;
        await this.store.addEvent({ kind: 'check', user: rec.user,
            text: `${by} inspected the attachments and pictures (${out.files.length}) of an email to ${rec.user} from ${(rec.sender && rec.sender.domain) || 'an unknown sender'}: ${bad} dangerous, ${odd} suspicious${out.files.some(f => f.known) ? `, ${out.files.filter(f => f.known).length} known malware` : ''} (read from Gmail just now; nothing opened or stored${hl ? '; only fingerprints were looked up' : ''}).` });
        return out;
    }

    // An email re-scanned (Review, Messages, its page: Re-scan): read again from its mailbox and judged as it
    // would be now, with today's checks and model, as "Check an email" does. Its scores, AI opinion and signs
    // become the new ones (the email's page shows the newest scan); what they were on arrival is kept once
    // (arrival), and what happened to it (moved, flagged...) stays: nothing is moved, and the admin decides
    // with the usual buttons. Noted in Activity. (0.6.6) Refused within RESCAN_COOLDOWN_MS of the email's last
    // re-scan, or when more than RESCAN_QUEUE_MAX wait for a slot (server.js refuses the same email twice at once).
    async rescan(key, by) {
        const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
        const before = await this.store.getRecord(key);
        const ago = before && before.rescan && before.rescan.at ? this.now() - before.rescan.at : Infinity;
        if (ago < RESCAN_COOLDOWN_MS) fail(429, `This email was re-scanned ${Math.max(1, Math.round(ago / 1000))} seconds ago${before.rescan.by ? ` by ${before.rescan.by}` : ''}: it can be re-scanned again in ${Math.ceil((RESCAN_COOLDOWN_MS - ago) / 1000)} seconds.`);
        if (this.rescanSlots.waiting.length >= RESCAN_QUEUE_MAX) fail(429, 'Many emails are being re-scanned right now: try again in a moment.');
        return this.rescanSlots.run(() => this.rescanNow(key, by));
    }
    async rescanNow(key, by) {
        const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
        const rec = await this.store.getRecord(key);
        if (!rec || !rec.user || !rec.messageId) fail(404, 'That email isn\'t recorded.');
        let msg;
        try { msg = await this.gmail.raw(rec.user, rec.messageId); }
        catch (e) { if (e && e.status === 404) fail(404, 'The email is no longer in the mailbox (deleted for good): it can\'t be re-scanned.'); throw e; }
        if (!msg || !msg.raw || !msg.raw.length) fail(404, 'The email is no longer in the mailbox: it can\'t be re-scanned.');
        const facts = await this.withDmarcException(await readMessage(msg.raw, { ownDomains: this.cfg.orgDomains }));
        if (ownSentCopy(rec.user, msg, facts)) fail(409, `This copy is ${rec.user}'s own sent message (it was never delivered to them), so it isn't judged. Mark it safe to clear it from the review.`);
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        // The sender counts as new if it was on arrival (by now it isn't, and that would change the rules'
        // score, not the model or the checks): from the arrival's signs, kept with them after a re-scan.
        const firstTime = rec.arrival ? !!rec.arrival.firstTime : (rec.signals || []).some(x => x && x.kind === 'first-time');
        const result = await analyze(facts, { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), knownPhones: await this.knownPhonesMap(), reportedPhone: await this.reportedLookup(), learnedPhones: await this.learnedPhonesMap(), historySince: await this.historySince(), mailbox: rec.user, orgDomains: this.cfg.orgDomains, allowLinkDomains: await this.allowLinkDomainsNow(), trusted: allowlisted && verified, firstTime, intel: this.intel, colleagues: await this.colleagueNames(), isTrusted: (a) => isAllowed(this.cfg, a), classroom: await this.classroomContext(), follow: this.linkFollower(), mailRecords: this.mailRecordsReader(), selfNameHash: this.selfNameHash(rec.user), aiInside: this.aiReadsInside(), lookalikes: await this.lookalikeMap(), brandSenders: await this.brandSenderSet(), correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache,
            ...(ti => ({ threadSize: ti ? ti.size : null, readerWrote: ti ? ti.readerWrote : null }))(await this.threadInfoOf(rec.user, rec.threadId, facts)) });
        result.allowlistedUnverified = allowlisted && !verified;
        result.gmailPromotions = (msg.labelIds || []).includes('CATEGORY_PROMOTIONS') || undefined;
        await this.selfProof(rec.user, facts, result);
        const decision = decide(result, this.cfg, {});
        const ai = aiRecord(result.ai, this.cfg);
        // What it was on arrival: kept from the first re-scan on (a record re-scanned by 0.5.3 still has it in ai).
        // (0.6.181) With what was done then (action) and the version that did it: Health → Statistics counted a re-scanned email
        // as nothing done on arrival.
        const arrival = rec.arrival || { at: rec.processedAt, score: rec.score, status: rec.status, firstTime, action: rec.action || 'none', ...(rec.ver ? { ver: rec.ver } : {}),
            ai: rec.ai && typeof rec.ai.probability === 'number' ? { probability: rec.ai.probability, model: rec.ai.model || null } : null,
            signs: training.signsOf(rec.signals), ...(rec.judgedBy ? { judgedBy: rec.judgedBy } : {}) };   // (0.6.289) for the retraining export
        const rescan = {
            at: this.now(), by, mode: this.cfg.mode,
            model: ai ? ai.model : null, ai: ai && typeof ai.probability === 'number' ? ai.probability : null,
            score: result.score, status: result.status, action: decision.action, trigger: decision.trigger, why: decision.why
        };
        // (0.6.161) aiFacts5 as read now, its link sites' newness as it was on arrival.
        const facts5 = result.aiFacts5 ? CF.cleanFacts5(Object.assign({}, result.aiFacts5, { linkSitesNew: rec.aiFacts5 ? rec.aiFacts5.linkSitesNew : null })) : null;
        const patch = { rescan, arrival, ai, score: result.score, status: result.status, judgedBy: PKG_VERSION, ...(result.route ? { route: result.route } : {}), ...(facts5 ? { aiFacts5: facts5 } : {}), ...(result.mailRecords ? { mailRecords: result.mailRecords } : {}), signals: result.signals.slice(0, 20), links: result.links.slice(0, 10), ...(Array.isArray(result.linkDomains) ? { linkDomains: result.linkDomains.slice(0, 100) } : {}), checks: result.checks || null, inside: !!result.inside, classroomInside: !!result.classroomInside, shareInside: !!result.shareInside, insideClaimed: !!result.insideClaimed, attachmentFindings: (result.attachmentFindings || []).slice(0, 12) };
        const record = await this.store.updateRecord(key, patch);
        const pc = (x) => (typeof x === 'number' ? `${Math.round(x * 100)}%` : 'none');
        const was = arrival.ai ? arrival.ai.probability : null;
        const now = { move: 'it would be moved to Spam', 'would-move': 'it would be recorded as "would move"', flag: 'it would be recorded as suspicious', none: 'nothing would happen' }[decision.action] || decision.action;
        await this.store.addEvent({ kind: 'check', user: rec.user,
            text: `${by} re-scanned an email to ${rec.user} from ${(rec.sender && rec.sender.domain) || 'an unknown sender'}: AI ${pc(rescan.ai)} with ${rescan.model || 'no model'} (${pc(was)} on arrival${arrival.ai && arrival.ai.model && arrival.ai.model !== rescan.model ? ` with ${arrival.ai.model}` : ''}), rules score ${rescan.score} (${arrival.score} on arrival); now ${now}. Nothing was moved.` });
        return { record, rescan };
    }

    // An email that came into the Inbox other than by arriving there (the user took it out of Spam, or
    // moved it from another folder) and that the service never checked: checked now and recorded, never
    // moved (the user put it there), with an alert when the checks flag it. Older mail moved back from an
    // archive (over 7 days) is left alone.
    async checkUnseenInbox(user, id) {
        const claim = await this.store.claim(user, id, this.now(), CLAIM_LEASE_MS);
        if (claim.done || claim.busy) return null;
        try {
            let msg;
            try { msg = await this.gmail.raw(user, id); }
            catch (e) { if (e instanceof GoogleApiError && e.status === 404) { await this.store.markSeen(user, id); return null; } throw e; }
            const recent = msg.internalDate && this.now() - msg.internalDate < 7 * DAY;
            let out = null;
            if (recent && msg.labelIds.includes('INBOX') && !msg.labelIds.some(l => l === 'SENT' || l === 'DRAFT' || l === 'SPAM')) {
                out = await this.emailSlots.run(() => timing.counted(() => this.readAndJudge(user, msg, { userPlaced: true })));
            }
            await this.store.markSeen(user, id, (out && out.recheckIndex) || {});
            return out;
        } catch (e) { await this.store.unclaim(user, id).catch(() => {}); throw e; }
    }

    // After a gap in a mailbox's history: its Inbox mail since b.after is checked, 25 at a time with each
    // notification, until done (messages already checked are skipped by their claim).
    async backfillStep(user, b) {
        const { ids, next } = await this.gmail.search(user, `in:inbox after:${Math.floor(b.after / 1000)}`, { max: 25, pageToken: b.pageToken || null });
        let checked = b.checked || 0;
        for (const id of ids) {
            try { const r = await this.processMessage(user, id); if (r && !r.busy) checked++; }
            catch (e) { this.log.error(`backfill ${user} ${id}:`, e); }
        }
        if (next) { await this.store.putUser(user, { backfill: Object.assign({}, b, { pageToken: next, checked }) }); return { more: true, checked }; }
        await this.store.putUser(user, { backfill: null });
        await this.store.addEvent({ kind: 'gap', user, text: `Caught up on ${user}'s Inbox after the gap: ${checked} emails checked.` });
        return { more: false, checked };
    }

    // (0.6.241) The bodies of emails from inside kept for their copies (null: off, COPY_BODIES=off, or a Gmail without metadata).
    copyBodiesNow() {
        if (this.cfg.copyBodies === false || !this.gmail || typeof this.gmail.metadata !== 'function') return null;
        if (!this._copyBodies) this._copyBodies = new CopyBodies({ now: () => this.now() });
        return this._copyBodies;
    }
    checkMessage(user, id, tries, opts = {}) { return this.emailSlots.run(() => timing.counted(() => this.checkMessageNow(user, id, tries, opts))); }
    async checkMessageNow(user, id, tries, { moving = false } = {}) {
        let msg = null;
        // (0.6.241) A copy of an email from inside whose body this instance has just downloaded: its headers alone, and the
        // body kept (src/gmail/copy-bodies.js). It is judged exactly as if downloaded whole; anything else downloads it whole.
        const copies = this.copyBodiesNow();
        if (copies && copies.active()) {
            try {
                const head = await this.gmail.metadata(user, id);
                const raw = copies.find(head.headers, this.cfg.orgDomains);
                if (!raw) await this.count(this.dayOf(this.now()), 'copyHeadersWasted').catch(() => {});   // (0.6.243) headers read for nothing
                if (raw) {
                    msg = { id: head.id || id, threadId: head.threadId, labelIds: head.labelIds, historyId: head.historyId, internalDate: head.internalDate, raw };
                    await this.count(this.dayOf(this.now()), 'copyBodyReused').catch(() => {});   // (a day's count: how many downloads were saved)
                }
            } catch (e) { if (e instanceof GoogleApiError && e.status === 404) return null; }
        }
        if (!msg) {
            try { msg = await this.gmail.raw(user, id); }
            catch (e) { if (e instanceof GoogleApiError && e.status === 404) return null; throw e; } // deleted before it was read
            // (0.6.252) A body kept for its copies: counted (Health → Performance: bodies kept, against copies found).
            if (copies && copies.remember(msg.raw, this.cfg.orgDomains)) await this.count(this.dayOf(this.now()), 'copyBodyKept').catch(() => {});
        }
        // The service's own weekly summary (put in an admin's Inbox): never judged.
        if (isSummary(msg.raw)) return null;
        // An earlier try that moved it and failed before its record was written: write the record now, without moving it
        // again. (0.6.266) Known by the mark that try left on its claim just before moving (noteMoving), and, while the label
        // is on, by SPRUCE/Moved, which only the service adds. (0.6.119) The label only looked up, never made.
        const movedLabelName = L.labelFor(this.cfg, 'moved');
        if (tries > 1 && !msg.labelIds.includes('INBOX') && !(await this.store.getRecord(recordKey(user, id)))
            && (moving || (movedLabelName && msg.labelIds.includes(await this.gmail.labelId(user, movedLabelName, { create: false }) || '\u0000none')))) {
            return this.readAndJudge(user, msg, { alreadyMoved: true });
        }
        // Only mail that arrived in the Inbox: not the user's own sent mail or drafts, nor what Gmail already put in Spam.
        if (!msg.labelIds.includes('INBOX') || msg.labelIds.some(l => l === 'SENT' || l === 'DRAFT' || l === 'SPAM')) return null;
        // (0.6.97) Mail added with a date older than IMPORTED_DAYS: imported (a migration into a new Workspace, Gmail's import,
        // a restore), not delivered: Gmail keeps a mailbox's changes 7 days, so mail the service missed while it was down is
        // never older than that. Counted, not judged or moved.
        if (msg.internalDate && this.now() - Number(msg.internalDate) > IMPORTED_DAYS * DAY) {
            const day = this.dayOf(this.now());
            await this.count(day, 'imported');
            if (this._importNoted !== day) {
                this._importNoted = day;
                await this.store.addEvent({ kind: 'mailbox', text: `Mail older than ${IMPORTED_DAYS} days was added to a mailbox (an import or a migration, not a delivery): it isn't checked. New mail is checked as usual.` }).catch(() => {});
            }
            return { user, messageId: msg.id, action: 'none', imported: true };
        }
        const out = await this.readAndJudge(user, msg);
        // (0.6.243) Health → Performance: how long after Gmail received it the verdict came (one count in a delay band)
        if (out && msg.internalDate) {
            const ms = this.now() - Number(msg.internalDate);
            await this.count(this.dayOf(this.now()), `lat_${Perf.latBand(ms)}`).catch(() => {});
            // (0.6.253) And by hour of the day: emails, over 2 minutes, over 5 minutes.
            await this.countHour('lh_');
            if (ms >= 120000) await this.countHour('lh2_');
            if (ms >= 300000) await this.countHour('lh5_');
        }
        return out;
    }

    // Analysis, decision, action and record for one message (also used by the tests and the demo).
    // alreadyMoved: an earlier try moved it (and was counted); only the record is written.
    // userPlaced: the user moved it into the Inbox themselves (checkUnseenInbox): never moved.
    async judge(user, msg, facts, { alreadyMoved = false, userPlaced = false } = {}) {
        if (!alreadyMoved && ownSentCopy(user, msg, facts)) return { user, messageId: msg.id, action: 'none', own: true };
        const now = this.now();
        const day = this.dayOf(now);
        if (!alreadyMoved) await this.count(day, 'scanned');
        // (0.6.137) And by what judges it (Health → Statistics): the checks level and the AI model now, kept with the day's counters.
        if (!alreadyMoved) await this.countVersion(day, 'vs');
        // A phishing-training email (Settings → Phishing training, 0.5.44): let through, unchecked, only counted.
        const training = alreadyMoved ? null : await this.trainingOf(facts);
        if (training) { await this.count(day, 'training'); await this.noteTraining(training); return { user, messageId: msg.id, action: 'none', training: training.name }; }
        if (!alreadyMoved) await this.noteTrainingMiss(facts);   // (0.6.32) a rule's header, but not the rule
        // Both never change once set, so each instance asks Firestore once: when the service was installed,
        // and when each sender was first seen (a campaign's 10,000 copies cost one look, not 10,000).
        const installedAt = this.installedAt || (this.installedAt = (await this.store.getState('installedAt')) || (await this.store.setState('installedAt', now), now));
        // A platform's notification for a person (a Drive share, DocuSign…) is first seen by the person's own
        // address, not the platform's, which every share comes from (0.5.16).
        const relay = platformNotification(facts, this.cfg.orgDomains);
        const who = relay ? relay.address : facts.senderAddress;
        // (0.6.7) What the checks need from elsewhere, asked at once (they were asked one after another).
        // (0.6.85) And for the AI's next input format: the conversation (with whether the reader wrote in it), the sender's
        // standing record, and this campaign's copies today (this one counted).
        const campaignKey = campaignOf((facts.senderAddress.split('@')[1] || '').toLowerCase(), facts.subject, user).key;
        const [first, shareReach, threadInfo0, colleagues, lookalikes, standingDoc, recipients] = await Promise.all([who ? this.firstSeen(senderHash(who), now) : now,
            alreadyMoved ? 0 : this.countShare(facts, user, now), this.threadInfoOf(user, msg.threadId, facts), this.colleagueNames(), this.lookalikeMap(),
            this.standingDocFor(facts), this.copiesSoFar(campaignKey, day, { add: !alreadyMoved }).catch(() => null)]);
        // (0.6.96) A mailbox created days ago has no earlier mail: its conversations count as unknown.
        const threadInfo = threadInfo0 && this.threadUnknown(user, facts) ? null : threadInfo0;
        const threadSize = threadInfo ? threadInfo.size : null;
        const learning = now - installedAt < this.cfg.firstSeenLearningDays * DAY;
        // Allowlisted only with DMARC passing for the address (policy.js).
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        // (0.6.98) A sender the service doesn't know yet (new to it, or first seen in its learning period), from outside and
        // confirmed by Gmail (DMARC): its history from the reader's mailbox (mailbox-history.js, cached for the organization).
        const historySince = await this.historySince();
        const senderDom = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
        const outside = !!senderDom && !this.cfg.orgDomains.some(o => senderDom === o || senderDom.endsWith('.' + o));
        const unknownToUs = learning || now - first < DAY || (typeof historySince === 'number' && first < historySince);
        const gmailHistory0 = !relay && who && verified && outside && unknownToUs ? await this.mailboxHistory.of(user, facts.senderAddress, senderHash(who), senderHash(user)).catch(() => null) : null;
        // "Nothing from this sender" counts only from a mailbox old enough to know (it holds mail over 30 days old, and the
        // directory doesn't say it is new): a new Google Workspace, a new hire's mailbox, says nothing about who is new.
        const gmailHistory = gmailHistory0 && !gmailHistory0.received && !gmailHistory0.wrote && this.youngMailbox(user) ? Object.assign({}, gmailHistory0, { deep: false }) : gmailHistory0;
        // The rules' "first email from this sender": Gmail's answer when it tells (known anywhere: not new; nothing in an old
        // enough mailbox: new), else the service's own, with its learning period.
        const gmailTells = !!gmailHistory && (gmailHistory.received > 0 || gmailHistory.wrote || newSender(gmailHistory));
        const firstTime = !!who && (gmailTells ? newSender(gmailHistory) && now - first < DAY : !learning && now - first < DAY);
        const result = await analyze(facts, { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), knownPhones: await this.knownPhonesMap(), reportedPhone: await this.reportedLookup(), learnedPhones: await this.learnedPhonesMap(), historySince: await this.historySince(), mailbox: user, orgDomains: this.cfg.orgDomains, allowLinkDomains: await this.allowLinkDomainsNow(), trusted: allowlisted && verified, firstTime, intel: this.intel,
            colleagues, isTrusted: (a) => isAllowed(this.cfg, a), classroom: await this.classroomContext(), follow: this.linkFollower(), mailRecords: this.mailRecordsReader(), selfNameHash: this.selfNameHash(user), shareReach, aiInside: this.aiReadsInside(), lookalikes, threadSize, readerWrote: threadInfo ? threadInfo.readerWrote : null, brandSenders: await this.brandSenderSet(), correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache,
            extraFacts: this.arrivalFacts(msg, facts, threadInfo, recipients), standingDoc, firstSeenAt: who ? first : undefined, gmailHistory, now });
        result.allowlistedUnverified = allowlisted && !verified;
        // (0.6.235) A staff account that may be taken over: the admins are alerted (nothing is moved for it).
        await this.watchInsideAccount(user, facts, result, { relay: !!relay, now }).catch((e) => this.log.error('inside account watch:', e));
        // (0.6.55) In Gmail's Promotions tab: never moved on the AI's spam answer alone (policy.js aiSpamOf).
        result.gmailPromotions = (msg.labelIds || []).includes('CATEGORY_PROMOTIONS') || undefined;
        await this.applySpamMemory(user, facts, result);
        // (0.6.56) The email's fingerprint (src/remember.js), for remembered Not phishing answers: a hash, never the email.
        // (0.6.67) Worked out only when something reads it (a recorded email, Spam learning, a remembered answer): most mail
        // is clean and never needs it.
        let fp;
        Object.defineProperty(result, 'fingerprint', { configurable: true, enumerable: false, get: () => (fp === undefined ? (fp = remember.fingerprintOf(facts, user)) : fp) });
        // (0.6.159) And its near-copy fingerprint (src/near-copy.js: 128 bits and a few hashes of where it leads, never text),
        // worked out the same way only when read.
        let np;
        Object.defineProperty(result, 'nearPrint', { configurable: true, enumerable: false, get: () => (np === undefined ? (np = nearCopy.nearPrintOf(facts, user, spruce.load())) : np) });
        // (0.6.30) From a domain an allow list holds but the 30-day check suspended: tagged, so an admin finds (and can
        // release) the emails it got while waiting for review (Settings → Sender lists).
        result.allowSuspended = await this.allowSuspendedFor((facts.senderAddress.split('@')[1] || '').toLowerCase());
        // (0.6.7) The brake is read only when it matters: when the email would be moved (enforce mode). It was read
        // for every email; the decision is the same.
        await this.selfProof(user, facts, result);
        let decision = this.withTrustNote(decide(result, this.cfg, { brake: false }), result);
        // (0.6.35) A sender on Spam senders: straight to Spam, as spam (monitor mode: would be).
        const spamSender = await this.spamSenderFor(user, facts, result, allowlisted).catch(() => null);
        if (spamSender) {
            result.spamSender = spamSender.key;
            result.spamSenderFrom = spamSender.from || 'page';   // (0.6.63) an admin's entry, or Spam learning's
            decision = { action: this.cfg.mode === 'enforce' ? 'move' : 'would-move', trigger: 'spam', decidedBy: 'spam-senders', why: `spam: ${spamSender.key} is on Settings → Sender lists → Spam senders (added by ${spamSender.by})${this.cfg.mode === 'enforce' ? '' : ' (monitor mode: nothing is moved)'}` };
        }
        if (!alreadyMoved && decision.action === 'move' && await this.brakeOn(now)) decision = spamSender ? Object.assign({}, decision, { action: 'would-move', why: `${decision.why}; the brake is on, so it was left in the Inbox` }) : decide(result, this.cfg, { brake: true });
        if (alreadyMoved) decision = { action: 'move', trigger: decision.trigger, why: `${decision.why || 'moved'} (moved by an earlier try)` };
        if (userPlaced && (decision.action === 'move' || decision.action === 'would-move')) {
            decision = { action: 'flag', trigger: decision.trigger, why: `${decision.why}; the user moved it into the Inbox themselves (out of Spam or another folder), so it isn't moved` };
        }
        // (0.6.52) Promotional (src/promotional.js): marketing or subscribed mail the checks found nothing in, from a verified
        // outside sender. Never moved for that: recorded for Review → Promotional, where an admin answers once per company.
        if (decision.action === 'none' && !alreadyMoved && !userPlaced) {
            const promo = await this.promotionalOf(user, msg, facts, result, { allowlisted, relay }).catch((e) => { this.log.error('promotional:', e); return null; });
            if (promo) decision = { action: 'promo', trigger: 'promotional', why: `promotional: ${promo.signs.join('; ')} (not moved: an admin answers in Review → Promotional)`, promotional: promo };
            // (0.6.90) A company an admin answered Spam in Review → Promotional: its later promotional mail goes straight to Spam,
            // as spam, from whichever of its addresses or mailing subdomains it comes (Spam senders holds only the addresses
            // answered, so its receipts stay checked; this is only its promotional mail). Not for a person who took its spam
            // back (promotionalOf), and the brake holds it as any move.
            const ps = promo ? (await this.promoSpamMap().catch(() => ({})))[promo.company] : null;
            if (ps) {
                result.promoSpam = promo.company;
                const monitor = this.cfg.mode !== 'enforce';
                decision = { action: monitor ? 'would-move' : 'move', trigger: 'spam', decidedBy: 'promotional', promotional: promo,
                    why: `spam: promotional mail (${promo.signs.slice(0, 2).join('; ')}) from ${promo.company}, which ${ps.by} answered Spam in Review → Promotional (Settings → Sender lists → Promotional senders sent to Spam)${monitor ? ' (monitor mode: not moved)' : ''}` };
                if (!monitor && await this.brakeOn(now)) decision = Object.assign({}, decision, { action: 'would-move', why: `${decision.why}; the brake is on, so it was left in the Inbox` });
            }
        }
        // (0.6.59) Spam learning: for the days an admin set, promotional mail, and mail the AI is all but sure is spam, from a
        // verified sender go to Spam, and the sender to Spam senders, until someone takes its mail back out of Spam.
        if ((decision.action === 'promo' || decision.action === 'none') && !alreadyMoved && !userPlaced && !relay) {
            const learned = await this.learnSpam(user, facts, result, decision, allowlisted).catch((e) => { this.log.error('spam learning:', e); return null; });
            if (learned) decision = learned.action === 'move' && await this.brakeOn(now) ? Object.assign({}, learned, { action: 'would-move', why: `${learned.why}; the brake is on, so it was left in the Inbox` }) : learned;
        }
        if ((decision.action === 'none' || decision.action === 'promo') && !alreadyMoved && !userPlaced) await this.learnStanding(facts, result, { relay: !!relay, now, day }).catch((e) => this.log.error('sender standing:', e));
        // (0.6.273) The sender's usual DMARC failure: learned from its clean mail, dropped once its DMARC is fixed (src/standing.js).
        if (!alreadyMoved && !userPlaced) await this.learnDmarcHabit(facts, result, standingDoc, { relay: !!relay, now, day }).catch((e) => this.log.error('sender standing (DMARC habit):', e));
        // (0.6.267) Toll-free numbers in a company's own clean mail (learned after several days); a flagged email starts over.
        if ((decision.action === 'none' || decision.action === 'promo') && !alreadyMoved && !userPlaced) await this.notePhoneSightings(facts, result, { relay: !!relay, now, day }).catch((e) => this.log.error('phone numbers seen:', e));
        else if (!relay && decision.action !== 'none' && decision.action !== 'promo') await this.notePhoneFlag(facts).catch((e) => this.log.error('phone numbers seen:', e));
        if (decision.action === 'none') {
            await this.noteShadow(user, msg, facts, result, 'none');
            return this.withIndex({ user, messageId: msg.id, action: 'none', status: result.status, ai: result.ai && result.ai.probability }, msg, facts, result);
        }
        const senderDomain = (facts.senderAddress.split('@')[1] || '').toLowerCase();
        const campaign = campaignOf(senderDomain, facts.subject, user);
        const campaignLabel = this.cfg.storeSubjects ? campaign.label : senderDomain;
        // (0.6.56) An identical email an admin answered Not phishing, or a copy of a campaign an admin dismissed: answered
        // the same way (recorded, never moved, no Suspicious label, not listed for review).
        let auto = !alreadyMoved && ['move', 'would-move', 'flag'].includes(decision.action) ? await this.autoAnswerOf(result, verified, decision, campaign.key).catch((e) => { this.log.error('remembered answer:', e); return null; }) : null;
        // (0.6.159) A near copy of an email answered Phishing or Spam is moved as that answer moves it; never one its reader put in
        // the Inbox themselves.
        if (auto && auto.answer && auto.answer !== 'safe' && userPlaced) auto = null;
        if (auto && auto.answer && auto.answer !== 'safe') {
            const monitor = this.cfg.mode !== 'enforce';
            decision = { action: monitor ? 'would-move' : 'move', decidedBy: 'answer', trigger: auto.answer === 'spam' ? 'spam' : decision.trigger === 'spam' ? 'rules' : decision.trigger,
                why: `${decision.why}; ${nearWhy(auto)}, so it is answered the same way${monitor ? ' (monitor mode: not moved)' : ''}`, autoAnswer: auto };
            if (!monitor && await this.brakeOn(now)) decision = Object.assign({}, decision, { action: 'would-move', braked: true, why: `${decision.why}; the brake is on, so it was left in the Inbox` });
        } else if (auto) decision = { action: 'flag', trigger: decision.trigger, decidedBy: 'answer', why: `${decision.why}; ${auto.kind === 'near' ? nearWhy(auto) : auto.kind === 'remembered' ? `${auto.by} marked an identical email safe` : `${auto.by} dismissed this campaign as a false alarm`}, so it is answered the same way and left alone`, autoAnswer: auto };
        // (0.6.76) Sender standing: only where the AI alone objects (src/standing.js).
        let standingNote = null;
        if (!alreadyMoved && !userPlaced && !auto) {
            const st = await this.applyStanding(facts, result, decision, { relay: !!relay, now }).catch((e) => { this.log.error('sender standing:', e); return { decision, note: null }; });
            decision = st.decision; standingNote = st.note;
            if (decision.action === 'none') {
                await this.noteShadow(user, msg, facts, result, 'none');
                await this.count(day, 'standingCleared');
                return this.withIndex({ user, messageId: msg.id, action: 'none', status: result.status, ai: result.ai && result.ai.probability, standing: 'clear' }, msg, facts, result);
            }
        }
        // The brake was already on (decide): held for the admin's resume.
        let held = decision.braked ? 'brake' : null;
        result.senderVerified = verified;   // (0.6.105) for the campaign brake (releasedCovers)
        if (decision.action === 'move' && !alreadyMoved) {
            const aa = decision.autoAnswer;
            ({ decision, held } = await this.brakes(decision, result, campaign.key, campaignLabel, now));
            if (aa && !decision.autoAnswer) decision = Object.assign({}, decision, { autoAnswer: aa });   // (0.6.159) held, still answered
        }

        let state = 'inbox';
        // (0.6.264) Send to Trash (policy.js trashWhy): the kinds an admin chose go to the reader's Trash instead of Spam; in
        // monitor mode or held, only noted ("would be trashed"). If Gmail refuses the Trash, it goes to Spam as before.
        const trash = trashWhy(decision, result, this.cfg);
        let trashed = false;
        // (0.6.266) Its kind label (Settings → Policy → Gmail labels; each off by default): what the email is, in its mailbox.
        const kind = L.kindOfDecision(decision, result, this.cfg), kindName = L.labelFor(this.cfg, kind);
        let gmailLabel = null;
        if (decision.action === 'move') {
            if (!alreadyMoved) {
                const labels = await this.moveLabels(user, kind);
                if (kindName) gmailLabel = kind;
                // (0.6.266) Marked on its claim first, so a try that moves it and then fails to save the record is known again
                // without SPRUCE/Moved (off by default). If the mark can't be written, nothing is moved: tried again later.
                if (typeof this.store.noteMoving === 'function') await this.store.noteMoving(user, msg.id);
                if (trash) {
                    try { await this.gmail.modify(user, msg.id, labels, ['INBOX']); await this.gmail.trash(user, msg.id); trashed = true; }
                    catch (e) { this.log.error(`trash ${user} ${msg.id} (moved to Spam instead):`, e); }
                }
                if (!trashed) await this.gmail.modify(user, msg.id, ['SPAM', ...labels], ['INBOX']);
            }
            state = 'moved';
        } else {
            if (decision.action === 'would-move' && this.cfg.monitorLabel) await this.gmail.modify(user, msg.id, [await this.gmail.labelId(user, this.cfg.monitorLabel)], []);
            // (0.6.266) Not moved (would move, left for review, promotional): its kind label, while that label is on, in monitor
            // mode too. Nothing is moved by a label.
            if (kindName) {
                try { await this.gmail.modify(user, msg.id, [await this.gmail.labelId(user, kindName)], []); gmailLabel = kind; }
                catch (e) { this.log.error(`${kind} label ${user} ${msg.id}:`, e); }
            }
        }
        const labeled = gmailLabel === 'suspicious', adultLabeled = gmailLabel === 'adult' || gmailLabel === 'sextortion';
        // (0.6.161) Not for promotional mail (much of it, and nothing to review): its link sites stay unknown.
        if (decision.action !== 'promo') await this.linkSitesNew(result, msg, user).catch(() => {});
        const rec = this.recordOf(user, msg, facts, result, decision, { now, campaign, campaignLabel, senderDomain, held, state, userPlaced, labeled });
        if (adultLabeled) rec.adultLabel = true;
        if (gmailLabel) rec.gmailLabel = gmailLabel;
        if (trash) { rec.trashWhy = trash; if (trashed) rec.trashed = true; }
        if (standingNote) rec.standing = Object.assign({}, standingNote, decision.standing ? { applied: 'review' } : {});
        await this.store.saveRecord(rec);
        // (0.6.245) Health → Performance: whether the AI was given the sender's history, and why not (src/context-facts.js
        // historyRecordOf): how often the next input format's history would be there in real mail.
        { const h = rec.aiFacts5 && rec.aiFacts5.history; if (h) await this.count(day, h.given ? `hist_given_${h.source || 'service'}` : `hist_missing_${h.missing || 'unknown'}`).catch(() => {}); }
        if (standingNote && standingNote.ok) await this.count(day, decision.standing ? 'standingHeld' : standingNote.effect === 'clear' ? 'standingWouldClear' : 'standingWouldReview');
        const nearHard = !!(decision.autoAnswer && decision.autoAnswer.answer && decision.autoAnswer.answer !== 'safe');
        if (decision.autoAnswer && decision.autoAnswer.kind === 'near') await this.count(day, 'nearCopyAnswered');
        await this.count(day, decision.autoAnswer && !nearHard ? 'autoAnswered' : decision.action === 'move' ? 'moved' : decision.action === 'would-move' ? 'wouldMove' : decision.action === 'promo' ? 'promotional' : 'flagged');
        if (trashed) await this.count(day, 'trashed');
        await this.countVersion(day, `va_${decision.action === 'would-move' ? 'wouldMove' : decision.action === 'move' ? 'moved' : decision.action === 'promo' ? 'promo' : 'flag'}`);
        if (decision.action === 'move' && !this.alerted.has(campaign.key)) {
            // (counted until the campaign's alert is sent; after that this instance writes nothing more)
            if (await this.store.campaignMoved(campaign.key, this.cfg.campaignAlertAfter, now, () => this.alerted.add(campaign.key))) {
                await this.alert('campaign', `A large campaign: ${this.cfg.campaignAlertAfter} copies of "${campaignLabel}" moved to Spam so far (${rec.evidence} evidence). The dashboard's Mail → Campaigns page lists who received it.`, { campaign: campaign.key });
            }
        }
        if (userPlaced && result.status === 'flagged') {
            await this.alert('user-inbox', `${user} moved an email from ${rec.sender.address} into their Inbox (it didn't arrive there), and the checks flag it (score ${rec.score}). Make sure it's safe, or confirm it as phishing and warn them.`, { user, key: rec.key });
        }
        return state === 'moved' ? rec : this.withIndex(rec, msg, facts, result);
    }

    // An email left in the Inbox keeps a few hashes with its "checked" marker, to be found again when a
    // phishing list later adds its link site or its sender (src/recheck.js; RECHECK, on by default).
    // They go with the marker's own write (processMessage): no write of their own. Not enumerable, so the
    // object returned stays what it was.
    withIndex(out, msg, facts, result) {
        if (!this.cfg.recheck) return out;
        try {
            // (0.6.170) with the headers' domains and server addresses (src/engine/header-intel.js), for Lumu's
            const hx = (() => { try { return require('./engine/header-intel').headerIndicators(facts, { orgDomains: this.cfg.orgDomains }); } catch (e) { return { domains: [], ips: [] }; } })();
            const ix = recheckIndex(spruce.load(), { urls: [...(result.linkUrls || []), ...(result.followedVia || []).map(h => `https://${h}/`)], sender: facts.senderAddress, replyTo: facts.replyTo || [], orgDomains: this.cfg.orgDomains,
                headerDomains: hx.domains.map(d => d.value), ips: hx.ips.map(i => i.value), attachmentShas: result.attachmentShas || [] });   // (0.6.217)
            if (ix.length) Object.defineProperty(out, 'recheckIndex', { value: { ix, rx: Number(msg.internalDate) || this.now() }, enumerable: false });
        } catch (e) { this.log.error('re-check index:', e); }
        return out;
    }

    // (0.6.195) The combined score in preview (src/combined.js), for an email nothing is recorded about: one in
    // Combined.SAMPLE_EVERY kept as numbers, and every one it would flag or move (written every 10 minutes). Never in the way.
    // (0.6.233) And written while the email is handled (Combined.maybeFlush), with a note in Activity once a day when rows
    // of the sample couldn't be kept.
    async noteShadow(user, msg, facts, result, action) {
        if (this.cfg.combinedScore === 'off') return;
        try {
            const sh = Combined.shadowOf(result, facts, spruce.load());
            Combined.noteUnrecorded(sh, { action, user, messageId: msg.id, signals: result && result.signals, senderDomain: (String(facts.senderAddress || '').split('@')[1] || '').toLowerCase(), now: this.now() });
            await Combined.maybeFlush(this.store, this.now());
            const note = Combined.dropNote(this.now());
            if (note && typeof this.store.addEvent === 'function') await this.store.addEvent({ kind: 'combined', text: note });
        } catch (e) { this.log.error('combined score:', e); }
    }

    // An email's record (judge, and recheckMessage since 0.5.35): what the dashboard shows and keeps.
    recordOf(user, msg, facts, result, decision, { now, campaign, campaignLabel, senderDomain, held = null, state, userPlaced = false, labeled = false }) {
        return {
            key: recordKey(user, msg.id), user, messageId: msg.id, threadId: msg.threadId || '',
            // The message's history id when it was read: an Inbox label added after it is the user's.
            readHistoryId: msg.historyId ? String(msg.historyId) : null,
            rfc822MessageId: messageIdOf(facts.messageIdHeader),
            receivedAt: msg.internalDate || facts.date || now, processedAt: now,
            sender: { name: facts.senderName.slice(0, 200), address: facts.senderAddress.slice(0, 320), domain: senderDomain },
            subject: this.cfg.storeSubjects ? facts.subject.slice(0, 300) : '',
            campaign: campaign.key, campaignLabel,
            ...dmarcSetupField(facts),
            judgedBy: PKG_VERSION,   // (0.6.289) the version that judged it (the retraining export says so)
            status: result.status, score: result.score, signals: result.signals.slice(0, 20), links: result.links.slice(0, 10), checks: result.checks || null, ...(result.route ? { route: result.route } : {}),
            ...(Array.isArray(result.linkDomains) ? { linkDomains: result.linkDomains.slice(0, 100) } : {}),
            ...(Array.isArray(result.linkPages) && result.linkPages.length ? { linkPages: result.linkPages.slice(0, 100) } : {}),   // (0.6.181)
            ai: aiRecord(result.ai, this.cfg), ...(result.allowSuspended ? { allowSuspended: result.allowSuspended } : {}), ...(result.spamSender ? { spamSender: result.spamSender } : {}), ...(result.promoSpam ? { promoSpam: result.promoSpam } : {}), ...(result.platformNote ? { platformNote: true } : {}), ...(result.gmailPromotions ? { gmailPromotions: true } : {}),
            auth: facts.auth ? Object.assign({ dmarc: facts.auth.dmarc, spf: facts.auth.spf, dkim: facts.auth.dkim }, facts.auth.headerFrom ? { headerFrom: facts.auth.headerFrom } : {}, facts.auth.derived ? { derived: facts.auth.derived } : {}, facts.auth.gmailDmarc ? { gmailDmarc: facts.auth.gmailDmarc, tamper: facts.auth.tamper || [] } : {}, facts.auth.arcForward ? { arcForward: facts.auth.arcForward } : {}, authProofOf(facts.auth)) : null,
            attachments: facts.attachments.slice(0, 10).map(a => ({ name: a.name.slice(0, 120), type: a.type })),
            attachmentFindings: (result.attachmentFindings || []).slice(0, 12),
            action: decision.action, trigger: decision.trigger, why: decision.why, braked: held === 'brake', held, mode: this.cfg.mode,
            // (0.6.137) What judged it: this build, its checks level and the AI model (Health → Statistics compares them).
            ver: this.versionStamp(),
            ...(decision.promotional ? { promotional: { company: decision.promotional.company, signs: decision.promotional.signs.slice(0, 4) } } : {}),
            // (0.6.158) Adult content or sextortion (src/adult.js): its kind and the names of the rules that matched (short words
            // such as "hot singles" or "bitcoin", never the email's own text), as the other signs' words are kept.
            ...(result.adult && result.adult.kind ? { adult: result.adult.kind, adultTerms: (result.adult.terms || []).slice(0, 5).map(t => String(t).slice(0, 40)) } : {}),
            // How sure: strong = the rules flagged it and something outside the email confirms it.
            evidence: result.strong ? 'strong' : 'weak', confirmedBy: result.confirmedBy || [],
            ownAddressUnverified: !!(result.ownAddress && !result.inside), userPlaced: userPlaced || undefined,
            // From inside the organization (your domains, DMARC passing), as the policy judged it (Model health).
            inside: !!result.inside,
            // (0.6.124) A Google Classroom notification about one of your teachers or students: inside mail (the dashboard says so).
            ...(result.classroomInside ? { classroomInside: true } : {}),
            // (0.6.136) A Google share or notification sent by one of your people: inside mail too.
            ...(result.shareInside ? { shareInside: true } : {}),
            // (0.6.218) …named as one of your people only in text its sender can write: the AI read it.
            ...(result.insideClaimed ? { insideClaimed: true } : {}),
            state, releasedBy: null, releasedAt: null, falseAlarm: null, markedBy: null,
            suspiciousLabel: labeled || undefined,
            // (0.6.56) The fingerprint (a hash: src/remember.js) and whether Gmail confirmed the sender, for remembered answers;
            // an email answered by a remembered answer or a dismissed campaign carries that answer.
            ...(result.fingerprint ? { fingerprint: result.fingerprint } : {}), verified: !!result.verified,
            ...(result.sharedProof ? { sharedProof: true } : {}),
            // (0.6.85) What the AI's next input format reads beyond the email (src/context-facts.js): labels and counts, never
            // content; the retraining export gives them to the training computer as they were on arrival.
            ...(result.extraFacts ? { aiContext: result.extraFacts } : {}),
            // (0.6.161) Facts recorded for a future input format (src/context-facts.js cleanFacts5): read by no model today.
            ...(result.aiFacts5 ? { aiFacts5: CF.cleanFacts5(result.aiFacts5) } : {}),
            // (0.6.162) The sender's mail records (src/intel/mailrecords.js cleanMailRecords): domains and yes/no answers.
            ...(result.mailRecords ? { mailRecords: result.mailRecords } : {}),
            ...(result.nearPrint ? { nearPrint: result.nearPrint } : {}),
            // (0.6.195) The combined score in preview (src/combined.js): what it would decide, beside the verdict. Judges nothing.
            // (0.6.233) by: what decided it outside the checks' signs (your Spam senders, a promotional sender answered Spam, spam
            // learning, an admin's earlier answer), which the combined score would apply as today's checks do.
            ...(this.cfg.combinedScore !== 'off' ? (() => { const sh = Combined.shadowOf(result, facts, spruce.load()); return sh ? { shadow: decision.decidedBy ? Object.assign(sh, { by: decision.decidedBy }) : sh } : {}; })() : {}),
            ...(decision.autoAnswer ? autoAnswerFields(decision.autoAnswer, now) : {})
        };
    }


    // The brakes, for a move about to be made (enforce mode). In order:
    //   - an admin's decision on the campaign: released (a false alarm) is never moved; confirmed is;
    //   - the campaign hold: on weak evidence (nothing outside the email confirms it), copies of one
    //     campaign beyond CAMPAIGN_HOLD_AFTER are held until an admin confirms or releases it. Strong
    //     evidence is never held, so a clear phishing campaign reaches every mailbox;
    //   - the domain-wide brake, a last resort against a misfire: more than brakeLimit() moves in the
    //     clock hour (counted exactly, a slot reserved before each move) stops moving everywhere.
    // (0.6.63) Spam (trigger 'spam': padded list mail, the AI's spam answer, Spam senders, Spam learning) has a brake of its
    // own: its moves count against spamBrakeLimit() in their own hourly counter, never the domain-wide one, so a spam blast
    // can't stop phishing from being moved; over the limit, only spam stops (state spamBrake) until an admin resumes it.
    // The domain-wide brake, on, still stops spam too. A sender an admin put on Spam senders isn't held by the campaign
    // hold (the list is their decision); one Spam learning added is.
    // Held copies are recorded as "would move" and can be moved later (moveHeld).
    async brakes(decision, result, campaignKey, campaignLabel, now) {
        const cs = await this.store.getCampaign(campaignKey);
        const released = (d) => ({ decision: { action: 'flag', trigger: d.trigger, why: `${d.why}; an admin dismissed this campaign as a false alarm, so its copies aren't moved` }, held: null });
        // (0.6.105) Only for copies the dismissal covers (releasedCovers): a confirmed sender, the dismissed copies' links,
        // and no strong evidence.
        if (this.releasedCovers(cs, result, !!result.senderVerified)) return released(decision);
        const spam = decision.trigger === 'spam';
        // (0.6.90) A company an admin answered Spam in Review → Promotional is the admin's decision too.
        const adminSpamSender = spam && ((!!result.spamSender && result.spamSenderFrom !== 'learning') || !!result.promoSpam);
        // (0.6.159) A near copy of an email an admin answered Phishing or Spam is the admin's answer too: not held by the campaign
        // hold (the domain-wide brake still holds it).
        const adminAnswer = !!(decision.autoAnswer && decision.autoAnswer.answer && decision.autoAnswer.answer !== 'safe');
        if (!result.strong && !adminSpamSender && !adminAnswer && !(cs && cs.decision === 'confirmed')) {
            const h = await this.store.campaignHold(campaignKey, this.cfg.campaignHoldAfter, now, campaignLabel);
            if (h.decision === 'released' && !(cs && cs.decision === 'released') && this.releasedCovers(h, result, !!result.senderVerified)) return released(decision);
            if (h.held) {
                if (h.first) await this.alert('campaign-held', `Moving copies of "${campaignLabel}" is paused: more than ${this.cfg.campaignHoldAfter} were moved on evidence nothing outside the email confirms, so the next ones stay in the Inbox, like any email not moved. Confirm it as phishing (every copy is moved to Spam) or dismiss it as a false alarm (the moved ones go back to the Inbox): on the dashboard, Mail → Campaigns, then open the campaign.`, { campaign: campaignKey });
                return { decision: { action: 'would-move', trigger: decision.trigger, why: `${decision.why} (not moved: moving this campaign is paused after ${this.cfg.campaignHoldAfter} copies on evidence nothing outside the email confirms, until an admin confirms it or dismisses it)` }, held: 'campaign' };
            }
        }
        // (0.6.67) One mechanism for both brakes (BRAKES): its state, its counter, its limit; the reads at once.
        const b = BRAKES[spam ? 'spam' : 'all'];
        const [on, resumedAt, limit] = await Promise.all([spam ? this.store.getState(b.state) : null, this.store.getState(b.resumedAt), spam ? this.spamBrakeLimit() : this.brakeLimit()]);
        const held = { decision: { action: 'would-move', trigger: decision.trigger, why: `${decision.why} (not moved: ${b.heldWords})`, braked: true }, held: b.held };
        if (on) return held;
        const slot = await this.store.reserveMove(`${b.counter}${hourOf(now)}|${Number(resumedAt) || 0}`, limit, now);
        // (0.6.222) The domain-wide brake off: the moves are still counted, and passing the automatic limit is an alert (once an
        // hour), never a stop.
        if (!slot.ok && !spam && this.brakeIsOff()) { await this.warnBrakeOff(now, slot.count, limit); return { decision, held: null }; }
        if (!slot.ok) { await this.tripBrake(now, slot.count, limit, spam ? 'spam' : 'all'); return held; }
        return { decision, held: null };
    }
    // The domain-wide limit: BRAKE_PER_HOUR, or half the watched mailboxes (at least 100).
    async brakeLimit() {
        if (this.cfg.brakePerHour > 0) return this.cfg.brakePerHour;
        // (0.6.67) The watched count changes once a day (renew-watches): read at most once a minute per instance.
        if (!this._watchedCount || this.now() - this._watchedCount.at > 60000) this._watchedCount = { at: this.now(), n: Number(await this.store.getState('watchedCount')) || 0 };
        return Math.max(100, Math.ceil(this._watchedCount.n / 2));
    }
    // (0.6.63) Spam's own limit: SPAM_BRAKE_PER_HOUR, else the domain-wide brake's (counted apart).
    async spamBrakeLimit() {
        if (this.cfg.spamBrakePerHour > 0) return this.cfg.spamBrakePerHour;
        return this.brakeLimit();
    }
    // (0.6.222) The domain-wide brake turned off (Settings → Policy, or BRAKE_PER_HOUR=off).
    brakeIsOff() { return Number(this.cfg.brakePerHour) === -1; }
    // While it is off, moves past the automatic limit in a clock hour: one alert that hour (the first instance to note it).
    async warnBrakeOff(now, count, limit) {
        // (one slot of a counter of its own, which expires as the brake's do: the first instance alerts)
        if (!(await this.store.reserveMove(`brake-off-warned|${hourOf(now)}`, 1, now)).ok) return;
        await this.alert('brake-off-limit', `More than ${limit.toLocaleString('en-US')} emails were moved to Spam within this hour. The brake is off, so moving goes on. If these moves look wrong (Mail → Moved), turn the brake back on (Settings → Policy → Safety brake) or switch to monitor mode.`);
    }
    // (0.6.222) How long the service has run in enforce mode, for the brake's recommendation: { days, since, guessed }, or
    // { days: null } in monitor mode. The start is noted when the mode is switched to enforce (setPolicy); going back to monitor
    // mode clears it (the brake does nothing there). An installation already in enforce mode when 0.6.222 came: the latest
    // switch to enforce still in Activity, else the day this was first asked (guessed).
    async enforceInfo(now = this.now()) {
        if (this.cfg.mode !== 'enforce') return { days: null, since: null, guessed: false };
        let st = await this.store.getState('enforceSince');
        if (!st || !st.at) {
            const ev = (await this.store.listEvents(0, { limit: 5000 }).catch(() => [])).find(e => e.policy === 'mode' && /switched to enforce mode/.test(String(e.text || '')));
            const guess = ev ? { at: ev.at, fromActivity: true } : { at: now, guessed: true };
            await this.store.setStateIfUnset('enforceSince', guess);
            st = (await this.store.getState('enforceSince')) || guess;
        }
        return { days: Math.max(0, Math.floor((now - st.at) / DAY)), since: st.at, guessed: !!st.guessed };
    }
    // (0.6.222) The brake off: who turned it off and when (null while it is on).
    async brakeOffInfo() {
        if (!this.brakeIsOff()) return null;
        return Object.assign({ by: null, at: null, early: false, env: Number(this.cfg.envPolicy.brakePerHour) === -1 && !(this.policyState.brakePerHour) }, await this.store.getState('brakeOff'));
    }
    // The brake comes on: only the instance that sets it first alerts (the others' moves were refused too).
    async tripBrake(now, count, limit, kind = 'all') {
        const b = BRAKES[kind];
        if (!(await this.store.setStateIfUnset(b.state, { at: now, moves: count, limit }))) return;
        await this.alert(b.alert, b.alertText(count, limit));
    }

    // An alert: in Health → Activity (and Today's Recent activity), and a log line Cloud Monitoring emails to
    // ALERT_EMAIL (install.sh).
    // (0.6.26) Spam memory. A sender is its domain (its organization's registrable domain), or the address itself at a
    // personal mail provider (gmail.com: one person, not everyone there). Kept as one-way hashes with the person's.
    spamSenderKey(address) {
        const a = String(address || '').toLowerCase(), d = a.split('@')[1] || '';
        if (!d) return '';
        const E = spruce.load();
        return E.isPersonalMailDomain(d) ? a : (E.registrableDomain(d) || d);
    }
    async rememberSpamRescue(user, address, now = this.now()) {
        const sender = this.spamSenderKey(address);
        if (!sender) return;
        const who = senderHash(user);
        await this.store.setCached('spamok', `${who}|${senderHash(sender)}`, { at: now }, SPAM_KEEP_MS);
        const all = Object.assign({}, (await this.store.getState('spamRescued')) || {});
        for (const [k, v] of Object.entries(all)) if (!v || now - (v.last || 0) > SPAM_KEEP_MS) delete all[k];
        const e = all[sender] = Object.assign({ users: [], first: now, shared: false, keep: false }, all[sender]);
        if (!e.users.includes(who)) e.users = [...e.users, who].slice(-50);
        e.last = now;
        const becameShared = !e.shared && e.users.length >= SPAM_SHARED;
        if (becameShared) e.shared = true;
        const keys = Object.keys(all).sort((a, b) => (all[b].last || 0) - (all[a].last || 0));
        for (const k of keys.slice(SPAM_RESCUED_MAX)) delete all[k];
        await this.store.setState('spamRescued', all);
        if (becameShared && !e.keep) await this.store.addEvent({ kind: 'spam-rescued', text: `${e.users.length} people took mail from ${sender} back out of Spam, where the service had moved it as spam. Its mail is no longer moved as spam for anyone (it is still checked for phishing). If it is mail your district wants, add it to Settings → Sender lists; if it is spam after all, choose "Keep moving it" in Settings → Sender lists → Spam people took back.` });
    }
    // Whether this person (or, once SPAM_SHARED people took it back, everyone) keeps this sender's spam: null, or why.
    async spamKept(user, address) {
        const sender = this.spamSenderKey(address);
        if (!sender) return null;
        if (await this.allowSuspendedFor(String(address || '').toLowerCase().split('@')[1] || '')) return null;   // (0.6.30) suspended for review
        if (await this.store.getCached('spamok', `${senderHash(user)}|${senderHash(sender)}`)) return 'they took mail from this sender back out of Spam before';
        return this.spamKeptByMany(sender);
    }
    // The shared half: SPAM_SHARED people took this sender's spam back (and no admin chose to keep moving it).
    async spamKeptByMany(sender) {
        const e = ((await this.store.getState('spamRescued')) || {})[sender];
        if (e && e.shared && !e.keep && this.now() - (e.last || 0) <= SPAM_KEEP_MS) return `${e.users.length} people took mail from this sender back out of Spam`;
        return null;
    }
    // Applies the memory to an analyzed email: spam from a verified sender someone kept is not moved as spam.
    async applySpamMemory(user, facts, result) {
        if (!result || !result.spam || !result.verified) return;
        const why = await this.spamKept(user, facts.senderAddress).catch(() => null);
        if (why) result.spam = undefined;
    }
    // Settings → Sender lists: the senders several people took back (0.6.26), newest first; keep: an admin's "keep moving it".
    async spamRescuedList() {
        const all = (await this.store.getState('spamRescued')) || {};
        const now = this.now();
        return Object.entries(all).filter(([, v]) => v && v.shared && now - (v.last || 0) <= SPAM_KEEP_MS)
            .map(([sender, v]) => ({ sender, people: v.users.length, first: v.first, last: v.last, keep: !!v.keep, keepBy: v.keepBy || null }))
            .sort((a, b) => b.last - a.last);
    }
    async setSpamKeep(sender, keep, by) {
        const all = Object.assign({}, (await this.store.getState('spamRescued')) || {});
        const e = all[String(sender || '').toLowerCase()];
        if (!e || !e.shared) return { error: 'That sender isn\'t on the list.', status: 404 };
        all[String(sender).toLowerCase()] = Object.assign({}, e, { keep: !!keep, keepBy: keep ? by : null });
        await this.store.setState('spamRescued', all);
        await this.store.addEvent({ kind: 'settings', text: keep ? `${by} chose to keep moving spam from ${sender} to Spam, though ${e.users.length} people took some back (each of them still keeps it).`
            : `${by} chose to stop moving spam from ${sender} for everyone, as ${e.users.length} people took some back.` });
        return { ok: true, list: await this.spamRescuedList() };
    }
    // (0.6.35) Spam senders: an admin's list (Settings → Sender lists → Spam senders) of senders whose verified mail goes
    // straight to Spam, as spam, whatever the other checks find: added from a Spam answer in Review ("Also send future
    // mail from this sender straight to Spam", ticked by default for admins) or on the page. A sender is its
    // mailing subdomain, or the address itself (spamListKey, 0.6.40; before, the organization's domain), or a domain typed
    // on the page; an entry covers its subdomains (spamListMatch). Only when Gmail's DMARC
    // check passed for it (a forged copy is judged as usual), never mail from inside or an allowlisted sender, not for a
    // person who took that sender's spam back out of Spam, nor while the 30-day check has it suspended. State spamSenders.
    // (0.6.129) An entry's match: 'verified' (or none, as every entry before 0.6.129): the sender's mail Gmail verified (DMARC
    // passed), as above; 'unverified': only its mail Gmail couldn't verify, added from a Spam answer on such an email when the
    // admin ticked "Add it anyway" (its From address can be forged, so the real sender's verified mail is never caught by
    // it); 'both': either.
    // (0.6.59) Spam learning (Settings → Sender lists → Spam learning; off until an admin starts it). For the days chosen
    // (1 to SPAM_LEARN_MAX_DAYS), promotional mail (promotionalOf: Gmail's Promotions tab, a signed one-click unsubscribe,
    // the AI's spam answer) and mail the AI is at least SPAM_LEARN_SURE sure is spam (nothing else suspicious) from a
    // sender Gmail confirmed (DMARC) outside the organization is moved to Spam as spam (monitor mode: would be), and the
    // sender is added to Spam senders (from 'learning'), so its later mail goes there too. Never mail from inside, a Trusted
    // sender, a platform's notification, or a sender the person (or SPAM_SHARED people) took back out of Spam: taking it
    // back out is what makes a sender trusted again. State spamLearning: { days, startedAt, endsAt, by, stoppedAt,
    // stoppedBy, learned }, which also says when it last ran.
    async spamLearningState() {
        if (!this._spamLearning || this.now() - this._spamLearning.at > 60000) this._spamLearning = { at: this.now(), st: (await this.store.getState('spamLearning')) || null };
        return this._spamLearning.st;
    }
    // (0.6.66) The senders a run learned are kept apart (state spamLearned: sender → { at, monitor }, reset at each start), so
    // counting them never rewrites the run itself (an admin's Stop now can't be undone by a count written at the same time);
    // monitor: in monitor mode, the senders it would have added to Spam senders (none is added then).
    async spamLearningInfo() {
        const st = (await this.store.getState('spamLearning')) || null, now = this.now();
        if (!st) return { active: false, maxDays: SPAM_LEARN_MAX_DAYS };
        const active = !st.stoppedAt && now < st.endsAt;
        const got = Object.values((await this.store.getState('spamLearned')) || {});
        return { active, maxDays: SPAM_LEARN_MAX_DAYS, days: st.days, startedAt: st.startedAt, endsAt: st.endsAt, endedAt: active ? null : Math.min(st.stoppedAt || st.endsAt, st.endsAt), by: st.by, stoppedBy: st.stoppedBy || null,
            learned: got.filter(x => x && !x.monitor).length, wouldLearn: got.filter(x => x && x.monitor).length };
    }
    async startSpamLearning(days, by) {
        const n = Number(days);
        if (!Number.isInteger(n) || n < 1 || n > SPAM_LEARN_MAX_DAYS) return { error: `Spam learning runs a whole number of days, from 1 to ${SPAM_LEARN_MAX_DAYS}.`, status: 400 };
        const now = this.now();
        await this.store.setState('spamLearning', { days: n, startedAt: now, endsAt: now + n * DAY, by, stoppedAt: null, stoppedBy: null });
        await this.store.setState('spamLearned', {});
        this._spamLearning = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} started Spam learning for ${n} day${n === 1 ? '' : 's'} (until ${dayOf(now + n * DAY)}): promotional mail and mail the AI is sure is spam, from senders Gmail confirms, ${this.cfg.mode === 'enforce' ? 'go' : 'would go (monitor mode)'} to Spam, and the senders to Spam senders; someone taking its mail back out of Spam trusts that sender again.` });
        return { ok: true, info: await this.spamLearningInfo() };
    }
    async stopSpamLearning(by) {
        const st = (await this.store.getState('spamLearning')) || null, now = this.now();
        if (!st || st.stoppedAt || now >= st.endsAt) return { error: 'Spam learning isn\'t running.', status: 409 };
        await this.store.setState('spamLearning', Object.assign({}, st, { stoppedAt: now, stoppedBy: by }));
        this._spamLearning = null;
        const n = (await this.spamLearningInfo()).learned;
        await this.store.addEvent({ kind: 'settings', text: `${by} stopped Spam learning (started ${dayOf(st.startedAt)}; ${n} sender${n === 1 ? '' : 's'} learned, still on Spam senders).` });
        return { ok: true, info: await this.spamLearningInfo() };
    }
    // The decision Spam learning makes for an email the checks didn't move ({ action, trigger, why }), or null.
    // (0.6.66) It never overrides an admin: not an email an admin marked safe (its remembered answer), nor a sender an admin
    // took off Spam senders (spamSendersRemoved). In monitor mode it adds nothing to Spam senders: it records the senders it
    // would have added (the card counts them), so switching to enforce later moves nothing nobody saw. Whether the run is
    // still on is read again (not from the minute-long cache) before it acts, so Stop now takes effect at once.
    async learnSpam(user, facts, result, decision, allowlisted) {
        if (allowlisted || !result || result.inside || !result.verified || result.status === 'trusted') return null;
        const cached = await this.spamLearningState();
        if (!cached || cached.stoppedAt || this.now() >= cached.endsAt) return null;
        const q = result.ai && typeof result.ai.spam === 'number' ? result.ai.spam : null;
        const p = result.ai && typeof result.ai.probability === 'number' ? result.ai.probability : null;
        const promo = decision.action === 'promo';
        // (0.6.156) Never a correspondent on the AI's word alone (promotional.js): an established sender writing to Primary;
        // (0.6.157) nor a person's own mailbox at a personal mail provider writing one to one.
        const sure = decision.action === 'none' && result.status === 'clean' && q !== null && q >= SPAM_LEARN_SURE && (p === null || p < (this.cfg.aiSuspicious || AI_SUSPICIOUS)) && !personAlone(result.extraFacts, facts.senderAddress);
        if (!promo && !sure) return null;
        // (0.6.67) The cheap, cached checks first; the reads only for a sender this run hasn't learned yet on this instance.
        const key = this.spamListKey(facts.senderAddress);
        if (!key || (await this.spamSendersRemovedMap())[key]) return null;   // an admin took it off the list
        if (result.fingerprint && (await this.rememberedMap())[result.fingerprint]) return null;   // an admin marked it safe
        if (await this.spamKept(user, facts.senderAddress)) return null;
        const monitor = this.cfg.mode !== 'enforce';
        const runKey = `${cached.startedAt}`;
        if (!this._learnedKeys || this._learnedKeys.run !== runKey) this._learnedKeys = { run: runKey, keys: new Set() };
        let st = cached;
        if (!this._learnedKeys.keys.has(key)) {
            st = await this.store.getState('spamLearning');   // fresh before learning a new sender: Stop now applies at once
            this._spamLearning = { at: this.now(), st };
            if (!st || st.stoppedAt || this.now() >= st.endsAt) return null;
            if (!monitor) {
                const added = await this.addSpamSender(facts.senderAddress, 'Spam learning', { from: 'learning' });
                if (!added || !added.ok) return null;
            }
            const got = (await this.store.getState('spamLearned')) || {};
            if (!got[key] && Object.keys(got).length < 5000) await this.store.setState('spamLearned', Object.assign({}, got, { [key]: { at: this.now(), monitor } }));
            this._learnedKeys.keys.add(key);
        }
        const what = promo ? `promotional (${(decision.promotional && decision.promotional.signs || []).slice(0, 2).join('; ')})` : `the AI was ${Math.min(99, Math.round(q * 100))}% sure it is spam`;
        const why = `spam learning (Settings → Sender lists → Spam learning, until ${dayOf(st.endsAt)}): ${what}; ${monitor ? `monitor mode: nothing is moved, and ${key} would be added to Spam senders` : `${key} is on Spam senders now`}`;
        return { action: monitor ? 'would-move' : 'move', trigger: 'spam', decidedBy: 'learned', why, promotional: decision.promotional };
    }
    // (0.6.66) The senders an admin took off Spam senders (Spam learning never adds them back), read at most once a minute.
    async spamSendersRemovedMap() {
        if (!this._spamRemoved || this.now() - this._spamRemoved.at > 60000) this._spamRemoved = { at: this.now(), all: (await this.store.getState('spamSendersRemoved')) || {} };
        return this._spamRemoved.all;
    }
    async spamSenderList() {
        const all = (await this.store.getState('spamSenders')) || {};
        // (0.6.124) platform: a platform's notification domain added before 0.6.124, never used (spamSenderFor).
        return Object.entries(all).map(([key, v]) => Object.assign({ key, by: v.by, at: v.at, from: v.from || 'page', count: v.count || 0, last: v.last || null, match: spamMatchOf(v) }, isPlatformDomain(key) ? { platform: true } : {}))
            .sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    // (0.6.40) The Spam senders entry a Spam answer adds for an address: the address's own domain when it is a subdomain
    // (em.brand.example: a mailing host, its mail all alike), else the address itself (a company's main domain also sends
    // its receipts and support replies: help@brand.example stays checked as usual when deals@brand.example is spam), and
    // always the address at a personal mail provider.
    spamListKey(address) {
        const a = String(address || '').trim().toLowerCase(), d = a.split('@')[1] || '';
        if (!d) return '';
        const E = spruce.load();
        if (E.isPersonalMailDomain(d)) return a;
        return d !== (E.registrableDomain(d) || d) ? d : a;
    }
    // The Spam senders entry an address is on: the address itself, its domain, or a parent domain of it.
    spamListMatch(all, address) {
        const a = String(address || '').toLowerCase(), d = a.split('@')[1] || '';
        if (!d) return null;
        if (all[a]) return a;
        const parts = d.split('.');
        for (let i = 0; i < parts.length - 1; i++) { const k = parts.slice(i).join('.'); if (all[k]) return k; }
        return null;
    }
    async addSpamSender(sender, by, { from = 'page', unverified = false } = {}) {
        const E = spruce.load();
        const raw = String(sender || '').trim().toLowerCase().replace(/\.$/, '');
        // An address: spamListKey. A domain typed on the page: kept as typed (a whole domain, or one subdomain of it).
        const key = raw.includes('@') ? this.spamListKey(raw) : raw;
        if (!key || /\s/.test(key) || !/\.[a-z]{2,}$/.test(key)) return { error: 'Give a domain (newsletter.example) or, at a personal mail provider, an address.', status: 400 };
        if (this.cfg.orgDomains.some(o => key === o || key.endsWith('.' + o) || key.endsWith('@' + o))) return { error: 'Your own domains can\'t be spam senders.', status: 400 };
        if (!key.includes('@') && E.isPersonalMailDomain(key)) return { error: 'A personal mail provider is everyone\'s: give the address instead.', status: 400 };
        // (0.6.124) A platform's own notification domain (classroom.google.com, docusign.net…) sends every organization's
        // notifications: on the list, all of them (Classroom, shares, signature requests) would go straight to Spam.
        if (isPlatformDomain(key)) return { error: `${key} sends everyone's notifications (Google Classroom, shares, signature requests): it can't be a spam sender. Answer Spam on each email instead.`, status: 400, platform: true };
        const all = Object.assign({}, (await this.store.getState('spamSenders')) || {});
        const had = all[key];
        // (0.6.129) What the entry matches (spamMatchOf): an unverified add widens a verified entry to 'both', and the other way round.
        const prevMatch = had ? spamMatchOf(had) : null;
        const want = unverified ? 'unverified' : 'verified';
        const match = !had ? want : prevMatch === want ? prevMatch : 'both';
        all[key] = Object.assign({ by, at: this.now(), from, count: 0 }, had, match === 'verified' ? {} : { match });
        if (match === 'verified') delete all[key].match;
        if (Object.keys(all).length > SPAM_SENDERS_MAX) return { error: `The list is full (${SPAM_SENDERS_MAX.toLocaleString('en-US')} senders): remove some first.`, status: 409, full: true };
        await this.store.setState('spamSenders', all);
        // (0.6.66) An admin adding a sender again: it is no longer one an admin took off the list.
        if (from !== 'learning') {
            const removed = (await this.store.getState('spamSendersRemoved')) || {};
            if (removed[key]) { const rest = Object.assign({}, removed); delete rest[key]; await this.store.setState('spamSendersRemoved', rest); this._spamRemoved = null; }
        }
        // (0.6.67) The cached list gets the new entry (it was dropped, so the next email read it again).
        if (this._spamSenders) this._spamSenders.all = all;
        this._senderListTest = null;
        const widened = !!had && prevMatch !== match;
        if ((!had || widened) && from !== 'learning') await this.store.addEvent({ kind: 'settings', text: unverified
            ? `${by} added ${key} to Spam senders for its unverified mail${from === 'review' ? ' (answering Spam on an email Gmail couldn\'t verify, with "Add it anyway")' : ''}: its mail that Gmail can't verify (DMARC) goes straight to Spam, as spam; mail Gmail verifies is checked as usual.`
            : `${by} added ${key} to Spam senders${from === 'review' ? ' (answering Spam on an email)' : ''}: its verified mail goes straight to Spam, as spam.` });
        // (0.6.59) Spam learning adds many: it reads no list back.
        const extra = widened ? { widenedFrom: prevMatch } : {};
        return from === 'learning' ? Object.assign({ ok: true, key, added: !had }, extra) : Object.assign({ ok: true, key, added: !had, list: await this.spamSenderList() }, extra);
    }
    async removeSpamSender(key, by) {
        const all = Object.assign({}, (await this.store.getState('spamSenders')) || {});
        const k = String(key || '').toLowerCase();
        if (!all[k]) return { error: 'That sender isn\'t on the list.', status: 404 };
        delete all[k];
        await this.store.setState('spamSenders', all);
        this._spamSenders = null; this._senderListTest = null;
        // (0.6.66) Remembered, so Spam learning never adds it back (an admin adding it again takes it off this list).
        const removed = Object.assign({}, (await this.store.getState('spamSendersRemoved')) || {}, { [k]: { by, at: this.now() } });
        const keys = Object.keys(removed).sort((a, b) => removed[b].at - removed[a].at);
        for (const x of keys.slice(2000)) delete removed[x];
        await this.store.setState('spamSendersRemoved', removed);
        this._spamRemoved = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} removed ${k} from Spam senders: its mail is checked as usual${(await this.spamLearningInfo()).active ? '; Spam learning won\'t add it again' : ''}.` });
        return { ok: true, list: await this.spamSenderList() };
    }
    // (0.6.129) Undo of an answer that widened an entry (verified to both, or unverified to both): it matches what it did before.
    async restoreSpamSenderMatch(key, match) {
        const all = Object.assign({}, (await this.store.getState('spamSenders')) || {});
        if (!all[key] || !['verified', 'unverified'].includes(match)) return;
        all[key] = Object.assign({}, all[key]);
        if (match === 'verified') delete all[key].match; else all[key].match = match;
        await this.store.setState('spamSenders', all);
        this._spamSenders = null; this._senderListTest = null;
    }
    // (0.6.52) Promotional mail (src/promotional.js), from a verified sender outside the organization the checks found nothing
    // in: { company, signs }, or null. Not when the sender is allowlisted, a platform's notification for a person (a
    // share), a company an admin chose to keep (Promotional senders kept), or a sender this person (or SPAM_SHARED people)
    // took back out of Spam. The company is the From address's organization (spamSenderKey): never the platform that sent it.
    async promotionalOf(user, msg, facts, result, { allowlisted = false, relay = null } = {}) {
        if (!this.cfg.promotional || allowlisted || relay || !result || result.inside || !result.verified || result.status === 'trusted') return null;
        const signs = promotionalSigns(facts, (msg && msg.labelIds) || []);
        const aiSign = aiMarketingSign(result.ai, this.cfg, result.extraFacts, facts.senderAddress);
        if (aiSign) signs.push(aiSign);
        if (!signs.length) return null;
        const company = this.spamSenderKey(facts.senderAddress);
        if (!company || this.cfg.orgDomains.some(o => company === o || company.endsWith('.' + o) || company.endsWith('@' + o))) return null;
        if ((await this.promoKeptMap())[company]) return null;
        if (await this.spamKept(user, facts.senderAddress).catch(() => null)) return null;
        return { company, signs };
    }
    // Promotional senders kept (state promoKept: company → { by, at }), read at most once a minute.
    async promoKeptMap() {
        if (!this._promoKept || this.now() - this._promoKept.at > 60000) this._promoKept = { at: this.now(), all: (await this.store.getState('promoKept')) || {} };
        return this._promoKept.all;
    }
    // Settings → Sender lists → Promotional senders kept, newest first.
    async promoKeptList() {
        const all = (await this.store.getState('promoKept')) || {};
        return Object.entries(all).map(([company, v]) => ({ company, by: v.by, at: v.at })).sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    // (0.6.90) Promotional senders sent to Spam (state promoSpam: company → { by, at, from }): companies an admin answered Spam
    // in Review → Promotional with "also send future mail straight to Spam". Read at most once a minute. The first read
    // after the update adds the companies answered that way before (backfillPromoSpam).
    async promoSpamMap() {
        if (!this._promoSpam || this.now() - this._promoSpam.at > 60000) {
            let all = await this.store.getState('promoSpam');
            if (!all) all = await this.backfillPromoSpam();
            this._promoSpam = { at: this.now(), all: all || {} };
        }
        return this._promoSpam.all;
    }
    // Before 0.6.90 a company's Spam answer put only the addresses answered on Spam senders. Its promotional emails answered
    // Spam in the last 90 days whose sender is on Spam senders (the box was ticked) name the companies; written once.
    async backfillPromoSpam() {
        const spam = (await this.store.getState('spamSenders')) || {};
        const out = {};
        const recs = await this.store.listRecords({ sinceMs: this.now() - 90 * DAY, limit: 20000 }).catch(() => []);
        for (const r of recs) {
            const c = r && r.promotional && r.promotional.company;
            if (!c || !r.spam || !r.markedBy || r.inside || !r.sender || !this.spamListMatch(spam, r.sender.address)) continue;
            if (!out[c] || (r.undo && r.undo.at && r.undo.at < out[c].at)) out[c] = { by: r.markedBy, at: (r.undo && r.undo.at) || r.processedAt || this.now(), from: 'earlier' };
        }
        const kept = (await this.store.getState('promoKept')) || {};
        for (const c of Object.keys(out)) if (kept[c]) delete out[c];
        await this.store.setState('promoSpam', out);
        const n = Object.keys(out).length;
        if (n) await this.store.addEvent({ kind: 'settings', text: `Promotional senders sent to Spam: ${n} compan${n === 1 ? 'y' : 'ies'} answered Spam in Review → Promotional before this update (${Object.keys(out).slice(0, 5).join(', ')}${n > 5 ? '…' : ''}): their promotional mail now goes straight to Spam from any of their addresses (Settings → Sender lists).` });
        return out;
    }
    async promoSpamList() {
        const all = await this.promoSpamMap();
        return Object.entries(all).map(([company, v]) => ({ company, by: v.by, at: v.at, from: v.from || '' })).sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    async removePromoSpam(company, by, { quiet = false } = {}) {
        const c = String(company || '').toLowerCase();
        await this.promoSpamMap();
        const all = Object.assign({}, (await this.store.getState('promoSpam')) || {});
        if (!all[c]) return { error: 'That company isn\'t on the list.', status: 404 };
        delete all[c];
        await this.store.setState('promoSpam', all);
        this._promoSpam = null; this._senderListTest = null;
        if (!quiet) await this.store.addEvent({ kind: 'settings', text: `${by} removed ${c} from Promotional senders sent to Spam: its promotional mail is listed in Review → Promotional again (addresses on Spam senders still go to Spam).` });
        return { ok: true, list: await this.promoSpamList() };
    }
    // The promotional emails of one company still waiting in Review (nobody answered them). records: the dashboard's cache.
    async promoWaiting(company, records = null) {
        const c = String(company || '').toLowerCase();
        const list = records || await this.store.listRecords({ sinceMs: this.now() - 35 * DAY, limit: 20000 });
        // (0.6.68) Its emails in Review → Promotional (review-queues.js; a reported one waits in Review → Reported).
        return list.filter(r => RQ.baseQueueOf(r, { cfg: this.cfg }) === 'promotional' && r.promotional && r.promotional.company === c);
    }
    // Review → Promotional, one answer for a company's waiting emails:
    //   spam: each answered Spam as in Review (moved to Spam in enforce mode; with addSender, each sender put on Spam senders by
    //         the usual rule: a mailing subdomain or the address, so the company's receipts stay checked);
    //   keep: the company goes on Promotional senders kept: its emails leave Review, and its later mail isn't listed again.
    // { done, moved, spamSendersAdded, keys } (keys: for Undo).
    async answerPromotional(company, answer, by, { addSender = false, records = null } = {}) {
        const c = String(company || '').trim().toLowerCase();
        if (!c || !['spam', 'keep'].includes(answer)) return { error: 'Choose a company and Spam or Keep.', status: 400 };
        const waiting = (await this.promoWaiting(c, records)).slice(0, 2000);
        if (answer === 'spam') {
            const out = await this.bulk(waiting.map(r => r.key), 'spam', by, { addSender });
            // (0.6.90) The company itself, so its promotional mail from its other addresses and mailing subdomains goes to Spam too.
            let promoSpamAdded = false;
            if (addSender) {
                await this.promoSpamMap();
                const ps = Object.assign({}, (await this.store.getState('promoSpam')) || {});
                if (!ps[c] && Object.keys(ps).length < PROMO_KEPT_MAX) {
                    ps[c] = { by, at: this.now(), from: 'review' };
                    await this.store.setState('promoSpam', ps);
                    promoSpamAdded = true;
                    await this.store.addEvent({ kind: 'settings', text: `${by} answered Spam for ${c}'s promotional mail (Review → Promotional): its later promotional mail goes straight to Spam, from any of its addresses (Settings → Sender lists → Promotional senders sent to Spam). Its other mail is checked as usual.` });
                }
                const kept = Object.assign({}, (await this.store.getState('promoKept')) || {});
                if (kept[c]) { delete kept[c]; await this.store.setState('promoKept', kept); this._promoKept = null; }
                this._promoSpam = null; this._senderListTest = null;
            }
            return Object.assign(out, { keys: waiting.map(r => r.key), promoSpamAdded });
        }
        // (0.6.90) Keep takes a company off Promotional senders sent to Spam.
        if ((await this.promoSpamMap())[c]) await this.removePromoSpam(c, by, { quiet: true });
        const all = Object.assign({}, (await this.store.getState('promoKept')) || {});
        if (!all[c] && Object.keys(all).length >= PROMO_KEPT_MAX) return { error: `The list is full (${PROMO_KEPT_MAX} companies).`, status: 409 };
        all[c] = Object.assign({ by, at: this.now() }, all[c]);
        await this.store.setState('promoKept', all);
        this._promoKept = null;
        let done = 0;
        await pool(waiting, 10, async (r) => {
            try { await this.store.updateRecord(r.key, { promoKept: { by, at: this.now() } }); done++; } catch (e) { this.log.error(`promotional keep ${r.key}:`, e); }
        });
        await this.store.addEvent({ kind: 'settings', text: `${by} kept promotional mail from ${c} (Review → Promotional): ${done} email${done === 1 ? '' : 's'} left in the Inbox; its later mail isn't listed again (Settings → Sender lists → Promotional senders kept).` });
        return { done, moved: 0, keys: waiting.map(r => r.key) };
    }
    // Takes a company off Promotional senders kept: its later promotional mail is listed in Review again. undoKeys: the
    // emails a Keep answer just took out of Review (its Undo) go back.
    async removePromoKept(company, by, { undoKeys = [] } = {}) {
        const c = String(company || '').toLowerCase();
        const all = Object.assign({}, (await this.store.getState('promoKept')) || {});
        if (!all[c]) return { error: 'That company isn\'t on the list.', status: 404 };
        delete all[c];
        await this.store.setState('promoKept', all);
        this._promoKept = null;
        for (const k of undoKeys.slice(0, 2000)) await this.store.updateRecord(k, { promoKept: null }).catch(() => null);
        await this.store.addEvent({ kind: 'settings', text: `${by} removed ${c} from Promotional senders kept: its promotional mail is listed in Review → Promotional again.` });
        return { ok: true, list: await this.promoKeptList() };
    }
    // (0.6.49) Company domains an admin confirmed from a registry's own web page (Settings → Sender lists → Company
    // domains), for the registries public lookups can't read (EURid's .eu: amzn.eu is Amazon's there only). State
    // confirmedDomains: domain → { name (the brand), by, at, note (where it was checked) }. The ownership lookup takes
    // one as proof (src/intel/ownership.js), unless the 30-day check has it suspended; never a personal mail provider's
    // domain or the organization's own. Changes are noted in Activity.
    async companyDomainList() {
        const confirmed = (await this.store.getState('confirmedDomains')) || {};
        const proven = (await this.store.getState('provenDomains')) || {};
        const now = this.now();
        return {
            confirmed: Object.entries(confirmed).map(([domain, v]) => ({ domain, name: v.name, by: v.by, at: v.at, note: v.note || '' })).sort((a, b) => (b.at || 0) - (a.at || 0)),
            proven: Object.entries(proven).filter(([d, v]) => v && require('./intel/companies').stillProven(v) && now - (Number(v.at) || 0) < 60 * DAY && !confirmed[d])
                .map(([domain, v]) => ({ domain, name: v.name, state: v.state, at: v.at, how: v.how || '' })).sort((a, b) => String(a.name).localeCompare(String(b.name)) || a.domain.localeCompare(b.domain)),
            brands: (spruce.load().SENDER_NAME_BRANDS || []).map(b => b.name).sort((a, b) => a.localeCompare(b))
        };
    }
    async addConfirmedDomain(domain, brandName, note, by) {
        const E = spruce.load();
        const raw = String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
        const reg = E.registrableDomain(raw) || '';
        const brand = (E.SENDER_NAME_BRANDS || []).find(b => b.name === brandName);
        const why = String(note || '').trim().slice(0, 300);
        if (!reg || reg !== raw) return { error: 'Give the domain itself (amzn.eu), not an address or a page.', status: 400 };
        if (!brand) return { error: 'Choose the company it belongs to.', status: 400 };
        if (!why) return { error: 'Say where you checked it (the registry page and what it showed): it is kept with the entry.', status: 400 };
        if (this.cfg.orgDomains.some(o => reg === o || reg.endsWith('.' + o))) return { error: 'Your own domains can\'t be a company\'s.', status: 400 };
        if (E.isPersonalMailDomain(reg)) return { error: 'A personal mail provider\'s domain is everyone\'s: it can\'t be confirmed as a company\'s.', status: 400 };
        if ([...(brand.home || []), ...(brand.domains || [])].includes(reg)) return { error: `${reg} is already ${brand.name}'s main domain.`, status: 400 };
        const all = Object.assign({}, (await this.store.getState('confirmedDomains')) || {});
        if (Object.keys(all).length >= 500 && !all[reg]) return { error: 'The list is full (500 domains).', status: 409 };
        all[reg] = { name: brand.name, by, at: this.now(), note: why };
        await this.store.setState('confirmedDomains', all);
        await this.store.addEvent({ kind: 'settings', text: `${by} confirmed ${reg} as ${brand.name}'s domain (${why}): its mail under ${brand.name}'s name and its links count as ${brand.name}'s.` });
        return Object.assign({ ok: true, domain: reg }, await this.companyDomainList());
    }
    async removeConfirmedDomain(domain, by) {
        const all = Object.assign({}, (await this.store.getState('confirmedDomains')) || {});
        const d = String(domain || '').toLowerCase();
        if (!all[d]) return { error: 'That domain isn\'t on the list.', status: 404 };
        const was = all[d];
        delete all[d];
        await this.store.setState('confirmedDomains', all);
        await this.store.addEvent({ kind: 'settings', text: `${by} removed ${d} from the confirmed company domains (was ${was.name}'s): public records decide again.` });
        return Object.assign({ ok: true }, await this.companyDomainList());
    }
    // Whether a spam sender was on the list before this answer added it (its entry is older than the answer).
    async spamSenderWas(key, rec) {
        const e = ((await this.store.getState('spamSenders')) || {})[key];
        return !!(e && rec && rec.undo && e.at < rec.undo.at - 1000);
    }
    // The spam-sender entry an email's sender is on, or null (the conditions above).
    async spamSenderFor(user, facts, result, allowlisted) {
        // (0.6.124) Nor a platform's notification (classroom.google.com and the like, on the list before 0.6.124), nor a
        // Classroom notification about one of your people.
        if (allowlisted || !result || result.inside || result.classroomInside || result.platformNote || isPlatformDomain(facts.senderAddress)) return null;
        if (!this._spamSenders || this.now() - this._spamSenders.at > 60000) this._spamSenders = { at: this.now(), all: (await this.store.getState('spamSenders')) || {} };
        const key = this.spamListMatch(this._spamSenders.all, facts.senderAddress);
        const e = key && this._spamSenders.all[key];
        // (0.6.129) Verified mail by a 'verified' or 'both' entry; mail Gmail couldn't verify only by an 'unverified' or 'both' one.
        if (!e || !spamMatchCovers(e, !!result.verified)) return null;
        if (await this.allowSuspendedFor(String(facts.senderAddress || '').toLowerCase().split('@')[1] || '')) return null;
        if (await this.store.getCached('spamok', `${senderHash(user)}|${senderHash(this.spamSenderKey(facts.senderAddress))}`)) return null;
        // (0.6.59) Learned by Spam learning, not an admin's choice: once several people took its mail back, for everyone.
        if (e.from === 'learning' && await this.spamKeptByMany(this.spamSenderKey(facts.senderAddress))) return null;   // (its per-person half is just above)
        return Object.assign({ key }, e);
    }
    // (0.6.130) DMARC exceptions (see dmarcPinOf): state dmarcExceptions, address → { pin: { kind, domain }, shared, by, at }.
    async dmarcExceptionsMap() {
        if (!this._dmarcExc || this.now() - this._dmarcExc.at > 60000) this._dmarcExc = { at: this.now(), all: (await this.store.getState('dmarcExceptions')) || {} };
        return this._dmarcExc.all;
    }
    // The email's facts, counted as verified when its exact From address has an exception whose proof it carries.
    // (0.6.223) A sender on Trusted senders whose Reply-To its signature leaves out stays unconfirmed, as before 0.6.223: the
    // trusted list skips every check, so a replayed genuine email with a Reply-To added must not ride on it (route.js).
    async withTrustedReplyTo(facts) {
        const a = facts && facts.auth;
        if (!a || !a.replyToUnsigned || a.dmarc !== 'pass') return facts;
        if (!(await this.allowedNow(facts.senderAddress)).allowed) return facts;
        facts.auth = Object.assign({}, a, { dmarc: 'none', gmailDmarc: 'pass', replyToTrusted: true, tamper: ['dkim-unsigned-header'] });
        return facts;
    }
    async withDmarcException(facts) {
        facts = await this.withTrustedReplyTo(facts);
        const a = facts && facts.auth, addr = String((facts && facts.senderAddress) || '').toLowerCase(), d = addr.split('@')[1] || '';
        if (!a || a.dmarc === 'pass' || !d) return facts;
        if (a.headerFrom && !sameOrgDomain(a.headerFrom, d)) return facts;
        // (0.6.173) Never for an address of your own domains, however it got on the list (an imported file): the page refuses
        // them, and an exception there made forged staff mail count as inside.
        if (this.cfg.orgDomains.some(o => d === o || d.endsWith('.' + o))) return facts;
        const all = await this.dmarcExceptionsMap().catch(() => ({}));
        const e = Object.prototype.hasOwnProperty.call(all, addr) ? all[addr] : null;
        if (!e || !pinHolds(a, e.pin)) return facts;
        facts.auth = Object.assign({}, a, { dmarc: 'pass', dmarcException: { was: a.dmarc || 'none', kind: e.pin.kind, domain: e.pin.domain, shared: !!e.shared, by: e.by } });
        return facts;
    }
    async dmarcExceptionList() {
        const all = (await this.store.getState('dmarcExceptions')) || {};
        // (0.6.206) Who made it (and as what), from which email, and whether an admin has looked at one a moderator made.
        return Object.entries(all).map(([address, v]) => ({ address, kind: v.pin && v.pin.kind, domain: v.pin && v.pin.domain, shared: !!v.shared, by: v.by, at: v.at, from: v.from || 'email',
            byRole: v.byRole || 'admin', email: v.email || null, toCheck: v.byRole === 'moderator' && !v.checkedBy, checkedBy: v.checkedBy || null, checkedAt: v.checkedAt || null }))
            .sort((x, y) => (y.at || 0) - (x.at || 0));
    }
    // What an exception made from this record would be, or why none can be: { pin } or { error }.
    dmarcExceptionPlan(rec) {
        if (!rec || !rec.sender || !rec.sender.address) return { error: 'This email has no sender address.' };
        const addr = String(rec.sender.address).toLowerCase(), d = addr.split('@')[1] || '';
        if (rec.auth && rec.auth.dmarc === 'pass' && !rec.auth.dmarcException) return { error: 'Gmail already verifies this sender (DMARC passed): no exception is needed.' };
        if (rec.inside || rec.classroomInside) return { error: 'Your own domains can\'t have a DMARC exception: fix their DMARC records instead (Health → DMARC).' };
        if (rec.platformNote) return { error: 'A platform\'s notification address sends for everyone: it can\'t have an exception.' };
        const refusal = this.dmarcAddressRefusal(addr);
        if (refusal) return { error: refusal };
        if (rec.auth && rec.auth.headerFrom && !sameOrgDomain(rec.auth.headerFrom, d)) return { error: 'Gmail checked a different From domain than the one shown: no exception.' };
        const pin = dmarcPinOf(rec.auth);
        if (!pin) return { error: rec.auth && (rec.auth.dkim === 'pass' || rec.auth.spf === 'pass') ? 'This email was recorded before 0.6.130, which keeps what proved it: use Check again on it first.' : 'Nothing in this email proves where it came from (no DKIM signature or SPF check passed), so an exception would let anyone use this address. Ask the sender to set up DKIM or SPF for it.' };
        return { pin };
    }
    // (0.6.206) role: 'admin' or 'moderator' (who made it, for the audit and the admins' Today); one a moderator made waits on
    // Today until an admin keeps or removes it.
    async addDmarcException(key, by, { role = 'admin' } = {}) {
        const rec = await this.store.getRecord(key);
        const plan = this.dmarcExceptionPlan(rec);
        if (plan.error) return { error: plan.error, status: 400 };
        const addr = String(rec.sender.address).toLowerCase();
        const all = Object.assign({}, (await this.store.getState('dmarcExceptions')) || {});
        if (!all[addr] && Object.keys(all).length >= DMARC_EXCEPTIONS_MAX) return { error: `The list is full (${DMARC_EXCEPTIONS_MAX} addresses): remove some first.`, status: 409 };
        const email = { key, subject: rec.subject ? String(rec.subject).slice(0, 200) : null };
        all[addr] = { pin: { kind: plan.pin.kind, domain: plan.pin.domain }, shared: plan.pin.shared, by, byRole: role === 'moderator' ? 'moderator' : 'admin', email, at: this.now() };
        await this.store.setState('dmarcExceptions', all);
        this._dmarcExc = null;
        const proof = plan.pin.kind === 'dkim' ? `a DKIM signature by ${plan.pin.domain}` : `SPF passing for ${plan.pin.domain}`;
        await this.store.addEvent({ kind: 'settings', by, role: all[addr].byRole, address: addr, email, text: `${by} (${all[addr].byRole}) made a DMARC exception for ${addr}, from the email${email.subject ? ` "${email.subject}"` : ''} (Review): its mail that fails Gmail's DMARC check but carries ${proof} counts as verified; every other check still runs${plan.pin.shared ? `. ${plan.pin.domain} is a shared sending service (anyone with an account there can produce that proof), so it never makes the address a Trusted sender` : ''}${all[addr].byRole === 'moderator' ? '. An administrator is asked on Today to keep or remove it' : ''}.` });
        return { ok: true, address: addr, pin: plan.pin, list: await this.dmarcExceptionList() };
    }
    // (0.6.131) Why an address can't have an exception (your own domains, a personal mail provider, a platform's notification
    // address), or null. The same for one made from an email or typed on the page.
    dmarcAddressRefusal(address) {
        const addr = String(address || '').trim().toLowerCase(), d = addr.split('@')[1] || '';
        if (!/^[^\s@]+@[^\s@]+$/.test(addr) || !DOMAIN_RE.test(d)) return 'Give one email address (noreply@vendor.example): an exception is for a single address, never a whole domain.';
        if (this.cfg.orgDomains.some(o => d === o || d.endsWith('.' + o))) return 'Your own domains can\'t have a DMARC exception: fix their DMARC records instead (Health → DMARC).';
        if (isPlatformDomain(addr)) return 'A platform\'s notification address sends for everyone: it can\'t have an exception.';
        if (spruce.load().isPersonalMailDomain(d)) return 'A personal mail provider\'s address can\'t have an exception: its own DMARC check is the only proof.';
        return null;
    }
    // (0.6.131) The proof the newest recorded email from an address kept (records: the dashboard's recent records, else read):
    // { pin }, { needsProof, note } (type it), or { refused } (none possible). (Not "error": the page reads that as a failure.)
    async dmarcProofFromRecords(address, records = null) {
        const addr = String(address || '').trim().toLowerCase();
        const refusal = this.dmarcAddressRefusal(addr);
        if (refusal) return { refused: refusal };
        const list = records || await this.store.listRecords({ sinceMs: this.now() - 35 * DAY, limit: 20000 });
        const mine = list.filter(r => r && r.sender && String(r.sender.address || '').toLowerCase() === addr && r.auth && !(r.auth.dmarc === 'pass' && !r.auth.dmarcException))
            .sort((x, y) => (y.processedAt || 0) - (x.processedAt || 0));
        const withProof = mine.find(r => dmarcPinOf(r.auth));
        if (!withProof) return { needsProof: true, note: mine.length ? `The emails recorded from ${addr} in the last 35 days don't say what proved them (recorded before 0.6.130, or nothing passed). Use Check again on one, or type the proof from the email's "Show original" in Gmail.` : `No email from ${addr} that failed DMARC was recorded in the last 35 days. Type the proof from one of its emails' "Show original" in Gmail.` };
        return { pin: dmarcPinOf(withProof.auth), seen: mine.length };
    }
    // (0.6.131) An exception typed on Settings → Sender lists → DMARC exceptions. Its proof: taken from the newest recorded email
    // from that address that kept one (records: the dashboard's recent records), or typed by the admin (kind 'dkim' or 'spf' and
    // the domain, read from the email's Authentication-Results in Gmail's "Show original"). Never without a proof.
    async addDmarcExceptionByHand(address, proof, by, records = null) {
        const addr = String(address || '').trim().toLowerCase();
        const refusal = this.dmarcAddressRefusal(addr);
        if (refusal) return { error: refusal, status: 400 };
        let pin = null, from = null;
        const kind = proof && proof.kind, domain = String((proof && proof.domain) || '').trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '');
        if (kind === 'dkim' || kind === 'spf') {
            if (!DOMAIN_RE.test(domain)) return { error: `"${domain.slice(0, 80)}" isn't a domain: type the domain after "header.i=@" or "header.d=" (DKIM), or after the @ of "smtp.mailfrom=" (SPF).`, status: 400 };
            pin = { kind, domain, shared: sharedSending(domain) };
            from = 'typed';
        } else {
            const found = await this.dmarcProofFromRecords(addr, records);
            if (!found.pin) return { error: found.refused || found.note, needsProof: !!found.needsProof, status: found.refused ? 400 : 404 };
            pin = found.pin;
            from = 'record';
        }
        const all = Object.assign({}, (await this.store.getState('dmarcExceptions')) || {});
        if (!all[addr] && Object.keys(all).length >= DMARC_EXCEPTIONS_MAX) return { error: `The list is full (${DMARC_EXCEPTIONS_MAX} addresses): remove some first.`, status: 409 };
        all[addr] = { pin: { kind: pin.kind, domain: pin.domain }, shared: pin.shared, by, at: this.now(), from };
        await this.store.setState('dmarcExceptions', all);
        this._dmarcExc = null;
        const proofText = pin.kind === 'dkim' ? `a DKIM signature by ${pin.domain}` : `SPF passing for ${pin.domain}`;
        await this.store.addEvent({ kind: 'settings', text: `${by} made a DMARC exception for ${addr} on Sender lists (its proof ${from === 'typed' ? 'typed by hand' : 'taken from a recorded email'}): its mail that fails Gmail's DMARC check but carries ${proofText} counts as verified; every other check still runs${pin.shared ? `. ${pin.domain} is a shared sending service (anyone with an account there can produce that proof), so it never makes the address a Trusted sender` : ''}.` });
        return { ok: true, address: addr, pin, from, list: await this.dmarcExceptionList() };
    }
    // (0.6.206) An admin keeps an exception a moderator made: it leaves Today; who kept it, and when, is noted.
    async keepDmarcException(address, by) {
        const all = Object.assign({}, (await this.store.getState('dmarcExceptions')) || {});
        const a = String(address || '').toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(all, a)) return { error: 'That address has no DMARC exception.', status: 404 };
        all[a] = Object.assign({}, all[a], { checkedBy: by, checkedAt: this.now() });
        await this.store.setState('dmarcExceptions', all);
        this._dmarcExc = null;
        await this.store.addEvent({ kind: 'settings', by, role: 'admin', address: a, text: `${by} kept the DMARC exception for ${a} that ${all[a].by} (${all[a].byRole || 'admin'}) made.` });
        return { ok: true, list: await this.dmarcExceptionList() };
    }
    async removeDmarcException(address, by) {
        const all = Object.assign({}, (await this.store.getState('dmarcExceptions')) || {});
        const a = String(address || '').toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(all, a)) return { error: 'That address has no DMARC exception.', status: 404 };
        delete all[a];
        await this.store.setState('dmarcExceptions', all);
        this._dmarcExc = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} removed the DMARC exception for ${a}: its mail is judged by Gmail's DMARC check again.` });
        return { ok: true, list: await this.dmarcExceptionList() };
    }
    // (0.6.29) Brand senders the organization's reviewers confirmed: "False alarm" on an email whose only sign was a brand's
    // name on an address that isn't the brand's (kind brand-name-other, 5), the other signs only "from outside" or "the
    // first email from this sender", and Gmail's DMARC check passing for the sender's domain. The brand and the sender's
    // registrable domain are kept (state brandSenders, at most BRAND_SENDERS_MAX); from then on, verified mail from that
    // domain under that brand's name isn't counted for it, and the AI is told it is the brand's sender (shared.js
    // brandSenderConfirmed). Settings → Sender lists lists them; an admin removes one there.
    brandSenderOf(rec) {
        if (!rec || !rec.sender || !rec.auth || rec.auth.dmarc !== 'pass' || rec.inside) return null;
        const E = spruce.load();
        const domain = String(rec.sender.address || '').split('@')[1] || '';
        const reg = (E.registrableDomain(domain.toLowerCase()) || domain).toLowerCase();
        if (!reg || E.isPersonalMailDomain(domain)) return null;
        const hf = String(rec.auth.headerFrom || '').toLowerCase();
        if (hf && (E.registrableDomain(hf) || hf) !== reg) return null;
        const signs = (rec.signals || []).filter(x => x && (x.weight || 0) > 0);
        const BRAND_RE = /^The sender's name says “[^”]*”, but \S+ isn't (.+)'s address\.$/;
        const brandSign = signs.find(x => x.kind === 'brand-name-other' || BRAND_RE.test(String(x.text || '')));
        if (!brandSign || signs.some(x => x !== brandSign && !['outside-org', 'first-time'].includes(x.kind))) return null;
        const brand = brandSign.brand || (BRAND_RE.exec(String(brandSign.text || '')) || [])[1];
        return brand ? { brand, domain: reg, key: `${String(brand).toLowerCase()}|${reg}` } : null;
    }
    // (0.6.82) A sender on Trusted senders the 30-day check suspended (src/allowwatch.js) is checked like any other: its
    // decision says so, with where to answer it (before, nothing on the email said why Trusted didn't apply).
    withTrustNote(decision, result) {
        if (!decision || !decision.why || !result || !result.allowSuspended) return decision;
        return Object.assign({}, decision, { why: `${decision.why}; the sender is on Trusted senders, but the 30-day check suspended ${result.allowSuspended} (its registration or reputation changed: Settings → Sender lists, Needs review), so it was checked like any other` });
    }
    // (0.6.81) Why a false alarm with a brand's name on it wasn't added to Brand senders: { brand, domain, why } (in plain
    // words), or null (no brand's name among its signs, or it was added). For Settings → Sender lists → Brand senders.
    brandSenderWhyNot(rec) {
        if (!rec || !rec.sender) return null;
        const signs = (rec.signals || []).filter(x => x && (x.weight || 0) > 0);
        const BRAND_RE = /^The sender's name says “[^”]*”, but \S+ isn't (.+)'s address\.$/;
        const NAME_RE = /^The sender's name says “([^”]*)”/;
        const brandSign = signs.find(x => /^brand-name/.test(String(x.kind || '')) || BRAND_RE.test(String(x.text || '')));
        if (!brandSign || this.brandSenderOf(rec)) return null;
        const E = spruce.load();
        const domain = String(rec.sender.address || '').split('@')[1] || '';
        const reg = (E.registrableDomain(domain.toLowerCase()) || domain).toLowerCase();
        const brand = (BRAND_RE.exec(String(brandSign.text || '')) || [])[1] || (NAME_RE.exec(String(brandSign.text || '')) || [])[1] || 'a brand';
        let why;
        if (rec.inside) why = 'it came from inside your organization';
        else if (!rec.auth || rec.auth.dmarc !== 'pass') why = 'Gmail didn\'t confirm the sender (DMARC didn\'t pass)';
        else if (E.isPersonalMailDomain(domain)) why = 'it came from a free-mail address, which anyone can have';
        else if (rec.auth.headerFrom && (E.registrableDomain(String(rec.auth.headerFrom).toLowerCase()) || rec.auth.headerFrom) !== reg) why = 'the address\'s domain isn\'t the one DMARC confirmed';
        else if (brandSign.kind === 'brand-name-likely') why = 'public records say the domain is likely the brand\'s own, so it was only a caution, not "isn\'t the brand\'s address"';
        else {
            const others = signs.filter(x => x !== brandSign && !['outside-org', 'first-time'].includes(x.kind));
            why = others.length ? `it had other signs too (${[...new Set(others.map(x => String(x.text || x.kind || '').replace(/\s+/g, ' ').slice(0, 90)))].slice(0, 3).join('; ')})` : 'its sign wasn\'t the one this list learns from';
        }
        return { brand, domain: reg, why };
    }
    // (0.6.56) Remembered Not phishing answers (src/remember.js), state rememberedSafe: fingerprint → { sender, label, by,
    // at, last, hits, key }. Read at most once a minute; answers older than remember.KEEP_MS are dropped.
    async rememberedMap() {
        if (this._remembered && this.now() - this._remembered.at < 60000) return this._remembered.all;
        const all = (await this.store.getState('rememberedSafe')) || {};
        const now = this.now();
        for (const [k, v] of Object.entries(all)) if (!v || now - (v.at || 0) > remember.KEEP_MS) delete all[k];
        this._remembered = { at: now, all };
        return all;
    }
    // An admin's Not phishing on an email with a fingerprint, from a sender Gmail confirmed: remembered (its sender, the
    // campaign's label and who answered; never the email), and the identical copies waiting for review answered too.
    // { added, answered } or null.
    async rememberAnswer(rec, by) {
        if (!rec || !rec.fingerprint || !rec.verified || rec.sharedProof || rec.inside) return null;
        const all = Object.assign({}, (await this.store.getState('rememberedSafe')) || {});
        const had = all[rec.fingerprint];
        // (0.6.59) was: what the service had taken the email for before the admin marked it safe (shown in the list).
        all[rec.fingerprint] = Object.assign({ sender: String((rec.sender && rec.sender.address) || '').slice(0, 320), label: String(rec.subject || String(rec.campaignLabel || '').replace(/^[^:]*:\s*/, '') || '').slice(0, 160), was: verdictOf(rec), by, at: this.now(), last: this.now(), hits: 0, key: rec.key }, had ? { last: this.now() } : {});
        const keys = Object.keys(all).sort((x, y) => (all[y].last || 0) - (all[x].last || 0));
        for (const k of keys.slice(remember.MAX_REMEMBERED)) delete all[k];
        await this.store.setState('rememberedSafe', all);
        this._remembered = null;
        if (had) return { added: false, answered: 0 };
        // The identical copies waiting for review (nobody answered them yet), in the last 35 days: an identical email has the
        // same sender domain and subject, so the same campaign (one indexed query, not every record).
        const list = rec.campaign ? await this.store.listCampaignRecords(rec.campaign, this.now() - 35 * DAY) : [];
        // (0.6.108) Only copies a remembered answer would cover on arrival (autoAnswerOf): Gmail confirmed the sender, not from
        // inside, no strong evidence, no dangerous link. Before, a forged copy (DMARC failing) with the same fingerprint, or
        // one with strong evidence, was marked safe and moved back from Spam.
        const covered = (r) => !!r.verified && !r.sharedProof && !r.inside && r.evidence !== 'strong' && !(r.links || []).some(l => l && l.severity === 'danger');
        const waits = (r) => r && r.key !== rec.key && r.fingerprint === rec.fingerprint && !r.markedBy && ['move', 'would-move', 'flag'].includes(r.action) && covered(r);
        let answered = 0;
        await pool(list.filter(waits).slice(0, 2000), 10, async (r) => {
            const m = await this.mark(r.key, true, by, { quiet: true, noRemember: true }).catch(() => null);
            if (m && m.record) answered++;
        });
        if (!had) await this.store.addEvent({ kind: 'mark', text: `${by} marked an email from ${all[rec.fingerprint].sender} safe (it was ${all[rec.fingerprint].was}): identical copies to anyone are answered the same way for 90 days (Settings → Sender lists → Remembered answers)${answered ? `; ${answered} waiting cop${answered === 1 ? 'y' : 'ies'} answered now` : ''}.` });
        return { added: !had, answered };
    }
    async forgetAnswer(fp, by, { quiet = false } = {}) {
        if (String(fp || '').startsWith('near:')) return this.forgetNear(fp, by, { quiet });
        const all = Object.assign({}, (await this.store.getState('rememberedSafe')) || {});
        const e = all[fp];
        if (!e) return { error: 'That answer isn\'t remembered.', status: 404 };
        delete all[fp];
        await this.store.setState('rememberedSafe', all);
        this._remembered = null;
        // (0.6.159) The same answer's near-copy answer (one row in the list) goes with it.
        if (e.key) await this.forgetNearOf(e.key).catch(() => {});
        if (!quiet) await this.store.addEvent({ kind: 'settings', text: `${by} removed a remembered Marked safe answer (an email from ${e.sender}, marked safe by ${e.by}): its later copies are judged as usual again.` });
        return { ok: true, list: await this.rememberedList() };
    }
    // Settings → Sender lists → Remembered answers, most recently seen first (the fingerprint's first 12 digits as its id).
    async rememberedList() {
        const all = await this.rememberedMap();
        // (0.6.159) And the near-copy answers (kind 'near', with their answer: safe, phishing or spam). A Mark safe kept both ways
        // (identical and near copies) is one row, under the identical answer's id: Remove takes both.
        const near = [...(await this.nearMap()).byOrg.values()].flat();
        const nearByKey = new Map(near.filter(v => v.key).map(v => [v.key, v]));
        const rows = Object.entries(all).map(([fp, v]) => {
            const nv = v.key ? nearByKey.get(v.key) : null;
            if (nv) nearByKey.delete(v.key);
            return { id: fp, kind: nv ? 'near' : 'identical', answer: 'safe', ...(nv ? { org: nv.org } : {}), sender: v.sender, label: v.label, was: v.was || null, by: v.by, at: v.at,
                last: Math.max(v.last || 0, (nv && nv.last) || 0), hits: (v.hits || 0) + ((nv && nv.hits) || 0), until: (v.at || 0) + remember.KEEP_MS };
        });
        const alone = near.filter(v => !v.key || nearByKey.get(v.key) === v).map(v => ({ id: v.id, kind: 'near', answer: v.a, org: v.org, sender: v.sender, label: v.label, was: v.was || null, by: v.by, at: v.at, last: v.last, hits: v.hits || 0, until: (v.at || 0) + remember.KEEP_MS }));
        return [...rows, ...alone].sort((a, b) => (b.last || 0) - (a.last || 0));
    }
    // Whether an email the checks would record is answered already: an identical email an admin answered Not phishing
    // (Gmail confirmed the sender; not for spam), or a campaign an admin dismissed as a false alarm. Never when something
    // outside the email says otherwise (strong evidence: a link on a phishing list, a sender on a list or blocked, Gmail's
    // DMARC check failing…) or a link is dangerous. { kind, by } or null.
    // (0.6.92) The answer an admin already gave this email, for a copy a re-check finds that nobody recorded on arrival (or
    // that was recorded clean or suspicious before the answer): the same email (its fingerprint, remember.js) answered on
    // another copy of its campaign, or the campaign confirmed as phishing. { safe: true, by } | { safe: false, spam, by } |
    // null. A re-check never puts an answered email back in Review. Campaigns' answered copies are read at most once a
    // minute per campaign.
    forgetAnsweredCopies(campaignKey) { if (this._answeredCopies && campaignKey) this._answeredCopies.delete(campaignKey); }
    // (0.6.111) sender, receivedAt: this copy's, for the copies whose fingerprint differs (below).
    async earlierAnswerOf(fingerprint, campaignKey, { result = null, verified = false, sender = '', receivedAt = 0 } = {}) {
        if (!campaignKey) return null;
        const cs = await this.store.getCampaign(campaignKey).catch(() => null);
        if (cs && cs.decision === 'confirmed') return { safe: false, spam: false, by: cs.decidedBy || 'an admin' };
        // (0.6.105) A dismissal answers a re-checked copy only when it covers it (releasedCovers); without the copy's result
        // (callers before 0.6.105), as before.
        if (cs && cs.decision === 'released' && (!result || this.releasedCovers(cs, result, verified))) return { safe: true, by: cs.decidedBy || 'an admin' };
        if (!fingerprint) return null;
        this._answeredCopies = this._answeredCopies || new Map();
        let c = this._answeredCopies.get(campaignKey);
        if (!c || this.now() - c.at > 60000) {
            const recs = await this.store.listCampaignRecords(campaignKey, this.now() - 35 * DAY).catch(() => []);
            c = { at: this.now(), list: recs.filter(r => r.markedBy && !r.unclear && r.falseAlarm != null).map(r => ({ fp: r.fingerprint || '', safe: r.falseAlarm === true, spam: !!r.spam, by: r.markedBy, at: (r.undo && r.undo.at) || 0,
                sender: String((r.sender && r.sender.address) || '').toLowerCase(), receivedAt: Number(r.receivedAt) || Number(r.processedAt) || 0 })) };
            if (this._answeredCopies.size > 500) this._answeredCopies.clear();
            this._answeredCopies.set(campaignKey, c);
        }
        const hit = c.list.filter(x => x.fp && x.fp === fingerprint).sort((a, b) => b.at - a.at)[0];
        // (0.6.108) A Not phishing answer on another copy counts only as a remembered answer does: Gmail confirmed this copy's
        // sender, and nothing outside the email or a dangerous link says otherwise. A Phishing answer counts as before.
        if (hit && hit.safe && (!verified || (result && (result.strong || result.sharedProof || (result.links || []).some(l => l && l.severity === 'danger'))))) return null;
        if (hit) return { safe: hit.safe, spam: hit.spam, by: hit.by };
        // (0.6.111) A copy whose fingerprint differs (a greeting, a code or an amount written for each reader): an admin answered
        // Phishing or Spam in Review, and a re-check that found another copy put it back in Review, unanswered. Now it gets that
        // answer when the answered copies of its campaign (the same sender domain and subject) came from this very address
        // within 3 days of it, all with the same answer, and none of the campaign's copies was marked safe. Never a Mark safe
        // answer this way: that one needs the email itself (above).
        const from = String(sender || '').toLowerCase();
        if (!from || !receivedAt) return null;
        if (c.list.some(x => x.safe)) return null;
        const near = c.list.filter(x => x.sender === from && x.receivedAt && Math.abs(x.receivedAt - receivedAt) <= 3 * DAY);
        if (!near.length || new Set(near.map(x => (x.spam ? 'spam' : 'phishing'))).size !== 1) return null;
        const last = near.sort((a, b) => b.at - a.at)[0];
        return { safe: false, spam: last.spam, by: last.by, sameSender: true };
    }
    // (0.6.105) Whether an admin's dismissal of a campaign covers this copy. The campaign's key is only its From domain and
    // subject, which any sender can write, so a dismissal counts for a copy only when Gmail confirmed its sender (DMARC)
    // and every link of it goes to a domain one of the dismissed copies linked to (kept with the decision); a campaign
    // dismissed before 0.6.105 (no domains kept) needs the confirmed sender only. Never against strong evidence.
    releasedCovers(cs, result, verified) {
        if (!cs || cs.decision !== 'released' || !verified || (result && (result.strong || result.sharedProof))) return false;
        // (0.6.108) Never on a link list that isn't whole (analyze.js linkDomainsComplete): 300 dummy anchors left the new
        // phishing link out of it, and an empty list was covered.
        if (result && result.linkDomainsComplete === false) return false;
        // (0.6.108) A DMARC pass proves the domain, not the person: at a personal mail provider (gmail.com…) every account
        // passes, so a dismissal covers only the very addresses the dismissed copies came from; a platform's notification
        // (a share, an invitation) comes from the platform for anyone, so a dismissal never covers a later one.
        if (result && result.platformNote) return false;
        const E0 = require('./engine/spruce').load();
        const sender = String((result && result.senderAddress) || '').toLowerCase();
        if (sender && E0.isPersonalMailDomain(sender.split('@').pop()) && !(Array.isArray(cs.senderAddresses) && cs.senderAddresses.includes(sender))) return false;
        if (!Array.isArray(cs.linkDomains)) return true;
        const E = require('./engine/spruce').load();
        const allowed = new Set(cs.linkDomains);
        // (0.6.106) Every link's domain (result.linkDomains), not only the flagged links' (result.links): a copy with a new,
        // not-yet-flagged phishing link was covered.
        const domains = result && Array.isArray(result.linkDomains) ? result.linkDomains : ((result && result.links) || []).map(l => linkDomainOf(E, l.finalUrl || l.url));
        if (!domains.every(d => !d || allowed.has(d))) return false;
        // (0.6.181) A page on a site where anyone can make one is covered only when the dismissed copies linked that very page
        // (a dismissal from before 0.6.181 knows none of them).
        const pages = result && Array.isArray(result.linkPages) ? result.linkPages : [];
        const knownPages = new Set(Array.isArray(cs.linkPages) ? cs.linkPages : []);
        return pages.every(p => knownPages.has(p));
    }
    // (0.6.159) Then a near-copy answer (nearAnswerOf): { kind: 'near', answer, by, alike, … }.
    async autoAnswerOf(result, verified, decision, campaignKey) {
        if (!result) return null;
        if (result.sharedProof) verified = false;   // (0.6.171) analyze.js sharedProof
        if (result.strong || decision.trigger === 'spam' || (result.links || []).some(l => l.severity === 'danger')) return this.nearAnswerOf(result, verified, decision).catch((e) => { this.log.error('near-copy answer:', e); return null; });
        if (verified && result.fingerprint) {
            const e = (await this.rememberedMap())[result.fingerprint];
            if (e) {
                // Seen again: counted (written at most every 10 minutes per answer, so a campaign's copies cost few writes).
                this._rememberHits = this._rememberHits || new Map();
                const pend = (this._rememberHits.get(result.fingerprint) || { n: 0, at: 0 });
                pend.n++;
                if (this.now() - pend.at > 10 * 60 * 1000) {
                    const all = Object.assign({}, (await this.store.getState('rememberedSafe')) || {});
                    if (all[result.fingerprint]) { all[result.fingerprint] = Object.assign({}, all[result.fingerprint], { hits: (all[result.fingerprint].hits || 0) + pend.n, last: this.now() }); await this.store.setState('rememberedSafe', all); this._remembered = null; }
                    pend.n = 0; pend.at = this.now();
                }
                this._rememberHits.set(result.fingerprint, pend);
                return { kind: 'remembered', by: e.by };
            }
        }
        const cs = await this.store.getCampaign(campaignKey);
        if (this.releasedCovers(cs, result, verified)) return { kind: 'campaign', by: cs.decidedBy || 'an admin' };
        return this.nearAnswerOf(result, verified, decision).catch((e) => { this.log.error('near-copy answer:', e); return null; });
    }

    // --- (0.6.159) Near-copy answers (src/near-copy.js) ------------------------------------------------------------------
    // State nearCopies: "fingerprint:organization" → { org, h, x, sg, ai, a, by, at, last, hits, key, sender, label, was }, each
    // an admin's answer (a: safe, phishing or spam) on an email from that sender organization Gmail confirmed: its near-copy
    // fingerprint (h, x: no text), the sign kinds it had (sg, the service's own words) and the AI's score (ai). At most
    // NEAR_PER_ORG per organization and NEAR_MAX in all, the least recently seen dropped first; each lasts remember.KEEP_MS (90
    // days). Read at most once a minute and indexed by organization in memory: a lookup compares one organization's answers
    // (a few dozen 128-bit comparisons).
    nearSetting() { const v = this.cfg.nearCopyAnswers; return v === 'off' || v === 'not-safe' ? v : 'all'; }
    // The state's changes one at a time in this instance (a bulk answer marks many emails at once: none lost to another's write).
    nearWrite(fn) {
        const run = (this._nearLock || Promise.resolve()).then(async () => {
            const all = Object.assign({}, (await this.store.getState('nearCopies')) || {});
            const out = await fn(all);
            if (out !== false) { await this.store.setState('nearCopies', all); this._near = null; }
            return out;
        });
        this._nearLock = run.catch(() => {});
        return run;
    }
    async nearMap() {
        if (this._near && this.now() - this._near.at < 60000) return this._near;
        const all = Object.assign({}, (await this.store.getState('nearCopies')) || {});
        const now = this.now(), byOrg = new Map();
        for (const [k, e] of Object.entries(all)) {
            if (!e || !e.org || now - (e.at || 0) > remember.KEEP_MS) { delete all[k]; continue; }
            const l = byOrg.get(e.org) || [];
            l.push(Object.assign({ id: `near:${k}` }, e));
            byOrg.set(e.org, l);
        }
        this._near = { at: now, all, byOrg };
        return this._near;
    }
    // Whether an email may be answered by, or give, a near-copy answer at all: Gmail confirmed the sender, from outside, not a
    // platform's notification (a share: DMARC confirms the platform, not the person), with a fingerprint.
    nearEligible(r, verified) {
        return !!(r && verified && !r.sharedProof && r.nearPrint && r.nearPrint.h && !r.inside && !r.classroomInside && !r.shareInside && !r.platformNote && !r.ownAddressUnverified);
    }
    // Why a Mark safe kept as `e` may not cover this email (its result or record), or null when it may: never against strong
    // evidence, a dangerous link, a spam trigger, a link list that isn't whole, adult content, a sign the answered email didn't
    // have or one that never carries over (a look-alike, a list, a request for bank details…), a link, reply address or
    // attachment kind the answered email didn't have, or an AI score much higher than the answered email's.
    nearSafeBlock(e, r, { trigger = null } = {}) {
        if (r.strong || r.evidence === 'strong') return 'strong evidence';
        if (trigger === 'spam') return 'a spam answer';
        if ((r.links || []).some(l => l && l.severity === 'danger')) return 'a dangerous link';
        if (r.linkDomainsComplete === false) return 'too many links to compare';
        if (r.adult) return 'adult content';
        const kinds = nearCopy.signKindsOf(r.signals);
        if (kinds.some(k => nearCopy.NEVER_SAFE_SIGNS.test(k))) return 'a sign a Mark safe never carries over';
        const had = new Set(e.sg || []);
        if (kinds.some(k => !had.has(k))) return 'a sign the answered email didn\'t have';
        const x = new Set(e.x || []);
        if ((r.nearPrint.x || []).some(k => !x.has(k))) return 'a link, reply address or attachment the answered email didn\'t have';
        const p = r.ai && typeof r.ai.probability === 'number' ? r.ai.probability : null;
        if (p !== null && p > (typeof e.ai === 'number' ? e.ai : 0) + 0.15) return 'the AI finds it much more like phishing';
        return null;
    }
    // The near-copy answer for an email the checks would record (result: analyze's, with nearPrint and senderAddress), or null:
    // the closest kept answer of its sender organization at NEAR_MIN_BITS or more (a Mark safe only when nearSafeBlock allows it).
    async nearAnswerOf(result, verified, decision) {
        const mode = this.nearSetting();
        if (mode === 'off' || !this.nearEligible(result, verified)) return null;
        const org = nearCopy.senderOrgOf(result.senderAddress, spruce.load());
        const list = org ? (await this.nearMap()).byOrg.get(org) : null;
        if (!list || !list.length) return null;
        const hits = list.map(e => ({ e, bits: nearCopy.agreeingBits(e.h, result.nearPrint.h) })).filter(x => x.bits >= nearCopy.NEAR_MIN_BITS)
            .sort((a, b) => b.bits - a.bits || (b.e.at || 0) - (a.e.at || 0));
        for (const { e, bits } of hits) {
            if (e.a === 'safe' && (mode !== 'all' || this.nearSafeBlock(e, result, { trigger: decision && decision.trigger }))) continue;
            this.nearHit(e.id);
            return { kind: 'near', answer: e.a, by: e.by, alike: nearCopy.alikePercent(bits), answeredAt: e.at, key: e.key, id: e.id };
        }
        return null;
    }
    // Seen again: counted (written at most every 10 minutes per answer, as remembered answers' copies).
    nearHit(id) {
        this._nearHits = this._nearHits || new Map();
        const pend = this._nearHits.get(id) || { n: 0, at: 0 };
        pend.n++;
        this._nearHits.set(id, pend);
        if (this.now() - pend.at <= 10 * 60 * 1000) return;
        const n = pend.n; pend.n = 0; pend.at = this.now();
        const k = id.slice('near:'.length);
        this.nearWrite((all) => {
            if (!all[k]) return false;
            all[k] = Object.assign({}, all[k], { hits: (all[k].hits || 0) + n, last: this.now() });
            return true;
        }).catch((err) => this.log.error('near-copy answer count:', err));
    }
    // An admin's answer (safe, phishing or spam) on a recorded email: kept for its near copies (when the setting allows it),
    // replacing the organization's kept answers that are near copies of it (the newest answer counts), and the near copies
    // of its campaign still waiting in Review answered now. { id, answered } or null.
    async rememberNear(rec, by, answer) {
        const mode = this.nearSetting();
        if (mode === 'off' || (answer === 'safe' && mode !== 'all') || !this.nearEligible(rec, !!rec.verified)) return null;
        const E = spruce.load();
        const org = nearCopy.senderOrgOf(rec.sender && rec.sender.address, E);
        if (!org) return null;
        const now = this.now(), h = rec.nearPrint.h, k = `${h}:${org}`;
        const entry = { org, h, x: (rec.nearPrint.x || []).slice(0, 24), sg: nearCopy.signKindsOf(rec.signals), ai: rec.ai && typeof rec.ai.probability === 'number' ? rec.ai.probability : null,
            a: answer, by, at: now, last: now, hits: 0, key: rec.key, sender: String((rec.sender && rec.sender.address) || '').slice(0, 320),
            label: String(rec.subject || String(rec.campaignLabel || '').replace(/^[^:]*:\s*/, '') || '').slice(0, 160), was: verdictOf(rec) };
        await this.nearWrite((all) => {
            for (const [kk, e] of Object.entries(all)) {
                if (!e || now - (e.at || 0) > remember.KEEP_MS) delete all[kk];
                else if (e.org === org && nearCopy.agreeingBits(e.h, h) >= nearCopy.NEAR_MIN_BITS) delete all[kk];   // superseded
            }
            all[k] = entry;
            // At most NEAR_PER_ORG for the organization and NEAR_MAX in all: the least recently seen dropped first.
            const recent = (l) => l.sort((x, y) => (all[y].last || 0) - (all[x].last || 0));
            for (const kk of recent(Object.keys(all).filter(x => all[x].org === org)).slice(nearCopy.NEAR_PER_ORG)) delete all[kk];
            for (const kk of recent(Object.keys(all)).slice(nearCopy.NEAR_MAX)) delete all[kk];
            all[k] = entry;
        });
        const id = `near:${k}`;
        // The near copies of its campaign (the same sender domain and subject once numbers are taken out) waiting in Review:
        // answered now, as a near-copy answer would answer them on arrival.
        let answered = 0;
        const recs = rec.campaign ? await this.store.listCampaignRecords(rec.campaign, now - 35 * DAY).catch(() => []) : [];
        const waits = (r) => r && r.key !== rec.key && !r.markedBy && !r.userReported && !r.unclear && !r.userPlaced && r.falseAlarm == null && ['move', 'would-move', 'flag'].includes(r.action) && r.trigger !== 'admin'
            && this.nearEligible(r, !!r.verified) && nearCopy.senderOrgOf(r.sender && r.sender.address, E) === org && nearCopy.agreeingBits(r.nearPrint.h, h) >= nearCopy.NEAR_MIN_BITS
            && (answer !== 'safe' || !this.nearSafeBlock(entry, r, { trigger: r.trigger }));
        await pool(recs.filter(waits).slice(0, 2000), 10, async (r) => {
            const m = await (answer === 'safe' ? this.mark(r.key, true, by, { quiet: true, noRemember: true }) : this.mark(r.key, false, by, { move: true, quiet: true, spam: answer === 'spam', noRemember: true })).catch(() => null);
            if (m && m.record) {
                answered++;
                await this.store.updateRecord(r.key, { autoAnswered: { kind: 'near', at: this.now(), answer, alike: nearCopy.alikePercent(nearCopy.agreeingBits(r.nearPrint.h, h)), answeredAt: now, answeredKey: rec.key, id } }).catch(() => {});
            }
        });
        await this.store.addEvent({ kind: 'mark', text: `${by} answered an email from ${entry.sender} ${ANSWER_WORDS[answer]}: its near copies from ${org} (the same email with other numbers, dates or names, Gmail confirming the sender) are answered the same way for 90 days (Settings → Sender lists → Remembered answers)${answered ? `; ${answered} waiting near cop${answered === 1 ? 'y' : 'ies'} answered now` : ''}.` });
        return { id, answered };
    }
    // The near-copy answers an admin's answer on one email (its record's key) gave.
    async forgetNearOf(recKey) {
        let n = 0;
        await this.nearWrite((all) => {
            const ks = Object.keys(all).filter(k => all[k] && all[k].key === recKey);
            for (const k of ks) delete all[k];
            n = ks.length;
            return n > 0;
        });
        return n;
    }
    async forgetNear(id, by, { quiet = false } = {}) {
        const k = String(id || '').replace(/^near:/, '');
        let e = null;
        if (String(id || '').startsWith('near:')) await this.nearWrite((all) => { e = all[k] || null; if (!e) return false; delete all[k]; return true; });
        if (!e) return { error: 'That answer isn\'t remembered.', status: 404 };
        // The same answer's identical-copy answer (one row in the list) goes with it.
        if (e.key) {
            const rs = Object.assign({}, (await this.store.getState('rememberedSafe')) || {});
            const fps = Object.keys(rs).filter(f => rs[f] && rs[f].key === e.key);
            if (fps.length) { for (const f of fps) delete rs[f]; await this.store.setState('rememberedSafe', rs); this._remembered = null; }
        }
        if (!quiet) await this.store.addEvent({ kind: 'settings', text: `${by} removed a remembered near-copy answer (an email from ${e.sender}, answered ${ANSWER_WORDS[e.a] || e.a} by ${e.by}): its near copies are judged as usual again.` });
        return { ok: true, list: await this.rememberedList() };
    }
    async learnBrandSender(rec, by) {
        const b = this.brandSenderOf(rec);
        if (!b) return null;
        const all = Object.assign({}, (await this.store.getState('brandSenders')) || {});
        const had = all[b.key];
        all[b.key] = Object.assign({ brand: b.brand, domain: b.domain, by, at: this.now(), count: 0 }, had, { last: this.now(), count: ((had && had.count) || 0) + 1 });
        const keys = Object.keys(all).sort((x, y) => (all[y].last || 0) - (all[x].last || 0));
        for (const k of keys.slice(BRAND_SENDERS_MAX)) delete all[k];
        await this.store.setState('brandSenders', all);
        this._brandSenders = null;
        b.added = !had;
        if (!had) await this.store.addEvent({ kind: 'brand-sender', text: `${by} marked an email from ${rec.sender.address} a false alarm: ${b.domain} is now a confirmed sender for ${b.brand}. Its verified mail under ${b.brand}'s name isn't counted as an imitation (Settings → Sender lists → Brand senders your reviewers confirmed).` });
        return b;
    }
    async brandSenderSet() {
        if (this._brandSenders && this.now() - this._brandSenders.at < 60000) return this._brandSenders.set;
        const sus = await this.allowSuspendedSet();   // (0.6.30) a suspended domain isn't a confirmed sender until reviewed
        const set = new Set(Object.keys((await this.store.getState('brandSenders')) || {}).filter(k => !sus.has(k.split('|')[1])));
        this._brandSenders = { at: this.now(), set };
        return set;
    }
    // (0.6.87) The companies that mail you (src/correspondents.js): the standing keys (one-way hashes) of sender domains with
    // at least CORRESPONDENT_MIN clean emails or an admin's Mark safe, and no Phishing answer since. Read at most every
    // CORRESPONDENTS_MS per instance (one read per company); the look-alike answers per domain are kept with them.
    async correspondentKeys() {
        const c = this._correspondents;
        if (c && this.now() - c.at < CORRESPONDENTS_MS) return c.set;
        if (!this.store.listStandingKeys) return new Set();
        if (this._correspondentsP) return this._correspondentsP;
        this._correspondentsP = (async () => {
            try {
                const set = new Set(await this.store.listStandingKeys({ minCount: CORRESPONDENT_MIN }));
                this._correspondents = { at: this.now(), set };
                this.correspondentCache = new Map();
                return set;
            } catch (e) { this.log.error('the companies that mail you (sender standing):', e); return (c && c.set) || new Set(); }
            finally { this._correspondentsP = null; }
        })();
        return this._correspondentsP;
    }
    async brandSenderList() {
        const all = (await this.store.getState('brandSenders')) || {};
        return Object.entries(all).map(([key, v]) => ({ key, brand: v.brand, domain: v.domain, by: v.by, at: v.at, last: v.last, count: v.count || 1 }))
            .sort((a, b) => (b.last || 0) - (a.last || 0));
    }
    async removeBrandSender(key, by) {
        const all = Object.assign({}, (await this.store.getState('brandSenders')) || {});
        const e = all[String(key || '').toLowerCase()];
        if (!e) return { error: 'That brand sender isn\'t on the list.', status: 404 };
        delete all[String(key).toLowerCase()];
        await this.store.setState('brandSenders', all);
        this._brandSenders = null;
        await this.store.addEvent({ kind: 'settings', text: `${by} removed ${e.domain} as a confirmed sender for ${e.brand}: its mail under ${e.brand}'s name is judged as before.` });
        return { ok: true, list: await this.brandSenderList() };
    }
    // (0.6.235) A staff account that may be taken over. Mail from inside is never moved on these signs (lures.js weighs them 0
    // from inside, and the request with an unknown link 1), so the admins are told instead: an alert (emailed, Activity),
    // once a day per sender, when an inside email carries a "paste this command" lure, a device-code sign-in or an
    // app-consent link (at its first mailbox), or asks for a password, a code or bank details with a link to an unknown
    // outside site and has reached TAKEOVER_SPREAD of your mailboxes that day. Counted in state 'insideWatch' (the day, and
    // per sender a one-way hash and up to TAKEOVER_BOXES mailbox hashes): no address or text is kept there.
    async watchInsideAccount(user, facts, result, { relay = false, now = this.now() } = {}) {
        if (!result || !result.inside || relay) return null;
        const Lu = require('./engine/lures');
        const hits = (result.signals || []).filter(x => x && Lu.TAKEOVER_KINDS.has(x.kind));
        if (!hits.length) return null;
        const sender = String((facts && facts.senderAddress) || '').toLowerCase();
        if (!sender || sender === String(user || '').toLowerCase()) return null;
        const day = dayOf(now);
        const st = await this.store.getState('insideWatch').catch(() => null);
        const cur = st && st.day === day && st.senders ? st : { day, senders: {} };
        const key = senderHash(sender), box = senderHash(`spruce-box|${user}`);
        const e = cur.senders[key] || { boxes: [], kinds: [] };
        if (!e.boxes.includes(box) && e.boxes.length < TAKEOVER_BOXES) e.boxes.push(box);
        for (const h of hits) if (!e.kinds.includes(h.kind)) e.kinds.push(h.kind);
        const strong = e.kinds.some(k => k !== 'inside-request-outside-link');
        const due = !e.alerted && (strong || e.boxes.length >= TAKEOVER_SPREAD);
        if (due) e.alerted = true;
        cur.senders[key] = e;
        const keys = Object.keys(cur.senders);
        if (keys.length > TAKEOVER_SENDERS) for (const k of keys.slice(0, keys.length - TAKEOVER_SENDERS)) delete cur.senders[k];
        await this.store.setState('insideWatch', cur);
        if (!due) return null;
        const what = { 'paste-command': 'tells colleagues to paste a command into the Run box or a command line (the "paste this command" lure)', 'device-code': 'sends colleagues to a device sign-in page with a code to enter (the device-code sign-in lure)',
            'app-consent': 'links colleagues to a page approving an app\'s access to their mail or files', 'inside-request-outside-link': 'asks colleagues for a password, a code or bank details with a link to an unknown outside site' };
        const n = e.boxes.length;
        const text = `${sender}, one of your own accounts, sent mail that ${e.kinds.map(k => what[k] || k).slice(0, 2).join(', and ')}; it has reached ${n} of your mailbox${n === 1 ? '' : 'es'} today. A taken-over staff account phishes colleagues this way. Nothing was moved (mail from inside isn't moved for this). Ask the person by phone or in person, not by email. If it wasn't them: in Google Admin reset the password, sign the account out of all sessions, remove app access they didn't grant, check its mail forwarding and filters, then delete the email from the mailboxes that got it (docs/ALERTS.md, "A staff account may be taken over").`;
        await this.alert('account-takeover', text, { user: sender });
        return text;
    }
    async alert(kind, text, extra = {}) {
        await this.store.addEvent(Object.assign({ kind, text, alert: true }, extra));
        if (this.log.warn) this.log.warn(JSON.stringify({ severity: 'WARNING', spruceAlert: kind, message: text }));
    }
    // Alerts are the problems the admins are emailed about (0.5.28): a list that missed its download, a
    // service or the AI model that stopped working, the brake, a campaign paused… An admin's own action (a
    // policy change, an update started, a Safe Browsing key) isn't one: it is recorded in Activity → What
    // admins did, and not emailed.
    async adminNotice(kind, text, extra = {}) { await this.store.addEvent(Object.assign({ kind, text, admin: true }, extra)); }
    // A "RE:" email's conversation size in this mailbox (0.5.33: a fake reply chain), only for one that names
    // an earlier email (one that names none needs no look); null when unknown.
    async threadSizeOf(user, threadId, facts) {
        const info = await this.threadInfoOf(user, threadId, facts);
        return info ? info.size : null;
    }
    // (0.6.85) The same look, and whether the reader wrote one of the conversation's emails (Gmail's SENT label): a real
    // answer to the reader's own email. { size, readerWrote } (readerWrote null when unknown), or null.
    async threadInfoOf(user, threadId, facts) {
        if (!threadId || !looksLikeReply(facts.subject) || !(facts.inReplyTo || (facts.references || []).length)) return null;
        try {
            if (this.gmail.threadInfo) return await this.gmail.threadInfo(user, threadId);
            return this.gmail.threadSize ? { size: await this.gmail.threadSize(user, threadId), readerWrote: null } : null;
        } catch (e) { return null; }
    }
    // (0.6.85) The facts known before the checks, for the AI's next input format (src/context-facts.js).
    arrivalFacts(msg, facts, threadInfo, recipients) {
        try { return CF.arrivalFacts({ labelIds: msg.labelIds || [], facts, threadInfo, recipients }); } catch (e) { return null; }
    }
    // Gmail refusing the service (0.5.29): domain-wide delegation removed or its scopes changed, the service
    // account's token refused. Every email then goes unchecked, while Gmail's notifications keep coming (so
    // the "quiet" alert never fires): the admins are told at once, then once a day while it lasts.
    static isGmailAccessError(e) {
        const m = String((e && e.message) || e || '');
        return /^token for .*: HTTP 4\d\d/.test(m) || /unauthorized_client|invalid_grant|Delegation denied|domain-wide delegation/i.test(m)
            || (e && (e.status === 401 || (e.status === 403 && !/rateLimitExceeded|userRateLimitExceeded/i.test(m))));
    }
    async gmailTrouble(e, user) {
        if (!Service.isGmailAccessError(e)) return false;
        return this.alertDaily('gmail-access', `Gmail refused the service for ${user} (${String((e && e.message) || e).slice(0, 200)}): new mail there isn't checked. Usually the domain-wide delegation was removed or its scopes changed: Admin console → Security → Access and data control → API controls → Manage Domain Wide Delegation (docs/INSTALL.md, step 3). bash deploy/doctor.sh checks the rest. More: docs/ALERTS.md, "Gmail refused the service".`).catch(() => false);
    }
    // An alert at most once a day (per kind and UTC day, whichever instance sees it first): for a problem that
    // lasts (a lookup service down, the AI model not loading). key: once a day per key instead (a mailbox).
    async alertDaily(kind, text, extra = {}, { key = kind } = {}) {
        if (!(await this.store.setStateIfUnset(`alert-${key}-${new Date(this.now()).toISOString().slice(0, 10)}`, { at: this.now() }))) return false;
        await this.alert(kind, text, extra);
        return true;
    }
    // Missed changes (0.5.31). One now and then is normal: Gmail keeps a mailbox's history for about a week,
    // and the service catches up on the Inbox by itself. Many are a sign something is wrong, and an alert
    // (once a day): across the organization, GAPS_DAY or more within 24 hours (notifications weren't processed
    // for days: the worker down or failing, Pub/Sub backing up); one mailbox, GAPS_MAILBOX or more within 7
    // days (its watch, or a bug). Both are settings (GAPS_ALERT_DAY, GAPS_ALERT_MAILBOX).
    async gapCheck(user) {
        const now = this.now();
        const missed = (e) => e.kind === 'gap' && (e.missed === true || /were missed \(history too old\)|fell behind on/.test(String(e.text || '')));
        const week = (await this.store.listEvents(now - 7 * DAY, { limit: 5000 })).filter(missed);
        const day = week.filter(e => e.at >= now - DAY);
        const mine = week.filter(e => e.user === user);
        const perDay = this.cfg.gapsAlertDay || GAPS_DAY, perMailbox = this.cfg.gapsAlertMailbox || GAPS_MAILBOX;
        const out = { day: day.length, mailbox: mine.length, alerted: [] };
        if (day.length >= perDay) {
            const boxes = new Set(day.map(e => e.user)).size;
            if (await this.alertDaily('gaps', `The service fell behind on ${boxes} mailbox${boxes === 1 ? '' : 'es'} in the last 24 hours (${day.length} time${day.length === 1 ? '' : 's'}). `
                + `What happened: Gmail no longer had the list of what changed in ${boxes === 1 ? 'that mailbox' : 'those mailboxes'} since the service last looked (it keeps about a week), so the service started again from now and is checking the mail still in each Inbox from that time. `
                + `What it means for mail: new mail reached those Inboxes before it was checked; mail still in the Inbox is being checked now, but mail already deleted or moved out of the Inbox wasn't. `
                + `Why: once in a while is normal, after an outage. This many usually means Gmail's notifications weren't being processed for days (the worker stopped or kept failing, Pub/Sub backed up), or a bug. `
                + `What to do: 1) Health → Service status: are the worker, the jobs and the notifications all right now? 2) Health → Activity → Errors and gaps: since when? 3) In Cloud Shell: bash deploy/doctor.sh. If you know why (an outage, a long upgrade), nothing more is needed: the service catches up by itself ("Caught up on …" in Activity). `
                + `More: docs/ALERTS.md, "The service fell behind".`)) out.alerted.push('gaps');
        }
        if (mine.length >= perMailbox) {
            if (await this.alertDaily('gaps-mailbox', `The service fell behind on ${user}'s mailbox ${mine.length} times in the last 7 days. `
                + `What happened: each time, Gmail no longer had the list of what changed in that mailbox since the service last looked, so the service started again and checked the mail still in its Inbox. `
                + `What it means for mail: mail that arrived meanwhile reached the Inbox before it was checked; mail deleted or moved out of the Inbox meanwhile wasn't checked. `
                + `Why: once in a while is normal; this often for one mailbox usually means Gmail stops notifying the service about it, a problem with that account, or a bug. Other mailboxes aren't affected unless they have their own alert. `
                + `What to do: 1) Settings → Mailboxes: when did Gmail last notify the service about it? 2) Settings → Mailboxes → Read the directory again now (it renews every watch). 3) Admin console → Users: is the account active, licensed, with Gmail on? If it goes on, it may be a bug: note the mailbox and the times (Health → Activity, search for it). `
                + `More: docs/ALERTS.md, "The service fell behind on one mailbox".`, { user }, { key: `gaps-${senderHash(user)}` })) out.alerted.push('gaps-mailbox');
        }
        return out;
    }

    // (0.6.222) Off, the brake holds nothing new (a brake that tripped before stays listed in Today, for its held emails).
    async brakeOn() { return !this.brakeIsOff() && !!(await this.store.getState('brake')); }
    // The admin resumes a brake (spam: spam's own): the hour's count starts again (a new counter), and with moveHeld the copies
    // that brake held since it came on are moved now (those still in the Inbox).
    async resume(by, { moveHeld = false, spam = false } = {}) {
        const b = BRAKES[spam ? 'spam' : 'all'];
        const brake = await this.store.getState(b.state);
        await this.store.setState(b.resumedAt, this.now());
        await this.store.setState(b.state, null);
        const out = moveHeld && brake ? await this.moveHeld(r => r.held === b.held && r.processedAt >= brake.at, by, spam ? 'resumed moving spam' : 'resumed moving', { sinceMs: brake.at }) : null;
        await this.store.addEvent({ kind: 'resume', text: `${b.what} resumed by ${by}${out ? (out.monitor ? '' : `; ${out.moved} ${b.heldWhat} left in the Inbox while ${spam ? 'its' : 'the'} brake was on were moved to Spam${out.gone ? `, ${out.gone} no longer in the Inbox` : ''}`) : ''}.` });
        return { ok: true, held: out };
    }
    // (0.6.63) Spam's brake: resume(by, { spam: true }).
    resumeSpam(by, opts = {}) { return this.resume(by, Object.assign({}, opts, { spam: true })); }

    // Moves held or recorded copies now, those still in the Inbox (an admin's resume or confirmation;
    // not counted by the brake). Enforce mode only. { moved, gone, failed, left }.
    // records: the candidates when the caller has them (a campaign's), else the last 14 days' (or sinceMs on).
    async moveHeld(match, by, how, { budgetMs = 200000, max = 5000, records = null, sinceMs = null } = {}) {
        if (this.cfg.mode !== 'enforce') return { moved: 0, gone: 0, failed: 0, left: 0, monitor: true };
        const recs = (records || await this.store.listRecords({ sinceMs: sinceMs !== null ? sinceMs : this.now() - 14 * DAY, limit: 100000 }))
            .filter(r => r.state === 'inbox' && r.action !== 'move' && match(r)).slice(0, max);
        const start = Date.now();
        const out = { moved: 0, gone: 0, failed: 0, left: 0 };
        await pool(recs, 10, async (r) => {
            try { out[await this.moveRecord(r, by, how)]++; } catch (e) { out.failed++; this.log.error(`move held ${r.key}:`, e); }
        }, () => Date.now() - start > budgetMs);
        out.left = recs.length - out.moved - out.gone - out.failed;
        return out;
    }
    // One recorded email still in the Inbox, moved to Spam because an admin decided so (the caller checks
    // enforce mode). 'moved', or 'gone' when it isn't in the Inbox any more (deleted, archived, moved by
    // the user), and then it is left where it is.
    async moveRecord(r, by, how, as = null) {
        let labels = null;
        try { labels = await this.gmail.labels(r.user, r.messageId); } catch (e) { if (!(e instanceof GoogleApiError && e.status === 404)) throw e; }
        if (!labels || !labels.includes('INBOX')) return 'gone';
        // (0.6.266) What it is moved as: an admin's answer, or what it came in as.
        const adult = typeof r.adult === 'string' ? r.adult : null;
        const kind = as === 'spam' ? (adult === 'adult' ? 'adult' : 'spam') : as === 'phishing' ? (adult === 'sextortion' ? 'sextortion' : 'phishing') : L.kindOfRecord(Object.assign({}, r, { action: 'move', markedBy: null }));
        await this.gmail.modify(r.user, r.messageId, ['SPAM', ...await this.moveLabels(r.user, kind)], ['INBOX']);
        try { await this.setKindLabel(r, kind); } catch (e) { this.log.error(`${kind} label ${r.user} ${r.messageId}:`, e); }
        const now = this.now();
        await this.store.updateRecord(r.key, { action: 'move', state: 'moved', held: null, braked: false, why: `${r.why}; moved when ${by} ${how}`, heldMovedBy: by, heldMovedAt: now });
        await this.store.incStat(this.dayOf(now), 'moved');
        return 'moved';
    }

    // --- Campaigns: an admin's decision for every copy -----------------------------------------
    // A campaign's records (of the last 90 days): asked of the store by campaign, not found among the newest.
    async campaignRecords(key) { return this.store.listCampaignRecords(key, this.now() - 90 * DAY); }
    // Confirmed as phishing: every recorded copy still in the Inbox is moved (enforce mode), every copy
    // is marked phishing, later copies are moved without being held, and with search the watched
    // mailboxes are searched for copies the service didn't record (findCopies).
    async confirmCampaign(key, by, { search = false } = {}) {
        const recs = await this.campaignRecords(key);
        if (!recs.length) return { error: 'not found', status: 404 };
        // Within the dashboard's request time (5 minutes): moving first, then searching with what is left.
        const start = Date.now();
        await this.store.setCampaign(key, { decision: 'confirmed', decidedBy: by, decidedAt: this.now(), label: recs[0].campaignLabel });
        const moved = await this.moveHeld(r => r.campaign === key, by, 'confirmed the campaign as phishing', { budgetMs: 150000, records: recs });
        // (0.6.39) Every copy answered phishing: an earlier Spam or Not sure answer on a copy doesn't stay.
        for (const r of recs) if (r.falseAlarm !== false || r.spam || r.unclear) await this.store.updateRecord(r.key, { falseAlarm: false, spam: false, unclear: false, markedBy: by, markedAt: this.now() });
        const found = search ? await this.findCopies(key, by, { budgetMs: Math.max(30000, 240000 - (Date.now() - start)) }) : null;
        await this.store.addEvent({ kind: 'campaign', campaign: key, text: `${by} confirmed "${recs[0].campaignLabel}" as phishing${moved.monitor ? ' (monitor mode: nothing moved)' : `: ${moved.moved} copies moved to Spam`}${found ? `; a search of ${found.searched} mailboxes found ${found.found} more${found.moved ? `, ${found.moved} moved` : ''}` : ''}.` });
        return { moved, found };
    }
    // (0.6.39) Spam, or Not sure, for every copy of a campaign (its records of the last 90 days, as confirm and release
    // use), each as one email is answered. { done, moved, failed, spamSendersAdded }.
    async answerCampaign(key, action, by, { addSender = false, addUnverified = false } = {}) {
        if (!['spam', 'unclear'].includes(action)) return { error: 'Spam or Not sure only.', status: 400 };
        const recs = await this.campaignRecords(key);
        if (!recs.length) return { error: 'not found', status: 404 };
        const out = { done: 0, moved: 0, failed: 0, spamSendersAdded: [] };
        await pool(recs, 10, async (r) => {
            try {
                const m = action === 'spam' ? await this.mark(r.key, false, by, { move: true, quiet: true, spam: true, addSender, addUnverified }) : await this.setAside(r.key, by, { quiet: true });
                if (m && m.record) out.done++; else out.failed++;
                if (m && m.moved === 'moved') out.moved++;
                if (m && m.spamSenderAdded && !out.spamSendersAdded.includes(m.spamSenderAdded)) out.spamSendersAdded.push(m.spamSenderAdded);
            } catch (e) { out.failed++; this.log.error(`campaign answer ${r.key}:`, e); }
        });
        await this.store.addEvent({ kind: 'campaign', campaign: key, text: `${by} answered every copy of "${recs[0].campaignLabel}" ${action === 'spam' ? 'Spam' : 'Not sure'}: ${out.done} copies${out.moved ? `, ${out.moved} moved to the Spam folder` : ''}.` });
        return Object.assign(out, { keys: recs.map(r => r.key) });
    }
    // (0.6.40) Review leaves out the emails of senders already on a Sender list (an admin decided about them): Trusted
    // senders (not while suspended), Spam senders, Brand senders. Only when Gmail confirmed the sender (DMARC), as the lists
    // themselves. A test for records: (r) => the list's name, or null.
    async senderListTest() {
        // (0.6.67) Built at most every 15 seconds (Review and the pending count ask on every page load and every 25 seconds per
        // open dashboard); a change to Spam senders here builds it again at once.
        if (this._senderListTest && this.now() - this._senderListTest.at < 15000) return this._senderListTest.fn;
        const prev = this._senderListTest;
        let fn = await this.buildSenderListTest();
        // (0.6.153) The same lists: the same test (Review's count keeps each email's queue while it stays the same).
        if (prev && prev.fn.sig === fn.sig) fn = prev.fn;
        this._senderListTest = { at: this.now(), fn };
        return fn;
    }
    async buildSenderListTest() {
        const E = spruce.load();
        const spam = (await this.store.getState('spamSenders')) || {};
        const brands = new Set(Object.values((await this.store.getState('brandSenders')) || {}).map(v => v && String(v.domain || '').toLowerCase()).filter(Boolean));
        const suspended = [...(await this.allowSuspendedSet())];
        const promoSpam = await this.promoSpamMap().catch(() => ({}));
        const test = (r) => {
            if (!r || !r.sender) return null;
            // (0.6.129) Mail Gmail couldn't verify: only a Spam senders entry for unverified mail covers it.
            if (!r.auth || r.auth.dmarc !== 'pass') {
                if (r.inside || r.classroomInside || r.platformNote || isPlatformDomain(r.sender.address)) return null;
                const k = this.spamListMatch(spam, String(r.sender.address || '').toLowerCase());
                return k && spamMatchCovers(spam[k], false) ? 'Spam senders' : null;
            }
            const a = String(r.sender.address || '').toLowerCase(), d = a.split('@')[1] || '';
            if (!d || (r.auth.headerFrom && !sameOrgDomain(r.auth.headerFrom, d))) return null;   // (0.6.51) as DMARC compares them
            if (isAllowed(this.cfg, a) && !suspended.some(x => d === x || d.endsWith('.' + x))) return 'Trusted senders';
            if (!r.inside && (() => { const k = this.spamListMatch(spam, a); return k && spamMatchCovers(spam[k], true); })()) return 'Spam senders';
            if (!r.inside && r.promoSpam && promoSpam[r.promoSpam]) return 'Promotional senders sent to Spam';   // (0.6.90)
            if (!r.inside && brands.has(E.registrableDomain(d) || d)) return 'Brand senders';
            return null;
        };
        // (0.6.153) What the test depends on, to tell a rebuilt test that answers the same.
        test.sig = JSON.stringify([spam, [...brands].sort(), suspended, promoSpam, this.cfg.allowAddresses, this.cfg.allowDomains]);
        return test;
    }
    // (0.6.40) Spam from one address is spam wherever it waits: a Spam answer also answers every other email from the same
    // From address still waiting for review (moved or would move by the checks, or suspicious and still in the Inbox; nobody
    // answered it yet), and moves it like the answer did. keys: the emails just answered Spam; records: the recent records
    // (the dashboard's cache), else read. { done, moved, keys } (the keys, for Undo).
    async answerSameSender(keys, by, records = null) {
        const out = { done: 0, moved: 0, keys: [] };
        const answered = new Set(keys), addrs = new Set();
        // (0.6.124) Never a platform's notification address (no-reply@classroom.google.com writes for every teacher and student).
        for (const k of keys) { const r = await this.store.getRecord(k); if (r && r.spam && r.sender && r.sender.address && !r.platformNote && !isPlatformDomain(r.sender.address)) addrs.add(String(r.sender.address).toLowerCase()); }
        if (!addrs.size) return out;
        const list = records || await this.store.listRecords({ sinceMs: this.now() - 35 * DAY, limit: 20000 });
        // (0.6.68) Not a reported one: it waits in Review → Reported for an answer of its own (review-queues.js).
        const waits = (r) => RQ.waitingForAnswer(r) && (((r.action === 'move' || r.action === 'would-move') && r.trigger !== 'admin') || (r.action === 'flag' && r.state === 'inbox'));
        const todo = list.filter(r => r && !answered.has(r.key) && r.sender && addrs.has(String(r.sender.address || '').toLowerCase()) && waits(r)).slice(0, 2000);
        await pool(todo, 10, async (r) => {
            try {
                const fresh = await this.store.getRecord(r.key);
                if (!fresh || !waits(fresh)) return;
                const m = await this.mark(r.key, false, by, { move: true, quiet: true, spam: true });
                if (m && m.record) { out.done++; out.keys.push(r.key); }
                if (m && m.moved === 'moved') out.moved++;
            } catch (e) { this.log.error(`same sender ${r.key}:`, e); }
        });
        if (out.done) await this.store.addEvent({ kind: 'mark', text: `${by}'s Spam answer also answered ${out.done} other email${out.done === 1 ? '' : 's'} from ${[...addrs].slice(0, 3).join(', ')}${addrs.size > 3 ? '…' : ''} waiting for review${out.moved ? ` (${out.moved} moved to the Spam folder)` : ''}.` });
        return out;
    }
    // A false alarm: every moved copy is released, every copy marked a false alarm, and later copies
    // aren't moved.
    async releaseCampaign(key, by) {
        const recs = await this.campaignRecords(key);
        if (!recs.length) return { error: 'not found', status: 404 };
        // (0.6.105) With the domains its copies linked to: the dismissal covers later copies only with those (releasedCovers).
        const E0 = require('./engine/spruce').load();
        // (0.6.106) From every link of each copy (the record's linkDomains); a copy recorded before 0.6.106 has its flagged links only.
        const linkDomains = [...new Set(recs.flatMap(r => (Array.isArray(r.linkDomains) ? r.linkDomains : (r.links || []).map(l => linkDomainOf(E0, l.finalUrl || l.url)))).filter(Boolean))].slice(0, 200);
        // (0.6.108) And the addresses its copies came from (for a personal mail provider's, releasedCovers).
        const senderAddresses = [...new Set(recs.map(r => String((r.sender && r.sender.address) || '').toLowerCase()).filter(Boolean))].slice(0, 200);
        const linkPages = [...new Set(recs.flatMap(r => (Array.isArray(r.linkPages) ? r.linkPages : [])))].slice(0, 200);   // (0.6.181)
        await this.store.setCampaign(key, { decision: 'released', decidedBy: by, decidedAt: this.now(), label: recs[0].campaignLabel, linkDomains, senderAddresses, linkPages });
        // (0.6.39) Each copy answered Not phishing, as one email is (mark): moved back from Spam, its Suspicious label taken
        // off, an earlier phishing/spam/not-sure answer replaced, counted, and a confirmed brand sender learned.
        let released = 0, failed = 0;
        await pool(recs, 10, async (r) => {
            try { const out = await this.mark(r.key, true, by, { quiet: true }); if (out && out.released) released++; if (out && out.error) failed++; }
            catch (e) { failed++; this.log.error(`release ${r.key}:`, e); }
        });
        await this.store.addEvent({ kind: 'campaign', campaign: key, text: `${by} dismissed "${recs[0].campaignLabel}" as a false alarm: ${released} copies moved back to the Inbox${failed ? `, ${failed} couldn't be moved back` : ''}. Later copies aren't moved.` });
        return { released, failed };
    }
    // Copies of a campaign the service didn't record (judged clean when they came, or before the pilot):
    // each watched mailbox's Inbox of the last 7 days is searched for mail from the campaign's senders (5 at most),
    // and a message counts when its sender's domain and subject make the same campaign. Confirmed
    // campaigns' copies are moved (enforce mode); others are recorded as "would move".
    async findCopies(key, by, { budgetMs = 200000 } = {}) {
        const recs = await this.campaignRecords(key);
        const senders = [...new Set(recs.map(r => r.sender && r.sender.address).filter(Boolean))].slice(0, 5);
        const users = (await this.store.listUsers()).filter(u => u.watched).map(u => u.email);
        const out = { searched: 0, of: users.length, found: 0, moved: 0, failed: 0 };
        if (!senders.length) return out;
        const cs = await this.store.getCampaign(key);
        const moving = !!(cs && cs.decision === 'confirmed') && this.cfg.mode === 'enforce';
        const known = new Set(recs.map(r => r.key));
        const q = `in:inbox newer_than:7d from:(${senders.join(' OR ')})`;
        const start = Date.now();
        await pool(users, 20, async (user) => {
            try {
                const { ids } = await this.gmail.search(user, q, { max: 50 });
                out.searched++;
                for (const id of ids) {
                    if (known.has(recordKey(user, id))) continue;
                    const m = await this.gmail.headers(user, id);
                    const address = addressOf(m.from), domain = address.split('@')[1] || '';
                    if (campaignOf(domain, m.subject, user).key !== key || !m.labelIds.includes('INBOX')) continue;
                    out.found++;
                    if (moving) await this.gmail.modify(user, id, ['SPAM', ...await this.moveLabels(user, 'phishing')], ['INBOX']);
                    const now = this.now();
                    await this.store.saveRecord({
                        key: recordKey(user, id), user, messageId: id, threadId: m.threadId || '', readHistoryId: null, rfc822MessageId: messageIdOf(m.messageId),
                        receivedAt: m.internalDate || now, processedAt: now,
                        sender: { name: '', address: address.slice(0, 320), domain }, subject: this.cfg.storeSubjects ? String(m.subject).slice(0, 300) : '',
                        campaign: key, campaignLabel: recs[0].campaignLabel, status: 'flagged', score: null,
                        signals: [{ weight: 0, kind: 'campaign-copy', text: `A copy of a campaign ${by} confirmed as phishing.` }], links: [], checks: null, ai: null, auth: null, attachments: [],
                        action: moving ? 'move' : 'would-move', trigger: 'admin', why: `found by ${by}'s search for copies of the campaign${moving ? '' : this.cfg.mode === 'enforce' ? ' (not moved: the campaign isn\'t confirmed)' : ' (monitor mode: not moved)'}`,
                        braked: false, held: null, mode: this.cfg.mode, evidence: 'admin', confirmedBy: [],
                        state: moving ? 'moved' : 'inbox', releasedBy: null, releasedAt: null, falseAlarm: false, markedBy: by, markedAt: this.now()
                    });
                    await this.store.incStat(this.dayOf(now), moving ? 'moved' : 'wouldMove');
                    if (moving) out.moved++;
                }
            } catch (e) { out.failed++; this.log.error(`find copies ${user}:`, e); }
        }, () => Date.now() - start > budgetMs);
        return out;
    }

    // (0.6.266) The labels a move adds: SPRUCE/Moved and the email's kind label, each only while it is on (Settings → Policy →
    // Gmail labels; all off by default). The label is made in the mailbox the first time it is added.
    async moveLabels(user, kind) {
        const out = [];
        for (const k of ['moved', kind]) { const n = L.labelFor(this.cfg, k); if (n) out.push(await this.gmail.labelId(user, n)); }
        return out;
    }
    // (0.6.266) This mailbox's labels by name (one call), or null when the Gmail client can't list them.
    async mailboxLabels(user) {
        return typeof this.gmail.existingLabels === 'function' ? this.gmail.existingLabels(user) : null;
    }
    // (0.6.266) An email's kind label made what it is now (an admin's answer, a re-check): kind's added while it is on, every other
    // kind label the mailbox has taken off. Only when a kind label is on or the email was given one: otherwise nothing to do.
    async setKindLabel(rec, kind, { save = true } = {}) {
        if (!rec || !rec.user || !rec.messageId) return false;
        const on = L.labelsOn(this.cfg).some(k => L.KIND_LABELS.includes(k));
        if (!on && !rec.gmailLabel && !rec.suspiciousLabel && !rec.adultLabel) return false;
        const names = L.labelNames(this.cfg), want = L.labelFor(this.cfg, kind), have = await this.mailboxLabels(rec.user);
        const add = want ? [await this.gmail.labelId(rec.user, want)] : [], remove = [];
        for (const k of L.KIND_LABELS) {
            const n = names[k];
            if (!n || n === want) continue;
            const id = have ? have.get(n) : await this.gmail.labelId(rec.user, n, { create: false });
            if (id) remove.push(id);
        }
        if (add.length || remove.length) await this.gmail.modify(rec.user, rec.messageId, add, remove);
        if (save && rec.key) await this.store.updateRecord(rec.key, { gmailLabel: want ? kind : null, suspiciousLabel: kind === 'suspicious' && !!want, adultLabel: (kind === 'adult' || kind === 'sextortion') && !!want });
        return true;
    }
    // (0.6.266) Gmail labels turned off (or an admin's "Remove from mailboxes"): each is deleted from every watched mailbox, so
    // it leaves every email that has it (Gmail's labels.delete). Started now, with the first mailboxes; the hourly job does the
    // rest (labelRemovalStep). State: labelRemoval { kinds, by, at, left (mailboxes still to do), done, removed, failed }.
    async startLabelRemoval(kinds, by, { budgetMs = 20 * 1000 } = {}) {
        const list = L.labelList(kinds).filter(k => !L.labelsOn(this.cfg).includes(k));
        if (!list.length) return null;
        const cur = await this.store.getState('labelRemoval');
        const merged = cur && !cur.finishedAt ? L.labelList([...(cur.kinds || []), ...list]) : list;
        const users = (await this.store.listUsers()).filter(u => u.watched).map(u => u.email || u.user || u.id).filter(Boolean);
        await this.store.setState('labelRemoval', { kinds: merged, by, at: this.now(), left: users, total: users.length, removed: 0, failed: 0, finishedAt: null });
        await this.store.addEvent({ kind: 'settings', text: `${by} started taking ${merged.map(k => L.labelNames(this.cfg)[k]).filter(Boolean).join(', ')} out of ${users.length} watched mailbox${users.length === 1 ? '' : 'es'}: the label${merged.length === 1 ? '' : 's'} leave${merged.length === 1 ? 's' : ''} every email that has ${merged.length === 1 ? 'it' : 'them'}. Nothing else changes.` });
        return this.labelRemovalStep({ budgetMs });
    }
    async labelRemovalStep({ budgetMs = 60 * 1000 } = {}) {
        const st = await this.store.getState('labelRemoval');
        if (!st || st.finishedAt || !Array.isArray(st.left)) return null;
        // A label turned back on meanwhile is left alone.
        const kinds = L.labelList(st.kinds).filter(k => !L.labelsOn(this.cfg).includes(k));
        const names = [...new Set(kinds.flatMap(k => L.namesToRemove(this.cfg, k)))];
        const start = Date.now(), left = st.left.slice(), done = new Set();
        let removed = Number(st.removed) || 0, failed = Number(st.failed) || 0;
        if (names.length && typeof this.gmail.deleteLabel === 'function') {
            let i = 0;
            await pool(left, 10, async (user) => {
                i++;
                try {
                    const have = await this.mailboxLabels(user);
                    for (const n of names) { const id = have && have.get(n); if (id) { await this.gmail.deleteLabel(user, id); removed++; } }
                } catch (e) { if (!(e && e.status === 404)) { failed++; this.log.error(`label removal ${user}:`, e); } }
                done.add(user);
            }, () => Date.now() - start > budgetMs);
        } else left.forEach(u => done.add(u));
        const rest = left.filter(u => !done.has(u));
        const next = Object.assign({}, st, { left: rest, removed, failed, finishedAt: rest.length ? null : this.now() });
        await this.store.setState('labelRemoval', next);
        if (!rest.length) await this.store.addEvent({ kind: 'settings', text: `Taking ${names.join(', ') || 'the labels'} out of the watched mailboxes is done: ${removed} label${removed === 1 ? '' : 's'} deleted${failed ? `; ${failed} mailbox${failed === 1 ? '' : 'es'} couldn't be reached (Settings → Policy → Gmail labels: Remove from mailboxes tries again)` : ''}.` });
        return { done: st.total - rest.length, left: rest.length, removed, failed };
    }
    // The moved label and its sub-labels that exist in this mailbox, to take off an email put back.
    async movedLabelsOff(user) {
        const out = [];
        for (const n of [this.cfg.movedLabel, ...MOVED_CLASSES.map(c => `${this.cfg.movedLabel}/${c}`)]) { const id = await this.gmail.labelId(user, n, { create: false }); if (id) out.push(id); }
        return out;
    }

    // Puts a moved email back in the Inbox (and records who did it).
    async release(key, by, { quiet = false } = {}) {
        const rec = await this.store.getRecord(key);
        if (!rec) return { error: 'not found' };
        if (rec.state !== 'moved') return { error: `it is ${rec.state === 'released' ? 'already back in the Inbox' : 'still in the Inbox'}` };
        // (0.6.266) SPRUCE/Moved back only while it is on (Settings → Policy → Gmail labels).
        const backName = L.labelFor(this.cfg, 'moved-back'), released = backName ? await this.gmail.labelId(rec.user, backName) : null;
        const moved = await this.movedLabelsOff(rec.user);
        // Noted first: the Inbox label this adds comes back in the history, and must not read as the user's.
        await this.store.updateRecord(key, { releasingAt: this.now() });
        // (0.6.264) Out of the Trash first (Send to Trash, or an admin's Move to Trash of a moved email).
        if (rec.trashed) await this.gmail.untrash(rec.user, rec.messageId);
        await this.gmail.modify(rec.user, rec.messageId, ['INBOX', ...(released ? [released] : [])], ['SPAM', ...moved]);
        const now = this.now();
        const out = await this.store.updateRecord(key, Object.assign({ state: 'released', releasedBy: by, releasedByUser: false, releasedAt: now, falseAlarm: rec.falseAlarm === null ? true : rec.falseAlarm, markedBy: rec.markedBy || by },
            rec.trashed ? { trashed: false } : {}));
        // (0.6.266) Its kind label as it is now (a false alarm: none).
        try { await this.setKindLabel(out, L.kindOfRecord(out)); } catch (e) { this.log.error(`kind label ${rec.user} ${rec.messageId}:`, e); }
        await this.store.incStat(this.dayOf(now), 'released');
        if (!quiet) await this.store.addEvent({ kind: 'release', user: rec.user, text: `${by} moved an email from ${rec.sender.address} to ${rec.user} back to the Inbox.` });
        return { record: out };
    }
    // (0.6.264) An admin's Move to Trash (the email's page, several on Mail → Emails, every copy of a campaign): each copy goes
    // to its reader's Trash, wherever it is (the Inbox, Spam), in monitor mode too (an admin acting, as Release). Its record
    // keeps what the checks said, and says who trashed it; Restore takes it out of the Trash again (Gmail keeps it 30 days).
    // Admins only (server.js: not a moderator's route). At most 500 at once.
    async trashByAdmin(keys, by, { what = '' } = {}) {
        const list = [...new Set((keys || []).map(String))].slice(0, 500);
        let trashed = 0, already = 0, failed = 0;
        const users = new Set(), senders = new Set();
        await pool(list, 10, async (key) => {
            const rec = await this.store.getRecord(key);
            if (!rec) { failed++; return; }
            if (rec.trashed) { already++; return; }
            try {
                await this.gmail.trash(rec.user, rec.messageId);
                await this.store.updateRecord(key, { trashed: true, trashedBy: by, trashedAt: this.now() });
                trashed++; users.add(rec.user); if (rec.sender && rec.sender.address) senders.add(rec.sender.address);
            } catch (e) { failed++; this.log.error(`trash ${key}:`, e); }
        });
        if (trashed) await this.store.incStat(this.dayOf(this.now()), 'trashedByAdmin', trashed);
        const from = senders.size === 1 ? ` from ${[...senders][0]}` : senders.size ? ` from ${senders.size} senders` : '';
        if (trashed || failed) await this.store.addEvent({ kind: 'trash', text: `${by} moved ${trashed} email${trashed === 1 ? '' : 's'}${from} to the Trash${what ? ` (${what})` : ''}, in ${users.size} mailbox${users.size === 1 ? '' : 'es'}${failed ? `; ${failed} couldn't be moved` : ''}. Restore brings one back for 30 days.` });
        return { trashed, already, failed, mailboxes: users.size };
    }
    async trashCampaign(key, by) {
        const recs = await this.campaignRecords(key);
        if (!recs.length) return { error: 'not found', status: 404 };
        return this.trashByAdmin(recs.map(r => r.key), by, { what: `every copy of "${recs[0].campaignLabel}"` });
    }
    // Out of the Trash: where it was before (Gmail's untrash). One the service sent there (Send to Trash) is released instead.
    async restoreFromTrash(key, by) {
        const rec = await this.store.getRecord(key);
        if (!rec) return { error: 'not found', status: 404 };
        if (!rec.trashed) return { error: 'It isn\'t in the Trash (as far as the service knows).', status: 409 };
        if (!rec.trashedBy && rec.state === 'moved') return this.release(key, by);
        try { await this.gmail.untrash(rec.user, rec.messageId); }
        catch (e) { this.log.error(`untrash ${key}:`, e); return { error: e && e.status === 404 ? 'Gmail no longer has it: the Trash is emptied after 30 days, or its reader deleted it.' : 'Gmail didn\'t take it out of the Trash: try again.', status: 502 }; }
        const out = await this.store.updateRecord(key, { trashed: false, restoredBy: by, restoredAt: this.now() });
        await this.store.addEvent({ kind: 'trash', user: rec.user, text: `${by} took an email from ${(rec.sender && rec.sender.address) || 'a sender'} to ${rec.user} out of the Trash${rec.trashedBy ? ` (moved there by ${rec.trashedBy})` : ''}.` });
        return { record: out };
    }
    // The user moved an email the service had put in Spam back to the Inbox (or marked it "Not spam"). The
    // service never moves it again; the record says so, counts as a false alarm (an admin can still mark
    // it phishing, which matters: a user who rescued real phishing may be about to click it).
    // at: the history id of the Inbox label; listedAsNew: the same history lists the message as new.
    async userReleased(user, messageId, { at, listedAsNew = false } = {}) {
        const key = recordKey(user, messageId);
        const rec = await this.store.getRecord(key);
        if (!rec) return { noRecord: true };
        if (rec.state !== 'moved') return null;
        // Only an Inbox label added after the service read the message can be the user's: the label it
        // arrived with can show in the same history. Where the order isn't known, a message the history
        // lists as new is taken to have arrived with it.
        const order = compareHistoryIds(at, rec.readHistoryId);
        if (order !== null ? order <= 0 : listedAsNew) return null;
        const now = this.now();
        if (rec.releasingAt && now - rec.releasingAt < 10 * 60 * 1000) return null; // an admin's release under way
        const out = await this.store.updateRecord(key, { state: 'released', releasedBy: user, releasedByUser: true, releasedAt: now,
            falseAlarm: rec.falseAlarm === null || rec.falseAlarm === undefined ? true : rec.falseAlarm, markedBy: rec.markedBy || null });
        await this.store.incStat(this.dayOf(now), 'released');
        await this.store.incStat(this.dayOf(now), 'userReleased');
        // (0.6.26) Spam (not phishing) the user took back, from a sender Gmail verified: remembered for them.
        if (rec.trigger === 'spam' && rec.auth && rec.auth.dmarc === 'pass') await this.rememberSpamRescue(user, rec.sender.address, now).catch((e) => this.log.error('spam memory:', e));
        const strong = rec.score >= 5 && rec.trigger !== 'ai';
        // (0.6.222) One the AI alone moved as phishing: an alert too (its reader may be about to click it).
        const aiPhish = rec.trigger === 'ai';
        const aiPct = rec.ai && typeof rec.ai.probability === 'number' ? ` (${Math.round(rec.ai.probability * 100)}%)` : '';
        const text = strong ? `${user} moved an email from ${rec.sender.address} back to the Inbox, though the checks flagged it (score ${rec.score}). Make sure it's safe (Mail → Moved back), or mark it phishing and warn them.`
                   : aiPhish ? `${user} moved an email from ${rec.sender.address} back to the Inbox, though the AI flagged it as phishing${aiPct}. Make sure it's safe (Mail → Moved back), or mark it phishing and warn them.`
                            : `${user} moved an email from ${rec.sender.address} back to the Inbox (counted as a false alarm).`;
        if (strong || aiPhish) await this.alert('user-release', text, { user, key });
        else await this.store.addEvent({ kind: 'user-release', user, key, text });
        return out;
    }

    // An admin's verdict on one email: a false alarm (not phishing), or phishing. With move, phishing that
    // is still in the Inbox is also moved to Spam, in enforce mode only (Review's "Phishing: move to
    // Spam"). moved: 'moved'; 'gone' (no longer in the Inbox); 'monitor' (nothing is moved in monitor
    // mode); 'not-in-inbox' (already in Spam, or moved back by an admin, whose decision stands); or null.
    // (0.6.26) spam: confirmed, as spam rather than phishing (falseAlarm false, spam true): Review's "Spam", and the
    // retraining export's class.
    // (0.6.198) takeover: with Phishing, the sender is real and its account was taken over (a neighboring school's, a staff
    // member's): the record says so (takeover: true), for Health → Combined score; the answer is Phishing in every other way.
    async mark(key, falseAlarm, by, { move = false, quiet = false, spam = false, addSender = false, addUnverified = false, noRemember = false, takeover = false, allowLinks = false } = {}) {
        const rec = await this.store.getRecord(key);
        if (!rec) return { error: 'not found' };
        this.forgetAnsweredCopies(rec.campaign);   // (0.6.92) the re-checks' lookup reads the answer again
        // (0.6.39) What it was before, for Undo (one step back: the answer, and the move it made).
        const prev = { falseAlarm: rec.falseAlarm === undefined ? null : rec.falseAlarm, spam: !!rec.spam, unclear: !!rec.unclear, markedBy: rec.markedBy || null, state: rec.state, autoAnswered: rec.autoAnswered || null, takeover: !!rec.takeover };
        // (0.6.176) A person's answer replaces the service's own (autoAnswered): the re-checks then leave it alone.
        let out = await this.store.updateRecord(key, Object.assign({ falseAlarm: !!falseAlarm, markedBy: by, spam: !falseAlarm && !!spam, autoAnswered: null, takeover: !falseAlarm && !spam && !!takeover, undo: Object.assign({ at: this.now(), by }, prev) }, rec.unclear ? { unclear: false } : {}));
        if (falseAlarm && rec.falseAlarm !== true) await this.store.incStat(this.dayOf(this.now()), 'falseAlarms');
        const learned = falseAlarm ? await this.learnBrandSender(rec, by).catch(e => { this.log.error('brand sender:', e); return null; }) : null;
        // (0.6.56) Remembered: identical copies to anyone are answered the same way (autoAnswerOf), and those waiting now too.
        const remembered = falseAlarm && !noRemember ? await this.rememberAnswer(rec, by).catch(e => { this.log.error('remember:', e); return null; }) : null;
        // (0.6.159) And for its near copies from the same sender organization (Mark safe, Phishing or Spam).
        const near = !noRemember ? await this.rememberNear(rec, by, falseAlarm ? 'safe' : spam ? 'spam' : 'phishing').catch(e => { this.log.error('near-copy answer:', e); return null; }) : null;
        // (0.6.76) Sender standing: Mark safe gives the sender standing (an email standing could have changed); Phishing ends it.
        const standing = (falseAlarm && !noRemember) || (!falseAlarm && !spam) ? await this.standingAnswer(rec, by, falseAlarm ? 'safe' : 'phish').catch(e => { this.log.error('sender standing:', e); return null; }) : null;
        // (0.6.94) Marked safe, an email signed with another staff member's name: its account sends under staff names (a school
        // system, a merge tool, a shared office account); not checked for that again (staff-names.js).
        // (0.6.199) Phone numbers: a safe answer teaches a company's own toll-free numbers; Phishing or Spam takes them off.
        let phonesLearned = [];
        if (falseAlarm && !noRemember) phonesLearned = await this.learnPhones(rec, by).catch(e => { this.log.error('learned phones:', e); return []; });
        if (!falseAlarm) await this.unlearnPhonesOf(rec, by).catch(e => this.log.error('learned phones:', e));
        if (!falseAlarm) await this.blockPhonesOf(rec, by).catch(e => this.log.error('learned phones:', e));   // (0.6.267)
        // (0.6.278) A link called a brand's look-alike: its domain on the allowed link domains (an admin's answer only).
        let linkDomainsAdded = [];
        if (falseAlarm && !noRemember && allowLinks) linkDomainsAdded = await this.allowLookalikeLinks(rec, by).catch(e => { this.log.error('allowed link domains:', e); return []; });
        let staffSenderAdded = null;
        if (falseAlarm && !noRemember) {
            const sn = (rec.signals || []).find(x => x && x.kind === 'inside-name-mismatch' && x.address);
            const added = sn ? await this.addStaffNameSender(sn.address, by, sn.nameHash).catch(() => null) : null;
            if (added) staffSenderAdded = added;
        }
        // (0.6.35) A Spam answer with "Also send future mail from this sender straight to Spam": a verified outside sender only.
        // (0.6.109) And why it wasn't added, said with the answer (before, a full list or an unverified sender added nothing,
        // silently, however often the email was answered Spam): 'full', 'unverified', 'inside'.
        // (0.6.129) addUnverified: the admin's "Add it anyway" for a sender Gmail couldn't verify: its entry matches only mail Gmail
        // can't verify (spamMatchCovers), so a forged copy of a real sender's address never sends that sender's verified mail to Spam.
        let spamSenderAdded = null, spamSenderNotAdded = null, spamSenderUnverified = false, spamSenderWidened = null;
        if (!falseAlarm && spam && (addSender || addUnverified) && rec.sender && rec.sender.address) {
            const verified = !!(rec.auth && rec.auth.dmarc === 'pass');
            if (rec.inside || rec.classroomInside) spamSenderNotAdded = 'inside';
            else if (rec.platformNote || isPlatformDomain(rec.sender.address)) spamSenderNotAdded = 'platform';
            else if (!verified && !addUnverified) spamSenderNotAdded = 'unverified';
            else if (verified && !addSender) spamSenderNotAdded = null;
            else {
                const r = await this.addSpamSender(rec.sender.address, by, { from: 'review', unverified: !verified }).catch(() => null);
                if (r && r.ok) { spamSenderAdded = r.key; spamSenderUnverified = !verified; spamSenderWidened = r.widenedFrom || null; }
                else if (r && r.full) spamSenderNotAdded = 'full';
                else if (r && r.error) spamSenderNotAdded = 'refused';
            }
        }
        // (0.6.39) Undo takes back what this answer added to a list too. (0.6.129) An entry this answer only widened (verified to
        // both, or unverified to both) goes back to what it matched.
        const newSpamSender = spamSenderAdded && !spamSenderWidened && !(await this.spamSenderWas(spamSenderAdded, rec));
        if (newSpamSender || spamSenderWidened || (learned && learned.added) || (remembered && remembered.added) || standing || staffSenderAdded || near || phonesLearned.length || linkDomainsAdded.length)
            out = await this.store.updateRecord(key, { undo: Object.assign({}, out.undo, near ? { near: near.id } : {}, newSpamSender ? { spamSender: spamSenderAdded } : {}, spamSenderWidened ? { spamSenderMatch: { key: spamSenderAdded, match: spamSenderWidened } } : {}, learned && learned.added ? { brandSender: learned.key } : {}, remembered && remembered.added ? { remembered: rec.fingerprint } : {}, standing ? { standing } : {}, staffSenderAdded ? { staffSender: staffSenderAdded.address, ...(staffSenderAdded.name && !staffSenderAdded.created ? { staffSenderName: staffSenderAdded.name } : {}) } : {}, phonesLearned.length ? { phones: phonesLearned } : {}, linkDomainsAdded.length ? { linkDomains: linkDomainsAdded } : {}) });
        // (0.6.266) Its kind label becomes the answer's (Settings → Policy → Gmail labels): Phishing, Spam, Adult or Sextortion;
        // Safe takes it off (0.5.33: the Suspicious label; 0.6.158: the Adult label).
        if (!(falseAlarm && rec.state === 'moved')) {
            try { if (await this.setKindLabel(out, L.kindOfRecord(out))) out = await this.store.getRecord(key); }
            catch (e) { this.log.error(`kind label ${rec.user} ${rec.messageId}:`, e); }
        }
        // (0.6.109) And the monitor-mode label (MONITOR_LABEL) an email that would have been moved was given, on arrival or on a
        // re-check: marked safe, it no longer says so in its reader's mailbox.
        if (falseAlarm && this.cfg.monitorLabel && rec.state === 'inbox' && (rec.action === 'would-move' || (rec.recheck && ['would-move', 'held'].includes(rec.recheck.outcome)))) {
            try { const ml = await this.gmail.labelId(rec.user, this.cfg.monitorLabel, { create: false }); if (ml) await this.gmail.modify(rec.user, rec.messageId, [], [ml]); }
            catch (e) { this.log.error(`monitor label off ${rec.user} ${rec.messageId}:`, e); }
        }
        // (0.6.1) A false alarm that is in Spam goes back to the Inbox at once (Review, Messages, ticked together).
        let released = false;
        if (falseAlarm && rec.state === 'moved') {
            const r = await this.release(key, by, { quiet });
            if (r && r.record) { out = r.record; released = true; }
        }
        let moved = null;
        if (!falseAlarm && move) {
            await this.refreshPolicy();
            const as = spam ? 'spam' : 'phishing';
            // (0.6.268) Also one its reader moved back to the Inbox themselves (Mail → Moved back): an admin's Phishing or Spam
            // answer moves it out again. One an admin moved back stays (that admin's decision stands).
            const inInbox = (rec.state === 'inbox' && rec.action !== 'move') || (rec.state === 'released' && !!rec.releasedByUser);
            moved = this.cfg.mode !== 'enforce' ? 'monitor' : !inInbox ? 'not-in-inbox' : await this.moveRecord(out, by, `confirmed it as ${as}`, as);
            if (moved === 'moved') {
                out = await this.store.getRecord(key);
                if (!quiet) await this.store.addEvent({ kind: 'mark', user: rec.user, text: `${by} confirmed an email from ${rec.sender.address} to ${rec.user} as ${as}${out.takeover ? ' (from a real account that was taken over)' : ''} and moved it to Spam.` });
            }
        }
        return Object.assign({ record: out, moved, released, spamSenderAdded }, linkDomainsAdded.length ? { linkDomainsAdded } : {}, spamSenderNotAdded ? { spamSenderNotAdded } : {}, spamSenderUnverified ? { spamSenderUnverified } : {});
    }

    // (0.6.39) Undo an answer (Review, Mail, an email's page, a campaign's copies): within UNDO_MS, the answer it had before
    // comes back, a move the answer made is undone (back to the Inbox, or back to Spam), and a sender the answer put on
    // Spam senders or Brand senders is taken off again. One step only.
    async undoAnswer(key, by, { quiet = false } = {}) {
        const rec = await this.store.getRecord(key);
        if (!rec) return { error: 'not found', status: 404 };
        this.forgetAnsweredCopies(rec.campaign);
        const u = rec.undo;
        if (!u) return { error: 'There is nothing to undo for this email.', status: 409 };
        if (this.now() - (u.at || 0) > UNDO_MS) return { error: 'It is too late to undo this answer (an hour has passed): answer it again instead.', status: 409 };
        try {
            if (u.state === 'inbox' && rec.state === 'moved') {
                await this.gmail.modify(rec.user, rec.messageId, ['INBOX'], ['SPAM', ...await this.movedLabelsOff(rec.user)]);
                await this.store.updateRecord(key, { state: 'inbox', movedAt: null });
            } else if (u.state === 'released' && rec.state === 'moved' && rec.releasedByUser) {
                // (0.6.268) An answer that moved out again an email its reader had moved back: back where its reader put it.
                await this.gmail.modify(rec.user, rec.messageId, ['INBOX'], ['SPAM', ...await this.movedLabelsOff(rec.user)]);
                await this.store.updateRecord(key, { state: 'released', movedAt: null });
            } else if (u.state === 'moved' && rec.state === 'released' && rec.releasedBy === u.by) {
                const r = await this.store.getRecord(key);
                await this.moveRecord(r, by, 'undid an answer');
                await this.store.updateRecord(key, { releasedBy: null, releasedAt: null });
            }
        } catch (e) { this.log.error(`undo ${key}:`, e); return { error: 'Gmail didn\'t take the email back: try again.', status: 502 }; }
        if (u.spamSender) await this.removeSpamSender(u.spamSender, by).catch(() => {});
        if (u.spamSenderMatch) await this.restoreSpamSenderMatch(u.spamSenderMatch.key, u.spamSenderMatch.match).catch(() => {});   // (0.6.129)
        if (u.staffSender) await this.removeStaffNameSender(u.staffSender, by, { quiet: true, name: u.staffSenderName || '' }).catch(() => {});   // (0.6.94; 0.6.221: only the name it added)
        if (u.phones) await this.forgetLearnedPhones(u.phones, by).catch(() => {});   // (0.6.199)
        if (u.linkDomains) await this.unallowLookalikeLinks(u.linkDomains, by).catch(() => {});   // (0.6.278)
        if (u.remembered) await this.forgetAnswer(u.remembered, by, { quiet: true }).catch(() => {});
        if (u.near) await this.forgetNear(u.near, by, { quiet: true }).catch(() => {});   // (0.6.159)
        if (u.standing) await this.standingUndo(u.standing).catch(() => {});
        if (u.brandSender) {
            const all = Object.assign({}, (await this.store.getState('brandSenders')) || {});
            if (all[u.brandSender]) { delete all[u.brandSender]; await this.store.setState('brandSenders', all); this._brandSenders = null; }
        }
        let out = await this.store.updateRecord(key, { falseAlarm: u.falseAlarm === undefined ? null : u.falseAlarm, spam: !!u.spam, unclear: !!u.unclear, markedBy: u.markedBy || null, takeover: !!u.takeover, ...(u.autoAnswered !== undefined ? { autoAnswered: u.autoAnswered || null } : {}), undo: null });
        // (0.6.266) Its kind label back to what it was before the answer.
        try { if (await this.setKindLabel(out, L.kindOfRecord(out))) out = await this.store.getRecord(key); } catch (e) { this.log.error(`kind label ${rec.user} ${rec.messageId}:`, e); }
        if (!quiet) await this.store.addEvent({ kind: 'mark', user: rec.user, text: `${by} undid the answer on an email from ${rec.sender.address} to ${rec.user}.` });
        return { record: out };
    }
    async undoMany(keys, by) {
        const out = { done: 0, failed: 0 };
        await pool(keys, 10, async (key) => { const r = await this.undoAnswer(key, by, { quiet: true }).catch(() => ({ error: 'failed' })); if (r && r.record) out.done++; else out.failed++; });
        if (out.done) await this.store.addEvent({ kind: 'mark', text: `${by} undid the answer on ${out.done} email${out.done === 1 ? '' : 's'}.` });
        return out;
    }

    // (0.5.60) An admin's "Ignore, treat as suspicious": neither clearly phishing nor clearly safe (an outside request
    // for access to a form, say), so the reader decides. The email stays where it is, with its Suspicious label; it
    // leaves the review queues (reviewed: markedBy), is never a training example (no falseAlarm: the retraining export
    // takes only phishing and false alarms), and the later checks and the re-check after an update leave it alone.
    // Marking it phishing or not phishing afterwards replaces this.
    async setAside(key, by, { quiet = false } = {}) {
        const rec = await this.store.getRecord(key);
        if (!rec) return { error: 'not found' };
        const prev = { falseAlarm: rec.falseAlarm === undefined ? null : rec.falseAlarm, spam: !!rec.spam, unclear: !!rec.unclear, markedBy: rec.markedBy || null, state: rec.state, takeover: !!rec.takeover };
        const out = await this.store.updateRecord(key, { unclear: true, falseAlarm: null, spam: false, takeover: false, markedBy: by, undo: Object.assign({ at: this.now(), by }, prev) });
        if (!quiet) await this.store.addEvent({ kind: 'mark', user: rec.user, text: `${by} set aside an email from ${rec.sender.address} to ${rec.user} as unclear: left as it is, for the reader to decide, and not used for retraining.` });
        return { record: out };
    }

    // Cloud Scheduler, daily (spruce-renew-watches; also install.sh and Settings → Mailboxes' "Read the directory
    // again now"): watch every mailbox of the pilot, or of the whole domain (Settings → Mailboxes), again (a
    // watch lasts 7 days) and stop watching those no longer in it. Within budgetMs; what is left is recorded
    // (state/watchLeft) and the hourly job continues it. Switches the service on again after stopAll.
    async renewWatches({ budgetMs = RENEW_BUDGET_MS, parallel = RENEW_PARALLEL, fromQueue = false } = {}) {
        const started = Date.now();
        if (await this.store.getState('stopped')) await this.store.setState('stopped', null);   // (0.6.7) switched on again
        await this.refreshPolicy();
        // (0.6.56) The hourly job continues from the saved queue, without the directory.
        if (fromQueue) {
            const q = await this.store.getState('watchQueue');
            const scope = this.cfg.watchScope === 'domain' ? 'domain' : 'pilot';
            if (q && q.scope === scope && this.now() - (q.at || 0) < WATCH_QUEUE_MS && Array.isArray(q.users)) return this.continueWatches(q, { started, budgetMs, parallel });
        }
        const users = new Set(this.cfg.pilotUsers);
        const groups = [];
        const whole = this.cfg.watchScope === 'domain';
        let domainCount = null;
        // A failed directory read stops here, before any watch is stopped by mistake, and says so.
        try {
            // (0.5.53) The whole domain: every active mailbox of ORG_DOMAINS (Settings → Mailboxes).
            if (whole) { const all = await this.gmail.domainUsers(this.cfg.directoryAdmin, this.cfg.orgDomains); domainCount = all.length; for (const u of all) users.add(u); }
            else for (const g of this.cfg.pilotGroups) {
                const found = {};
                const members = await this.gmail.groupMembers(this.cfg.directoryAdmin, g, this.cfg.orgDomains, found);
                for (const u of members) users.add(u);
                groups.push(Object.assign({ group: g, people: members.length, entries: members.length, inactive: 0, outside: 0, outsideDomains: [], everyone: 0, groups: 0 }, found));
            }
            if (!whole && this.cfg.pilotOu) for (const u of await this.gmail.usersInOu(this.cfg.directoryAdmin, this.cfg.pilotOu)) users.add(u);
        } catch (e) {
            await this.alert('error', whole
                ? `Couldn't read the directory's mailboxes for the whole domain (${this.cfg.orgDomains.join(', ')}) as ${this.cfg.directoryAdmin}: ${String(e.message).slice(0, 200)}. The whole domain needs the Users → Read privilege in that admin's role and the admin.directory.user.readonly scope in the domain-wide delegation (docs/INSTALL.md, "The colleague-name check"). Nothing was stopped.`
                : `Couldn't read who is in the pilot (${[...this.cfg.pilotGroups, this.cfg.pilotOu].filter(Boolean).join(', ')}) as ${this.cfg.directoryAdmin}: ${String(e.message).slice(0, 200)}. Check the admin's role and the domain-wide delegation scopes.`);
            throw e;
        }
        // Every mailbox's state in one read (not one read per mailbox).
        const known = new Map((await this.store.listUsers()).map(u => [u.email, u]));
        const now = this.now();
        const expiry = (u) => { const k = known.get(u); return k && k.watched && Number(k.watchExpiration) || 0; };
        // New members and the watches renewed longest ago first; one renewed in the last RENEW_FRESH_MS waits.
        const todo = [...users].filter(u => expiry(u) < now + WATCH_MS - RENEW_FRESH_MS).sort((a, b) => expiry(a) - expiry(b));
        const out = new Map();   // user → new expiration
        const failedUsers = new Set();
        let failed = 0, tookOver = 0;
        const over = () => Date.now() - started > budgetMs;
        await pool(todo, parallel, async (user) => {
            try {
                const w = await this.watchMailbox(user);
                if (w.tookOver) tookOver++;
                const k = known.get(user);
                const exp = Number(w.expiration) || null;
                await this.store.putUser(user, Object.assign({ watched: true, watchExpiration: exp, stoppedAt: null, stopPending: false }, k && k.historyId ? {} : { historyId: String(w.historyId) }));
                out.set(user, exp || now + WATCH_MS);
            } catch (e) {
                failed++; failedUsers.add(user);
                await this.store.addEvent({ kind: 'error', user, text: `Couldn't watch ${user}'s mailbox: ${String(e.message).slice(0, 200)}` });
            }
        }, over);
        let stopped = 0;
        const gone = [...known.values()].filter(u => u.watched && !users.has(u.email));
        await pool(gone, parallel, async (u) => {
            try { await this.gmail.stop(u.email); } catch (e) { /* already stopped */ }
            await this.store.putUser(u.email, { watched: false, watchExpiration: null });
            stopped++;
        }, over);
        // (Stopped before 0.4.1, their watches' end left behind: cleared, so "watches ending" counts only
        // the watched.)
        await pool([...known.values()].filter(u => !u.watched && u.watchExpiration && !users.has(u.email)), parallel, (u) => this.store.putUser(u.email, { watchExpiration: null }), over);
        // Watched now: every member whose watch (renewed now, or before) hasn't ended. The automatic brake
        // is half of these.
        const ok = [...users].filter(u => (out.get(u) || expiry(u)) > now).length;
        const left = todo.length - out.size - failed;
        await this.store.setState('watchedCount', ok); this._watchedCount = null;
        // (0.6.56) What is left, for the hourly runs: the mailboxes not tried yet (a failure waits for the next daily run,
        // which records it), new ones marked, and the watches still to stop.
        const rest = todo.filter(u => !out.has(u) && !failedUsers.has(u));
        const stopRest = gone.slice(stopped).map(u => u.email);
        const fits = rest.length + stopRest.length <= WATCH_QUEUE_MAX;
        await this.store.setState('watchQueue', rest.length || stopRest.length ? (fits ? { at: now, scope: whole ? 'domain' : 'pilot', users: rest, fresh: rest.filter(u => !expiry(u)), stop: stopRest } : null) : null);
        // (0.5.53) Mailboxes still to watch, and watches still to stop: the hourly job continues them (syncFeeds).
        await this.store.setState('watchLeft', { left: left + Math.max(0, gone.length - stopped), at: now, scope: whole ? 'domain' : 'pilot' });
        // What was found, for Activity (and the log, without addresses): so a count that looks
        // wrong says why.
        const text = watchSummary({ ok, failed, stopped, groups, extra: this.cfg.pilotUsers.length, ou: whole ? '' : this.cfg.pilotOu, orgDomains: this.cfg.orgDomains, renewed: out.size, left, domain: domainCount })
            + (tookOver ? ` Took over ${tookOver} mailbox${tookOver === 1 ? '' : 'es'} another watch from this Google Cloud project held (see Activity).` : '');
        await this.store.addEvent({ kind: 'watch', text });
        if (this.log.info) this.log.info(`renew-watches: ${text}`);
        return { watched: ok, renewed: out.size, left, failed };
    }

    // (0.6.57) Watching one mailbox. Gmail allows one push watch per mailbox for each Google Cloud project; when the mailbox
    // already has one from this project that points elsewhere (an older installation's topic, a second copy of the service,
    // another tool in the same project), it answers 400 "Only one user push notification client allowed per developer (call
    // /stop then try again)". As it says: stop that watch (this project's own, on this one mailbox) and watch again, once.
    // The take-over is recorded, so two installations taking the same mailboxes from each other every day show in Activity.
    async watchMailbox(user) {
        try { return await this.gmail.watch(user, this.cfg.pubsubTopic); } catch (e) {
            if (!/only one user push notification client allowed/i.test(String(e && e.message))) throw e;
            try { await this.gmail.stop(user); } catch (x) { /* nothing to stop: the watch below says */ }
            const w = await this.gmail.watch(user, this.cfg.pubsubTopic);
            await this.store.addEvent({ kind: 'watch-takeover', user, text: `Took over watching ${user}'s mailbox: another watch from this Google Cloud project held it (an older installation, a second copy of the service or another tool in the same project), so it was stopped and started again for this service. If this happens again every day, two installations are watching the same mailboxes: remove the other one.` });
            return Object.assign({}, w, { tookOver: true });
        }
    }

    // (0.6.281) The quiet mailboxes' sync position, read forward before Gmail forgets it (QUIET_MS). One history read per
    // mailbox (the Inbox changes since its position, 2 quota units); nothing new moves the position forward and notes when
    // (historyRefreshedAt, never lastNotification, which says when Gmail last notified); an Inbox email that arrived without a
    // notification is checked as a notification would have it checked. A mailbox Gmail has already forgotten is left to the
    // next notification, which catches up as before. The mailboxes are read once per pass (QUIET_PASS_MS), the ones left
    // when the time runs out continued the next hour.
    async refreshQuietMailboxes({ budgetMs = 20 * 1000, parallel = QUIET_PARALLEL } = {}) {
        const started = Date.now();
        const st = await this.store.getState('quietRefresh');
        const now = this.now();
        if (st && !st.left && now - (Number(st.at) || 0) < QUIET_PASS_MS) return null;
        if (await this.store.getState('stopped')) return null;
        const since = (u) => Math.max(Number(u.lastNotification) || 0, Number(u.historyRefreshedAt) || 0);
        const quiet = (await this.store.listUsers()).filter(u => u.watched && u.historyId && now - since(u) >= QUIET_MS).sort((a, b) => since(a) - since(b));
        let done = 0, refreshed = 0, caught = 0, failed = 0;
        await pool(quiet, parallel, async (u) => {
            try {
                const added = await this.gmail.addedSince(u.email, u.historyId);
                if ((added.ids || []).length || (added.inboxed || []).length || added.more) {
                    await this.handleNotification({ emailAddress: u.email, historyId: String(added.historyId || u.historyId) });
                    caught++;
                } else if (added.historyId && movesForward(String(added.historyId), u.historyId)) {
                    await this.store.raiseHistoryId(u.email, String(added.historyId), { historyRefreshedAt: now });
                } else await this.store.putUser(u.email, { historyRefreshedAt: now });
                refreshed++;
            } catch (e) {
                // Already forgotten (404) or not reachable now: the next notification handles it as before.
                failed++;
                await this.store.putUser(u.email, { historyRefreshedAt: now }).catch(() => {});
            }
            done++;
        }, () => Date.now() - started > budgetMs);
        const out = { at: now, quiet: quiet.length, refreshed, caught, failed, left: quiet.length - done };
        await this.store.setState('quietRefresh', out);
        if (caught) await this.store.addEvent({ kind: 'watch', text: `Quiet mailboxes: ${caught} had Inbox mail Gmail hadn't notified about; it was checked now.` });
        return out;
    }

    // (0.6.56) The hourly continuation from the saved queue (renewWatches fromQueue): the mailboxes left by the last run are
    // watched and the watches left to stop are stopped, RENEW_PARALLEL at a time within budgetMs, with no directory read;
    // the watched count goes up by the new mailboxes watched; what is still left is saved again.
    async continueWatches(q, { started, budgetMs, parallel }) {
        const now = this.now();
        const over = () => Date.now() - started > budgetMs;
        const fresh = new Set(q.fresh || []);
        const done = new Set(), failedSet = new Set();
        let added = 0, tookOver = 0;
        await pool(q.users, parallel, async (user) => {
            try {
                const w = await this.watchMailbox(user);
                if (w.tookOver) tookOver++;
                await this.store.putUser(user, Object.assign({ watched: true, watchExpiration: Number(w.expiration) || null, stoppedAt: null, stopPending: false }, fresh.has(user) ? { historyId: String(w.historyId) } : {}));
                done.add(user);
                if (fresh.has(user)) added++;
            } catch (e) {
                failedSet.add(user);
                await this.store.addEvent({ kind: 'error', user, text: `Couldn't watch ${user}'s mailbox: ${String(e.message).slice(0, 200)}` });
            }
        }, over);
        const stoppedSet = new Set();
        await pool(q.stop || [], parallel, async (email) => {
            try { await this.gmail.stop(email); } catch (e) { /* already stopped */ }
            await this.store.putUser(email, { watched: false, watchExpiration: null });
            stoppedSet.add(email);
        }, over);
        const users = q.users.filter(u => !done.has(u) && !failedSet.has(u)), stop = (q.stop || []).filter(e => !stoppedSet.has(e));
        await this.store.setState('watchQueue', users.length || stop.length ? { at: q.at, scope: q.scope, users, fresh: users.filter(u => fresh.has(u)), stop } : null);
        const watched = (Number(await this.store.getState('watchedCount')) || 0) + added - stoppedSet.size;
        await this.store.setState('watchedCount', Math.max(0, watched)); this._watchedCount = null;
        const left = users.length + stop.length;
        await this.store.setState('watchLeft', { left, at: now, scope: q.scope });
        const text = `Continued watching mailboxes: ${done.size} watched now (${added} new)${stoppedSet.size ? `, ${stoppedSet.size} stopped` : ''}${failedSet.size ? `, ${failedSet.size} failed (see the errors; the daily run tries them again)` : ''}${tookOver ? `, ${tookOver} taken over from another watch of this Google Cloud project (see Activity)` : ''}; ${left ? `${left} more within the next hours (each hourly run continues)` : 'none left'}. Watching ${Math.max(0, watched)} mailboxes.`;
        await this.store.addEvent({ kind: 'watch', text });
        if (this.log.info) this.log.info(`renew-watches (continued): ${text}`);
        return { watched: Math.max(0, watched), renewed: done.size, left, failed: failedSet.size };
    }
    // (0.5.53) Settings → Mailboxes: how many mailboxes each choice watches, read from the directory now (at most
    // every 10 minutes): { domain: count | null, domainError, pilot: count | null, pilotError, watched, scope }.
    // The whole domain's count needs the Users → Read privilege and the admin.directory.user.readonly scope.
    async scopePreview({ force = false } = {}) {
        if (!force && this.scopeCache && Date.now() - this.scopeCache.at < 10 * 60 * 1000) return Object.assign({}, this.scopeCache.v, { watched: Number(await this.store.getState('watchedCount')) || 0, scope: this.cfg.watchScope });
        const v = { domain: null, domainError: '', pilot: null, pilotError: '' };
        const msg = (e) => String((e && e.message) || e).slice(0, 200);
        if (!this.cfg.directoryAdmin) v.domainError = v.pilotError = 'DIRECTORY_ADMIN isn\'t set.';
        else {
            try { v.domain = (await this.gmail.domainUsers(this.cfg.directoryAdmin, this.cfg.orgDomains)).length; }
            catch (e) { v.domainError = `${msg(e)}. The whole domain needs the Users → Read privilege in ${this.cfg.directoryAdmin}'s admin role and the admin.directory.user.readonly scope in the domain-wide delegation (docs/INSTALL.md, "The colleague-name check").`; }
            try {
                const pilot = new Set(this.cfg.pilotUsers);
                for (const g of this.cfg.pilotGroups) for (const u of await this.gmail.groupMembers(this.cfg.directoryAdmin, g, this.cfg.orgDomains)) pilot.add(u);
                if (this.cfg.pilotOu) for (const u of await this.gmail.usersInOu(this.cfg.directoryAdmin, this.cfg.pilotOu)) pilot.add(u);
                v.pilot = pilot.size;
            } catch (e) { v.pilotError = msg(e); }
        }
        this.scopeCache = { at: Date.now(), v };
        return Object.assign({}, v, { watched: Number(await this.store.getState('watchedCount')) || 0, scope: this.cfg.watchScope });
    }

    // (0.6.7) The off switch (deploy/stop.sh). First every mailbox stops counting as watched (its notifications are
    // ignored from then on, PILOT_USERS too), and an unfinished renewal is dropped (the hourly job continued it,
    // watching them again); then Gmail is told to stop notifying, STOP_PARALLEL at a time within budgetMs, and
    // the hourly job finishes what is left (it never renews while stopped). Before, one mailbox at a time with no
    // time limit: a district's 10,000 took about 50 minutes, past the request's 2. Any renewal (the daily job,
    // which stop.sh pauses; install.sh; the dashboard's "Read the directory again now") starts it again.
    async stopAll({ budgetMs = STOP_BUDGET_MS, parallel = STOP_PARALLEL } = {}) {
        const started = Date.now(), at = this.now();
        await this.store.setState('watchLeft', null);
        await this.store.setState('stopped', { at, left: null });
        const todo = (await this.store.listUsers()).filter(u => u.watched || u.stopPending);
        await pool(todo, 25, (u) => this.store.putUser(u.email, { watched: false, watchExpiration: null, stopPending: true, stoppedAt: at }));
        const out = await this.finishStopping({ users: todo, budgetMs: Math.max(0, budgetMs - (Date.now() - started)), parallel });
        await this.store.addEvent({ kind: 'mode', text: out.left ? `All ${todo.length} mailbox watches were switched off: their notifications are ignored. Gmail was told to stop notifying for ${out.stopped}; the hourly job tells it for the other ${out.left}.`
            : `All ${todo.length} mailbox watches were stopped.` });
        return { stopped: todo.length, gmailStopped: out.stopped, left: out.left };
    }
    // Gmail told to stop notifying for the mailboxes switched off (stopPending), within budgetMs: those given
    // (stopAll's, all of them), else those still pending (the hourly job). How many are left goes in state/stopped.
    async finishStopping({ users = null, budgetMs = STOP_BUDGET_MS, parallel = STOP_PARALLEL } = {}) {
        const started = Date.now();
        const todo = (users || (await this.store.listUsers())).filter(u => u.stopPending || users);
        let stopped = 0;
        await pool(todo, parallel, async (u) => {
            try { await this.gmail.stop(u.email); } catch (e) { /* already stopped, or not a mailbox */ }
            await this.store.putUser(u.email, { stopPending: false });
            stopped++;
        }, () => Date.now() - started > budgetMs);
        const left = todo.length - stopped;
        const st = (await this.store.getState('stopped')) || {};
        await this.store.setState('stopped', Object.assign({}, st, { at: st.at || this.now(), left }));
        return { stopped, left };
    }

    // Old documents deleted (the hourly job, last, since 0.4.1; POST /tasks/purge for an older installation's daily
    // job): records after RETENTION_DAYS; Activity (what admins did, alerts) after AUDIT_DAYS (0.5.29, a year by default).
    // (0.6.164) And the answers log past ANSWERS_LOG_DAYS (src/answers-log.js).
    purge(opts = {}) {
        const logDays = answersLog.validDays(this.cfg.answersLogDays) || answersLog.DEFAULT_DAYS;
        return this.store.purge(this.now() - this.cfg.retentionDays * DAY, Object.assign({ eventsBeforeMs: this.now() - (this.cfg.auditDays || 365) * DAY, answersBeforeMs: this.now() - logDays * DAY }, opts));
    }
    // (0.6.164) The answers log's seeding, once: the records answered before it existed that are still kept get their entry
    // (src/answers-log.js seedEntryOf: an entry already there is left as it is), newest first, SEED_PAGE at a time within
    // budgetMs; where it stopped is kept in state answersLogSeeded ({ until, count, done, at }) and the next hour goes on.
    async seedAnswersLog({ budgetMs = 15 * 1000, page = 1000 } = {}) {
        if (typeof this.store.putAnswer !== 'function') return null;
        const st = (await this.store.getState('answersLogSeeded')) || {};
        if (st.done) return null;
        const started = Date.now(), since = this.now() - (Number(this.cfg.retentionDays) || 35) * DAY;
        const logSince = this.now() - (answersLog.validDays(this.cfg.answersLogDays) || answersLog.DEFAULT_DAYS) * DAY;
        let until = Number(st.until) || Number.MAX_SAFE_INTEGER, count = Number(st.count) || 0, done = false;
        while (Date.now() - started < budgetMs) {
            const recs = await this.store.listRecords({ sinceMs: since, untilMs: until, limit: page });
            for (const r of recs) {
                if (!r || !r.markedBy) continue;
                const e = answersLog.seedEntryOf(r);
                if (e && e.at >= logSince && await this.store.putAnswer(answersLog.idOf(r.key), e, { onlyNew: true })) count++;
            }
            const last = recs.length ? recs[recs.length - 1].processedAt : null;
            if (recs.length < page || !(last < until)) { done = true; break; }
            until = last + 1 < until ? last + 1 : last;   // (the last millisecond read again: an entry already there is left)
        }
        await this.store.setState('answersLogSeeded', done ? { done: true, count, at: this.now() } : { until, count, at: this.now() });
        return { added: count, done };
    }

    // Cloud Scheduler, hourly (the spruce-sync-feeds job), each step within what is left of the worker's
    // 120-second request: the health check and the weekly summary; the phishing lists, downloaded once a day
    // for everyone (src/intel/feeds.js; a list that missed its download is tried again every LIST_RETRY_MS);
    // the re-checks of delivered mail, Gmail's logs for them and the look-alike watch; an update's problems;
    // the watches the daily renewal or the off switch didn't finish.
    // Since 0.4.1 it also deletes what Firestore's TTL policies don't (documents written before 0.4.0),
    // last, with what is left of the request's time (at most 30 s): no daily job of its own, so the
    // installation keeps to Cloud Scheduler's 3 free jobs.
    // (0.6.189) Outside school hours (before 6 AM or from 6 PM, Settings → Policy → time zone, and all weekend) the hourly job
    // does its work every QUIET_EVERY_MS, not every hour: each run keeps a worker instance busy up to 95 s. Re-checks, link
    // clicks, user reports and the rest catch up at the next run; mail itself is checked on arrival as always.
    quietHour(now = this.now()) {
        let parts;
        try { parts = new Intl.DateTimeFormat('en-US', { timeZone: this.cfg.timeZone || 'UTC', weekday: 'short', hour: 'numeric', hourCycle: 'h23' }).formatToParts(new Date(now)); }
        catch (e) { parts = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', weekday: 'short', hour: 'numeric', hourCycle: 'h23' }).formatToParts(new Date(now)); }
        const day = (parts.find(p => p.type === 'weekday') || {}).value, hour = Number((parts.find(p => p.type === 'hour') || {}).value);
        return day === 'Sat' || day === 'Sun' || !(hour >= QUIET_END_HOUR && hour < QUIET_START_HOUR);
    }
    async syncFeeds({ force = false } = {}) {
        const started = Date.now();
        await this.refreshPolicy();
        if (!force && this.quietHour()) {
            const last = Number(await this.store.getState('syncFullAt')) || 0;
            if (this.now() - last < QUIET_EVERY_MS - 10 * 60 * 1000) return { skipped: 'quiet hours: the next full run is due within 3 hours of the last', lastFullAt: last };
        }
        await this.store.setState('syncFullAt', this.now());
        let health, digest = null, out;
        try { health = await this.health(); } catch (e) { health = { error: String(e.message || e).slice(0, 200) }; }
        try { digest = await this.maybeDigest(); } catch (e) { digest = { error: String(e.message || e).slice(0, 200) }; this.log.error('weekly summary:', e); }
        if (digest) health.digest = digest;
        // (0.6.140) Google's Safe Browsing lists, first: the re-checks below use them.
        let sbLists = null;
        try { sbLists = await this.sbListsStep(); } catch (e) { sbLists = { error: String(e.message || e).slice(0, 200) }; this.log.error('Safe Browsing lists:', e); }
        if (!this.intel || !this.intel.feeds) out = { health, skipped: 'phishing lists are off' };
        else {
            const last = Number(await this.store.getState('feedsAttemptedAt')) || 0;
            const retried = Number(await this.store.getState('feedsRetriedAt')) || 0;
            // Once a day: 20 hours, so a run that starts a little early doesn't wait another hour.
            if (this.now() - last >= 20 * HOUR) { await this.store.setState('feedsAttemptedAt', this.now()); out = Object.assign({ health }, await this.intel.feeds.sync()); }
            // A list that missed its download is tried again every 3 hours (only that one), not a day later.
            else if (this.now() - Math.max(last, retried) >= LIST_RETRY_MS && (await this.intel.feeds.status()).some(l => l.missed === 'failed')) {
                await this.store.setState('feedsRetriedAt', this.now());
                out = Object.assign({ health, retry: true }, await this.intel.feeds.sync({ retryFailed: true }));
            } else out = { health, skipped: 'checked within the day' };
            // (0.6.231) Lists that are asked more often than daily (URLhaus: its export in parts, one an hour, then its API every
            // 4 hours): every hour, each list's own interval deciding (feeds.hourlyIds).
            if (!out.feeds && typeof this.intel.feeds.hourlyIds === 'function' && this.intel.feeds.hourlyIds().length) {
                const hourly = await this.intel.feeds.sync({ only: this.intel.feeds.hourlyIds() });
                if (hourly.feeds.some(f => !f.skipped || f.skipped === 'in progress')) out = Object.assign({ health, hourly: true }, hourly);
            }
            if (out.feeds) { try { await this.listsAlert(out.feeds); } catch (e) { this.log.error('phishing lists, alert:', e); } }
            // What the downloads added: delivered mail that has it is checked again (0.5.35).
            const added = takeAdded(out);
            if (added.length) { try { out.recheck = await this.recheckFromLists(added); } catch (e) { out.recheck = { error: String(e.message || e).slice(0, 200) }; this.log.error('re-check, finding the emails:', e); } }
        }
        // (0.6.225) YARAify's rules, once a day, when the YARA scan of attachments is on.
        if (this.intel && this.intel.yara && this.intel.yara.on()) {
            try { out.yara = await this.intel.yara.sync(); } catch (e) { out.yara = { error: String(e.message || e).slice(0, 200) }; this.log.error('YARA rules:', e); }
        }
        if (sbLists) out.sbLists = sbLists;
        // (0.6.199) The FTC's reported numbers: the past days not yet downloaded (with a key saved).
        try {
            const budget = Math.min(20 * 1000, 60 * 1000 - (Date.now() - started));
            if (budget >= 5 * 1000) { const f = await this.ftcStep({ budgetMs: budget }); if (f && !f.skipped) out.ftc = f; }
        } catch (e) { this.log.error('FTC numbers:', e); }
        // (0.6.199) The FCC's unwanted-call complaints: once a day, one request.
        try { const f = this.intel && this.intel.fcc ? await this.intel.fcc.step() : null; if (f) out.fcc = f; } catch (e) { this.log.error('FCC numbers:', e); }
        // (0.6.266) Gmail labels turned off: the mailboxes still to do.
        try { const r = await this.labelRemovalStep({ budgetMs: 60 * 1000 }); if (r) out.labelRemoval = r; } catch (e) { this.log.error('label removal:', e); }
        // (0.6.237) The Tranco list of the most visited sites: once a day, two requests.
        try { const f = this.intel && this.intel.tranco ? await this.intel.tranco.step() : null; if (f) out.tranco = f; } catch (e) { this.log.error('Tranco list:', e); }
        // (0.6.132) Lumu's incidents, if due (a quiet hour with no mail notifications still fetches them).
        try { const l = await this.lumuStep(); if (l) out.lumu = { feeds: l.feeds, recheck: l.recheck }; } catch (e) { this.log.error('Lumu:', e); }
        // (0.6.286) For the emails waiting in Review: who opened them and clicked a link (Review shows it).
        // (0.6.293) Alongside the re-checks (Google's activity reports wait on Google, the re-checks on Gmail), with up to 40
        // seconds of its own, to the 85-second mark: before, it ran after them with what was left of 91 seconds, mostly nothing.
        let reviewClicks = null;
        {
            const budget = Math.min(40 * 1000, 85 * 1000 - (Date.now() - started));
            if (budget > 0) reviewClicks = this.followReviewClicks({ budgetMs: budget }).then(c => { if (c) out.reviewClicks = c; }, e => this.log.error('review link clicks:', e));
        }
        // Re-checks (0.5.35): suspicious mail an hour and a day old is queued; the queue is checked within the
        // request's time (the rest at the next run); then Gmail's logs for the re-checked (Link clicks).
        try {
            // (0.5.51) An update that changed how email is checked: recent delivered mail, queued.
            try { const u = await this.checksUpdate(); if (u) out.checksUpdate = u; } catch (e) { out.checksUpdate = { error: String(e.message || e).slice(0, 200) }; this.log.error('re-check after an update:', e); }
            try { const a = await this.answerRecheckedCopies(); if (a) out.answeredCopies = a; } catch (e) { this.log.error('re-checked copies already answered:', e); }
            await this.queueLaterChecks();
            const budget = Math.min(RECHECK_BUDGET_MS, 75 * 1000 - (Date.now() - started));
            if (budget > 0) { const r = await this.runRechecks({ budgetMs: budget }); if (r) out.rechecked = r; }
        } catch (e) { out.rechecked = { error: String(e.message || e).slice(0, 200) }; this.log.error('re-check:', e); }
        if (reviewClicks) await reviewClicks;
        try {
            const budget = Math.min(15 * 1000, 90 * 1000 - (Date.now() - started));
            if (budget > 0) { const c = await this.followClicks({ budgetMs: budget }); if (c) out.clicks = c; }
        } catch (e) { this.log.error('link clicks:', e); }
        // (0.6.60) Gmail's "Report phishing" reports (Settings → User reports): into Review → Reported.
        try {
            const budget = Math.min(15 * 1000, 92 * 1000 - (Date.now() - started));
            if (budget > 0) { const u = await this.followUserReports({ budgetMs: budget }); if (u) out.userReports = u; }
        } catch (e) { this.log.error('user reports:', e); }
        // The look-alike watch (0.5.36): the next candidates.
        try {
            const budget = Math.min(12 * 1000, 95 * 1000 - (Date.now() - started));
            if (budget > 0) { const l = await this.lookalikeStep({ budgetMs: budget }); if (l) out.lookalikes = l; }
        } catch (e) { this.log.error('look-alike watch:', e); }
        // (0.6.162) Settings → Policy → Certificate logs (off by default): one crt.sh query, once a day per label.
        try {
            const budget = Math.min(40 * 1000, 92 * 1000 - (Date.now() - started));
            if (budget >= 15 * 1000) { const c = await this.certWatchStep({ budgetMs: budget }); if (c) out.certWatch = c; }
        } catch (e) { this.log.error('certificate logs:', e); }
        // (0.6.185) Health → Cloud billing: the App Optimize reports, once a day (src/billing.js).
        try {
            const budget = Math.min(25 * 1000, 95 * 1000 - (Date.now() - started));
            if (budget >= 8 * 1000) { const b = await this.billingStep({ budgetMs: budget }); if (b) out.billing = b; }
        } catch (e) { this.log.error('cloud billing:', e); }
        // An update from Settings → Update that failed, or stopped (0.5.28): the build records it in Activity;
        // the admins are emailed here, once (the build itself can't send the email).
        try { await this.updateProblems(); } catch (e) { this.log.error('the last update\'s outcome:', e); }
        // An approved version that needs a manual install (0.5.24): noted, and the admins alerted once.
        if (this.releases) {
            try { const m = await require('./update').checkManualInstall({ cfg: this.cfg, store: this.store, releases: this.releases, cloudrun: this.cloudrun || null, alert: (t) => this.alert('update-manual', t) }); if (m) out.manualInstall = m.manual.version; }
            catch (e) { /* GitHub not reachable: the page says so */ }
        }
        // (0.6.247) The release repository token (src/release-token.js): 14 and 3 days before it expires, and when it
        // has, the admins are emailed, each once per token.
        if (this.releaseToken) {
            try { const w = await this.releaseToken.checkExpiry(); if (w) out.releaseToken = w; } catch (e) { this.log.error('the release repository token:', String(e.message || e).slice(0, 200)); }
        }
        // (0.5.53) Watches the daily renewal didn't get to (a whole domain of 10,000 mailboxes, just switched to, or
        // back): continued here each hour, with what is left of the request's time. While switched off, only the
        // mailboxes Gmail hasn't yet been told to stop for are continued.
        try {
            const wl = await this.store.getState('watchLeft'), off = await this.store.getState('stopped');
            const budget = Math.min(45 * 1000, 95 * 1000 - (Date.now() - started));
            if (off) { if (off.left && budget >= 15 * 1000) out.stopping = await this.finishStopping({ budgetMs: budget }); }   // (0.6.7) switched off: never renewed here
            else if (wl && wl.left > 0 && budget >= 15 * 1000) out.watches = await this.renewWatches({ budgetMs: budget, fromQueue: true });
        } catch (e) { out.watches = { error: String(e.message || e).slice(0, 200) }; this.log.error('watches, continued:', e); }
        // (0.6.281) The quiet mailboxes' sync position, before Gmail forgets it (refreshQuietMailboxes).
        try {
            const budget = Math.min(20 * 1000, 95 * 1000 - (Date.now() - started));
            if (budget >= 5 * 1000) { const q = await this.refreshQuietMailboxes({ budgetMs: budget }); if (q) out.quietMailboxes = q; }
        } catch (e) { this.log.error('quiet mailboxes:', e); }
        // (0.6.30) The allow lists' 30-day reputation check (src/allowwatch.js): the domains due.
        try {
            const budget = Math.min(15 * 1000, 98 * 1000 - (Date.now() - started));
            if (budget >= 5 * 1000) { const w = await this.checkAllowlists({ budgetMs: budget }); if (w && w.checked) out.allowWatch = w; }
        } catch (e) { out.allowWatch = { error: String(e.message || e).slice(0, 200) }; this.log.error('allow lists\' check:', e); }
        // (0.6.73) Re-checks again, with the time the steps above didn't need: new emails are started until 95 s into the
        // request (the worker's 120 s), so one started last still finishes in time. Before, re-checks had at most 40 s an hour.
        try {
            const budget = 95 * 1000 - (Date.now() - started);
            if (budget >= 10 * 1000) { const r = await this.runRechecks({ budgetMs: budget }); if (r) out.recheckedMore = r; }
        } catch (e) { this.log.error('re-check, second pass:', e); }
        // (0.6.164) The answers log's seeding from the records answered before it existed (once, over as many hours as it needs).
        try {
            const budget = Math.min(10 * 1000, 100 * 1000 - (Date.now() - started));
            if (budget >= 3 * 1000) { const a = await this.seedAnswersLog({ budgetMs: budget }); if (a) out.answersLogSeeded = a; }
        } catch (e) { out.answersLogSeeded = { error: String(e.message || e).slice(0, 200) }; this.log.error('answers log seeding:', e); }
        const budgetMs = Math.min(30 * 1000, 108 * 1000 - (Date.now() - started));
        if (budgetMs > 0) { try { out.purged = await this.purge({ budgetMs }); } catch (e) { out.purged = { error: String(e.message || e).slice(0, 200) }; } }
        return out;
    }

    // A list that missed its download (0.5.22): an alert (Activity, and emailed to ALERT_EMAIL, the admins by
    // default), when a list newly fails, and once a day while one keeps failing; Today's "Needs attention" says
    // so until it downloads again. (A list downloading again is noted in Activity by feeds.js.)
    // (0.6.132) Lumu's incidents (src/intel/lumu.js): fetched at most every LUMU_EVERY_MS for the whole installation, after a
    // Gmail notification (server.js) and with the hourly job; no Cloud Scheduler job of its own (the installation keeps to the
    // 3 free ones). A domain Lumu adds: delivered mail linking to it, from it or asking for replies to it is checked again
    // (recheckFromLists), and the first of those re-checks run now, within RECHECK_NOW_MS. Off, or without a key: nothing.
    // (0.6.140) Google's Safe Browsing lists (src/intel/sbupdate.js): what changed, downloaded at most every 30 minutes (or
    // Google's wait) for the whole installation, with the hourly job and after Gmail notifications (server.js). Off: nothing.
    async sbListsStep({ force = false } = {}) {
        const L = this.intel && this.intel.sbLists;
        if (!L || !this.cfg.safeBrowsing) return null;
        if (!force && this._sbListsNext && this.now() < this._sbListsNext) return null;   // (no store read for most notifications)
        const st = await this.store.getState('sbLists').catch(() => null);
        this._sbListsNext = Math.max((st && st.nextAt) || 0, this.now() + 60 * 1000);
        if (!force && st && st.nextAt && this.now() < st.nextAt) return null;
        const out = await L.update({ force });
        const s = await this.store.getState('sbLists').catch(() => null);
        this._sbListsNext = (s && s.nextAt) || this.now() + 60 * 1000;
        return out;
    }
    async lumuStep({ force = false } = {}) {
        if (!this.cfg.lumu || !this.intel || !this.intel.feeds || !this.intel.keys || !this.intel.keys.lumu) return null;
        const every = require('./intel/lumu').LUMU_EVERY_MS;
        if (!force && this._lumuAt && this.now() - this._lumuAt < every) return null;   // (no store read for most notifications)
        const last = Number(await this.store.getState('lumuAttemptedAt').catch(() => 0)) || 0;
        this._lumuAt = Math.max(last, this._lumuAt || 0);
        if (!force && this.now() - last < every) return null;
        this._lumuAt = this.now();
        await this.store.setState('lumuAttemptedAt', this.now());
        if (!(await this.intel.keys.lumu.get().catch(() => null))) return { skipped: 'no key' };
        const out = await this.intel.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
        try { await this.listsAlert(out.feeds); } catch (e) { this.log.error('Lumu, alert:', e); }
        const added = takeAdded(out);
        if (added.length) {
            try { out.recheck = await this.recheckFromLists(added); } catch (e) { out.recheck = { error: String(e.message || e).slice(0, 200) }; this.log.error('Lumu, re-check:', e); }
            try { const r = await this.runRechecks({ budgetMs: 20 * 1000 }); if (r) out.rechecked = r; } catch (e) { this.log.error('Lumu, re-check now:', e); }
        }
        return out;
    }
    // (0.6.170) Settings → Lumu → History: an admin removes an entry (it stops counting everywhere within 30 minutes, at the
    // lists' next reload; this instance at once), or puts a removed one back (it counts again, and delivered mail is looked
    // through for it). The lists are written again from the history, without asking Lumu. Noted in Activity.
    async lumuHistoryChange(action, value, by) {
        const h = this.intel && this.intel.lumuHistory;
        if (!h || !this.intel.feeds) return { error: 'Lumu isn\'t available here.', status: 409 };
        const v = String(value || '').trim().toLowerCase().slice(0, 260);
        const r = action === 'restore' ? await h.restore(v) : await h.remove(v, by);
        if (!r) return { error: 'That entry isn\'t in Lumu\'s history.', status: 404 };
        if (r.already) return { changed: false };
        const out = await this.intel.feeds.sync({ only: ['lumu', 'lumuips'], force: true, storedOnly: true });
        await this.adminNotice('settings', action === 'restore' ? `${by} put ${v} back on Lumu's history: it counts again.` : `${by} removed ${v} from Lumu's history: it no longer counts (a new Lumu incident naming it brings it back).`);
        const added = takeAdded(out);
        if (added.length) { try { await this.recheckFromLists(added); } catch (e) { this.log.error('Lumu history, re-check:', e); } }
        return { changed: true, kind: r.kind };
    }
    async listsAlert(results) {
        const failed = (results || []).filter(r => r.error);
        if (!failed.length) return false;
        const last = Number(await this.store.getState('listsAlertAt')) || 0;
        if (!failed.some(r => r.newly) && this.now() - last < DAY) return false;
        await this.store.setState('listsAlertAt', this.now());
        const n = failed.length;
        await this.alert('list-download', `${n === 1 ? 'A phishing list' : `${n} phishing lists`} missed ${n === 1 ? 'its' : 'their'} download: ${failed.map(r => `${r.name} (${r.error})`).join('; ')}. `
            + `The previous copy is still used, and the download is tried again every 3 hours. Dashboard: Settings → About shows each list's state, with a Re-check button.`);
        return true;
    }
    // An update from Settings → Update that failed, or still runs after update.js's RUNNING_MS: emailed once
    // per update (whichever instance first), the text returned.
    async updateProblems() {
        const up = await this.store.getState('update');
        if (!up || !up.at) return null;
        const stalled = ['requested', 'building'].includes(up.phase) && this.now() - up.at > require('./update').RUNNING_MS;
        if (up.phase !== 'failed' && !stalled) return null;
        if (!(await this.store.setStateIfUnset(`updateProblemEmailed-${up.at}`, { at: this.now() }))) return null;
        const text = up.phase === 'failed'
            ? `The update from ${up.from || 'the installed version'} to ${up.version} failed: ${up.message || 'it stopped'}. Nothing changed, unless the deploy stopped half-way (then bash deploy/rollback.sh goes back). Cloud Build's history has the log (tag spruce-update).`
            : `The update to ${up.version} asked for by ${up.by || 'an admin'} didn't finish within 45 minutes. Cloud Build's history (tag spruce-update) says why; Settings → Update shows it too.`;
        // (a failed one is already in Activity, recorded by the build: emailed only; a stalled one is recorded too)
        if (up.phase === 'failed') { if (this.log.warn) this.log.warn(JSON.stringify({ severity: 'WARNING', spruceAlert: 'update-failed', message: text })); }
        else await this.alert('update-failed', text);
        return text;
    }
    // An admin's "Re-check" (Settings → About): every list that missed its download, or isn't up to date, is
    // downloaded again now; one downloaded within the day is left as it is (the projects publish them for free).
    async recheckLists(by) {
        if (!this.intel || !this.intel.feeds) return { error: 'The phishing lists are off (PHISHING_LISTS=off).', status: 400 };
        const out = await this.intel.feeds.sync({ retryFailed: true });
        // What the downloads added: delivered mail that has it is checked again (0.5.35), some now, the rest
        // at the next hourly run.
        const added = takeAdded(out);
        if (added.length) {
            try { if (await this.recheckFromLists(added)) await this.runRechecks({ budgetMs: 20 * 1000 }); }
            catch (e) { this.log.error('re-check:', e); }
        }
        const got = out.feeds.filter(r => r.count != null), failed = out.feeds.filter(r => r.error);
        await this.store.addEvent({ kind: 'lists', admin: true, text: `${by} re-checked the phishing lists: ${got.length ? `${got.map(r => r.name).join(', ')} downloaded` : 'none needed a download'}${failed.length ? `; ${failed.map(r => r.name).join(', ')} still missed ${failed.length === 1 ? 'its' : 'their'} download` : ''}.` });
        return { feeds: out.feeds, recovered: out.recovered || [], lists: await this.intel.feeds.status() };
    }

    // --- Re-checking delivered mail (0.5.35) ----------------------------------------------------------
    // Delivered mail is checked again, in full (the same rules, AI, lists and brakes as on arrival), when
    //   - a phishing list's daily download adds a site or a sender that an email of the last RECHECK_DAYS
    //     days has (found by its hashes, src/recheck.js), in every mailbox that got a copy;
    //   - an email found suspicious on arrival (not moved) is an hour old, and again when a day old: a
    //     site too new to be on a list or blocked by Safe Browsing often is by then;
    //   - (0.5.51) the look-alike watch finds a new domain imitating the district's, or an admin marks one a
    //     threat: the emails of the last RECHECK_DAYS days from it, asking for replies to it or linking to it;
    //   - (0.5.51) an update changes how email is checked (package.json checksLevel raised; an update that
    //     only changes the dashboard, wording or documentation doesn't): the mail delivered in the last
    //     RECHECK_AFTER_UPDATE_HOURS that is still in the Inbox, newest first (checksUpdate).
    // What the check says now is done as on arrival: moved to Spam (enforce mode, through the brakes),
    // recorded as "would move" (monitor mode), or recorded as suspicious. Never moved: an email no longer
    // in the Inbox (its reader archived, deleted or reported it), one an admin released or marked, one its
    // reader put in the Inbox themselves. Each is on the dashboard (Mail → Found later) with who got it,
    // whether they had opened it and, with Settings → Link clicks on, what Gmail's logs say they did; the
    // admins are alerted.
    async queueRechecks(items) {
        if (!items || !items.length) return 0;
        const q = (await this.store.getState('recheckQueue')) || [];
        const have = new Set(q.map(x => `${x.user}|${x.id}`));
        let n = 0, bytes = q.reduce((a, x) => a + JSON.stringify(x).length + 8, 0);
        for (const it of items) {
            const k = `${it.user}|${it.id}`;
            if (have.has(k) || q.length >= RECHECK_QUEUE_MAX) continue;
            const entry = Object.assign({ queuedAt: this.now() }, it, typeof it.site === 'string' ? { site: it.site.slice(0, RECHECK_SITE_CHARS) } : {});
            const size = JSON.stringify(entry).length + 8;
            if (bytes + size > RECHECK_QUEUE_BYTES) break;
            bytes += size; have.add(k); q.push(entry); n++;
        }
        if (n) await this.store.setState('recheckQueue', q);
        return n;
    }
    // The new entries of the lists' downloads ([{ name, kind, entries }]): the delivered emails that have
    // one, queued.
    async recheckFromLists(added) {
        if (!this.cfg.recheck) return null;
        const lists = (added || []).filter(a => a && a.entries && a.entries.length);
        if (!lists.length) return null;
        const want = lookFor(spruce.load(), lists);
        if (!want.size) return null;
        const hits = await this.store.findIndexed([...want.keys()], this.now() - this.cfg.recheckDays * DAY, RECHECK_FIND_MAX);
        const items = hits.map(h => {
            const w = (h.ix || []).map(x => want.get(x)).find(Boolean) || {};
            return { user: h.user, id: h.id, receivedAt: h.receivedAt || null, source: w.source || 'lists', site: String(w.site || '').slice(0, 200), list: w.list || '' };
        });
        return { entries: want.size, found: hits.length, queued: await this.queueRechecks(items) };
    }
    // Suspicious mail (recorded, not moved) an hour old, and again a day old: queued.
    async queueLaterChecks() {
        if (!this.cfg.recheck) return 0;
        const now = this.now();
        // (0.6.7) Two short windows, each read on its own: an hour old (up to 6 h, for runs missed) and a day old (up to
        // 30 h). Before, one read of the last 50 hours, newest first, at most 3,000: past that, the day-old round was
        // never reached, and a gone email was asked for again every hour for two days.
        const [hourOld, dayOld] = await Promise.all([this.store.listRecords({ sinceMs: now - 6 * HOUR, untilMs: now - HOUR, limit: 3000 }),
            this.store.listRecords({ sinceMs: now - 30 * HOUR, untilMs: now - DAY, limit: 3000 })]);
        // (0.6.128) And mail that would be moved (monitor mode, or held) only because a link one letter from a brand's couldn't be
        // vouched for: a lookup (the domain's age, Cloudflare Security) didn't answer (network.js checks.typoUnvouched). The
        // second look can settle it. Moved mail isn't: an admin releases it.
        const open = (r) => (r.action === 'flag' || (r.action === 'would-move' && !!(r.checks && r.checks.typoUnvouched))) && r.state === 'inbox' && !reviewed(r) && !r.recheck;
        const due = [...hourOld.filter(r => open(r) && (r.laterChecks || 0) === 0), ...dayOld.filter(r => open(r) && (r.laterChecks || 0) <= 1)];
        return this.queueRechecks(due.slice(0, 1000).map(r => ({ user: r.user, id: r.messageId, receivedAt: r.receivedAt || null, source: 'later', round: (r.laterChecks || 0) + 1 })));
    }
    // (0.5.51) After an update that changes how email is checked. state/checksLevel: the level last run
    // ({ level, version, at }); none yet (this version's first run): recorded, nothing checked again.
    // A higher level starts a sweep (state/updateRecheck: { level, version, since, until, boundary, queued,
    // max, startedAt, doneAt }) of the "checked" markers of the mail delivered since RECHECK_AFTER_UPDATE_HOURS
    // before it, still in the Inbox (only those keep re-check hashes), newest first: each hourly run queues
    // the next ones as the queue has room, up to RECHECK_AFTER_UPDATE_MAX. Mail that arrived after this
    // instance started was judged by this version already: not taken. A lower level (a version rolled back)
    // is recorded, nothing checked again.
    // (0.6.92) Once, after the update: re-checked copies still waiting in Review whose email an admin had already answered
    // Phishing or Spam on another copy (or whose campaign was confirmed) get that answer, as a re-check now gives it. Before
    // 0.6.92 a re-check recorded such a copy unanswered, so it waited in Review. A copy whose email was marked safe stays:
    // the re-check found it phishing after that answer, which is the admins' to weigh. Records of the last 35 days; written
    // once (state answeredCopiesSweep).
    async answerRecheckedCopies() {
        if (await this.store.getState('answeredCopiesSweep')) return null;
        const recs = await this.store.listRecords({ sinceMs: this.now() - 35 * DAY, limit: 20000 });
        const waiting = recs.filter(r => r.recheck && !r.markedBy && !r.unclear && r.falseAlarm == null && !r.userReported && ['move', 'would-move', 'flag'].includes(r.action) && r.campaign);
        const answeredBy = new Map();   // campaign → answered copies
        for (const r of recs) if (r.campaign && r.markedBy && !r.unclear && r.falseAlarm != null) { const l = answeredBy.get(r.campaign) || []; l.push(r); answeredBy.set(r.campaign, l); }
        let n = 0;
        for (const r of waiting) {
            let ans = null;
            const cs = await this.store.getCampaign(r.campaign).catch(() => null);
            if (cs && cs.decision === 'confirmed') ans = { spam: false, by: cs.decidedBy || 'an admin' };
            else {
                const copies = answeredBy.get(r.campaign) || [];
                // The same email (fingerprint); a record kept before re-checks wrote one: every answered copy of its campaign agreeing.
                const same = r.fingerprint ? copies.filter(c => c.fingerprint === r.fingerprint) : copies;
                const kinds = new Set(same.map(c => c.falseAlarm === true ? 'safe' : c.spam ? 'spam' : 'phishing'));
                if (same.length && kinds.size === 1 && !kinds.has('safe')) ans = { spam: kinds.has('spam'), by: same[0].markedBy };
            }
            if (!ans) continue;
            const m = await this.mark(r.key, false, ans.by, { move: true, quiet: true, spam: ans.spam, noRemember: true }).catch(() => null);
            if (m && m.record) { await this.store.updateRecord(r.key, { answeredFrom: 'another copy' }); n++; }
        }
        await this.store.setState('answeredCopiesSweep', { version: PKG_VERSION, at: this.now(), answered: n });
        if (n) await this.store.addEvent({ kind: 'recheck', text: `${n} re-checked email${n === 1 ? '' : 's'} waiting in Review had been answered already on another copy (Phishing or Spam): given the same answer and taken out of Review (version ${PKG_VERSION}).` });
        return { answered: n };
    }
    async checksUpdate() {
        const level = this.checksLevel(), now = this.now();
        const st = await this.store.getState('checksLevel');
        if (!st || typeof st.level !== 'number') { await this.store.setState('checksLevel', { level, version: PKG_VERSION, at: now }); return null; }
        let started = null;
        if (st.level !== level) {
            await this.store.setState('checksLevel', { level, version: PKG_VERSION, at: now, previous: st.level });
            const hours = this.cfg.recheckAfterUpdateHours, max = this.cfg.recheckAfterUpdateMax;
            if (level > st.level && this.cfg.recheck && hours > 0 && max > 0) {
                const until = Math.min(now, PROCESS_STARTED);
                started = { level, version: PKG_VERSION, since: until - hours * HOUR, until, boundary: [], queued: 0, max, startedAt: now, doneAt: null };
                await this.store.setState('updateRecheck', started);
                // (0.6.109) A new update's re-check is counted on its own on Today (from now): the batch under way is ended
                // here, so Today doesn't show it as the one started days ago (and an admin stopped).
                const p0 = await this.store.getState('recheckProgress');
                if (p0 && !p0.endedAt) await this.store.setState('recheckProgress', Object.assign({}, p0, { endedAt: now }));
                // (0.6.95) An earlier update's re-check still waiting doesn't pile up under this one: its emails older than this
                // one's window are dropped (the newer ones are checked by this one); the lists' and look-alikes' stay.
                const q0 = (await this.store.getState('recheckQueue')) || [];
                const kept = q0.filter(it => it.source !== 'update' || (it.receivedAt && it.receivedAt >= started.since));
                if (kept.length !== q0.length) await this.store.setState('recheckQueue', kept);
                await this.store.addEvent({ kind: 'recheck', text: `Version ${PKG_VERSION} changes how email is checked: the mail delivered in the last ${hours} hours that is still in the Inbox is being checked again, newest first (at most ${max.toLocaleString('en-US')} emails).` });
            } else if (level > st.level) {
                await this.store.addEvent({ kind: 'recheck', text: `Version ${PKG_VERSION} changes how email is checked; delivered mail isn't checked again (${this.cfg.recheck ? 'RECHECK_AFTER_UPDATE_HOURS or RECHECK_AFTER_UPDATE_MAX is 0' : 're-checking delivered mail is off'}).` });
            }
        }
        const sw = started || await this.store.getState('updateRecheck');
        if (!sw || sw.doneAt || !this.cfg.recheck) return started ? { started: true } : null;
        // (0.6.109) Stopped by an admin after it started (a write that raced the stop left it open): it adds nothing more.
        const stopAt = started ? 0 : await this.updateStopAt();
        if (stopAt && stopAt >= (Number(sw.startedAt) || 0)) {
            await this.store.setState('updateRecheck', Object.assign({}, sw, { doneAt: stopAt }));
            return null;
        }
        const q = (await this.store.getState('recheckQueue')) || [];
        const room = Math.min(RECHECK_QUEUE_MAX - q.length, UPDATE_QUEUE_STEP, sw.max - sw.queued);
        if (room <= 0) {
            if (sw.queued >= sw.max) { sw.doneAt = now; await this.store.setState('updateRecheck', sw); }
            return { version: sw.version, queued: 0, total: sw.queued, done: !!sw.doneAt };
        }
        // Newest first; the emails at the boundary's exact time already taken are left out (copies of one
        // email often arrive in the same millisecond).
        const boundary = new Set(sw.boundary || []);
        const got = await this.store.listIndexedSince(sw.since, sw.until, room + boundary.size);
        const fresh = got.filter(g => !boundary.has(`${g.user}|${g.id}`)).slice(0, room);
        const n = await this.queueRechecks(fresh.map(g => ({ user: g.user, id: g.id, receivedAt: g.receivedAt || null, source: 'update', version: sw.version })));
        sw.queued += n;
        if (got.length < room + boundary.size || !fresh.length) sw.doneAt = now;
        else {
            const last = fresh[fresh.length - 1].receivedAt;
            const at = fresh.filter(g => g.receivedAt === last).map(g => `${g.user}|${g.id}`);
            sw.boundary = (last === sw.until ? [...boundary, ...at] : at).slice(-5000);
            sw.until = last;
        }
        await this.store.setState('updateRecheck', sw);
        return { version: sw.version, queued: n, total: sw.queued, done: !!sw.doneAt };
    }
    // The queue, RECHECK_PARALLEL at a time, until budgetMs is spent (the rest at the next hourly run).
    // An email whose check fails is tried again (3 tries in all).
    async runRechecks({ budgetMs = RECHECK_BUDGET_MS } = {}) {
        const started = Date.now(), runAt = this.now();
        const stopAt = await this.updateStopAt();
        const read = (await this.store.getState('recheckQueue')) || [];
        // (0.6.109) An update's emails an admin stopped (put back by a run under way at the stop): dropped, never checked.
        const queue = read.filter(it => !this.stoppedUpdateItem(it, stopAt));
        if (queue.length !== read.length) await this.store.setState('recheckQueue', queue);
        if (!queue.length) {
            // (0.6.100) A batch left open by an emptied queue (an admin's stop before 0.6.100) is ended here.
            const p = await this.store.getState('recheckProgress');
            if (p && !p.endedAt) await this.store.setState('recheckProgress', Object.assign({}, p, { endedAt: this.now() }));
            return null;
        }
        const results = [], retry = [];
        // (0.6.73) RECHECK_PARALLEL at a time, each slot taking the next email as soon as its own is done (before, a batch of 12
        // waited for its slowest email: about 24 emails an hour were checked). No email is started once budgetMs is spent.
        let taken = 0, slowestMs = 0;
        const snap = timing.snapshot();
        await pool(queue, RECHECK_PARALLEL, async (it) => {
            taken++;
            const t0 = Date.now();
            const out = await this.recheckSlots.run(() => { timing.note('Waiting for a free slot', Date.now() - t0); return timing.counted(() => timing.timed('One email, in all', () => this.recheckMessage(it))); }).catch(e => {
                this.log.error(`re-check ${it.user} ${it.id}:`, e);
                if ((it.tries || 1) < 3) retry.push(Object.assign({}, it, { tries: (it.tries || 1) + 1 }));
                return { item: it, outcome: 'error', error: String((e && e.message) || e).slice(0, 200) };
            });
            slowestMs = Math.max(slowestMs, Date.now() - t0);
            results.push(out);
        }, () => Date.now() - started >= budgetMs);
        // (0.6.109) Written back from the queue as it is now, not as it was read before the run: an admin's stop during the run
        // (and anything queued meanwhile) stands. The emails this run took are taken out; the failed ones go back for another try.
        const keyOf = (it) => `${it.user}|${it.id}`;
        const took = new Set(queue.slice(0, taken).map(keyOf));
        const stopNow = await this.updateStopAt({ fresh: true });
        const now0 = (await this.store.getState('recheckQueue')) || [];
        const rest = now0.filter(it => !took.has(keyOf(it)) && !this.stoppedUpdateItem(it, stopNow));
        const have = new Set(rest.map(keyOf));
        const left = rest.concat(retry.filter(it => !have.has(keyOf(it)) && !this.stoppedUpdateItem(it, stopNow))).slice(0, RECHECK_QUEUE_MAX);
        await this.store.setState('recheckQueue', left);
        await this.recheckReport(results);
        const count = (o) => results.filter(r => r.outcome === o).length;
        try { await this.recheckProgressAdd(results, left.length, { ms: Date.now() - started, slowestMs, steps: timing.since(snap), runAt }); } catch (e) { this.log.error('re-check progress:', e); }
        return { checked: results.length, left: left.length, moved: count('moved'), wouldMove: count('would-move') + count('held'), notInInbox: count('not-in-inbox'), suspicious: count('flag') };
    }

    // (0.6.70) The re-checks under way, for Today (state/recheckProgress): since the queue last started filling, how many
    // emails were checked, in how many mailboxes (counted by a short hash, never kept readable), what was found, the last
    // run; ended when the queue is empty. A new batch after that starts a new count.
    // (0.6.109) A run that started before the batch ended (an admin's stop during the run) adds to that batch, which stays ended.
    async recheckProgressAdd(results, left, { ms = null, slowestMs = null, steps = null, runAt = null } = {}) {
        const now = this.now();
        let p = await this.store.getState('recheckProgress');
        const late = !!(p && p.endedAt && runAt != null && runAt < p.endedAt);
        if (!p || (p.endedAt && !late)) p = { startedAt: now, checked: 0, moved: 0, wouldMove: 0, suspicious: 0, notInInbox: 0, errors: 0, mailboxes: [], endedAt: null };
        const boxes = new Set(p.mailboxes || []);
        for (const r of results) {
            const o = r.outcome;
            p.checked++;
            if (o === 'moved') p.moved++;
            else if (o === 'would-move' || o === 'held') p.wouldMove++;
            else if (o === 'flag') p.suspicious++;
            else if (o === 'not-in-inbox') p.notInInbox++;
            else if (o === 'error') p.errors++;
            const user = r.item && r.item.user;
            if (user && boxes.size < RECHECK_MAILBOXES_KEPT) boxes.add(crypto.createHash('sha256').update(`spruce-box|${user}`).digest('hex').slice(0, 10));
        }
        p.mailboxes = [...boxes];
        // (0.6.73) The last run, and the last hour's runs together (the hourly job runs the queue twice: Today's "per hour").
        const hourAgo = now - HOUR;
        const recent = (p.runs || []).filter(r => r.at > hourAgo).concat([{ at: now, checked: results.length, ms }]).slice(-6);
        p.runs = recent;
        // (0.6.77) steps: where the run's time went (src/timing.js), the slowest first.
        // (0.6.78) And what became of each email of the run, with why the ones that failed did (in plain words, never an
        // address): 22 of 24 emails fetched in a run once went no further than Gmail.
        const outcomes = {}, errorKinds = {};
        for (const r of results) {
            outcomes[r.outcome] = (outcomes[r.outcome] || 0) + 1;
            if (r.outcome === 'error') { const k = recheckErrorKind(r.error); errorKinds[k] = (errorKinds[k] || 0) + 1; }
        }
        p.lastRun = Object.assign({ at: now, checked: results.length, ms, slowestMs, outcomes }, Object.keys(errorKinds).length ? { errorKinds } : {}, steps && steps.length ? { steps } : {});
        p.perHour = recent.reduce((a, r) => a + r.checked, 0);
        if (!left && !p.endedAt) p.endedAt = now;
        await this.store.setState('recheckProgress', p);
        return p;
    }
    // (0.6.70) Today's "Re-checking delivered mail": what waits (emails, mailboxes, why), what was done (above), and the
    // update sweep. Nothing readable about a mailbox or an email.
    // (0.6.95) An admin stops the re-check after an update (Today): the update's emails still waiting are dropped and no more
    // are added; the re-checks a phishing list, a look-alike or the second look queued go on.
    // (0.6.109) The stop is also kept on its own (state/updateRecheckStop: { at, by, version, level }), written by nothing else:
    // an hourly run already under way when the admin stopped wrote its queue (read before the stop) back afterwards, and an
    // update's step could write its sweep back unstopped, so the update's emails came back. Now every run drops the update
    // emails queued before the stop, and the sweep the stop was for adds none (a later update's re-check is a new one).
    async stopUpdateRecheck(by) {
        const sw = await this.store.getState('updateRecheck');
        const stopAt = this.now();
        await this.store.setState('updateRecheckStop', { at: stopAt, by, version: (sw && sw.version) || null, level: (sw && sw.level) || null });
        this._updateStop = null;
        const q = (await this.store.getState('recheckQueue')) || [];
        const kept = q.filter(it => it.source !== 'update');
        const dropped = q.length - kept.length;
        await this.store.setState('recheckQueue', kept);
        if (sw && !sw.doneAt) await this.store.setState('updateRecheck', Object.assign({}, sw, { doneAt: stopAt, stoppedBy: by }));
        // (0.6.100) Nothing else waiting: the batch under way ends here (only a run that checks emails ended it, and an empty
        // queue never runs, so Today kept showing "Re-checking delivered mail" after the stop).
        const p = kept.length ? null : await this.store.getState('recheckProgress');
        if (p && !p.endedAt) await this.store.setState('recheckProgress', Object.assign({}, p, { endedAt: this.now(), stoppedBy: by }));
        await this.store.addEvent({ kind: 'recheck', text: `${by} stopped the re-check after an update${sw && sw.version ? ` (version ${sw.version})` : ''}: ${dropped.toLocaleString('en-US')} email${dropped === 1 ? '' : 's'} still waiting won't be checked again. The re-checks for the phishing lists and look-alikes go on. A later update that changes how email is checked starts a new re-check of its own (Settings → Policy → Re-check after an update: Off turns them off).` });
        return { ok: true, dropped };
    }
    // (0.6.109) When an admin last stopped an update's re-check (0: never), read at most every 30 s (fresh: read now).
    async updateStopAt({ fresh = false } = {}) {
        const c = this._updateStop;
        if (!fresh && c && this.now() - c.read < 30 * 1000) return c.at;
        const st = await this.store.getState('updateRecheckStop').catch(() => null);
        const at = (st && Number(st.at)) || 0;
        this._updateStop = { at, read: this.now() };
        return at;
    }
    // An update's email queued before that stop: dropped wherever the queue is read.
    stoppedUpdateItem(it, stopAt) { return !!stopAt && it && it.source === 'update' && (Number(it.queuedAt) || 0) <= stopAt; }
    async recheckStatus() {
        const [queue, p, sw] = await Promise.all([this.store.getState('recheckQueue'), this.store.getState('recheckProgress'), this.store.getState('updateRecheck')]);
        const q = queue || [];
        const bySource = {};
        for (const it of q) bySource[it.source || 'lists'] = (bySource[it.source || 'lists'] || 0) + 1;
        const waiting = new Set(q.map(it => it.user));
        // (0.6.100) An empty queue with a batch still open (stopped before 0.6.100 fixed the stop): ended at its last run.
        const openEmpty = p && !p.endedAt && !q.length;
        const stoppedBy = (p && p.stoppedBy) || (openEmpty && sw && sw.stoppedBy) || null;
        const progress = p ? { startedAt: p.startedAt, endedAt: p.endedAt || (openEmpty ? (sw && sw.doneAt) || (p.lastRun && p.lastRun.at) || this.now() : null), stoppedBy, checked: p.checked || 0, moved: p.moved || 0, wouldMove: p.wouldMove || 0, suspicious: p.suspicious || 0,
            notInInbox: p.notInInbox || 0, errors: p.errors || 0, mailboxes: (p.mailboxes || []).length, lastRun: p.lastRun || null, perHour: p.perHour || (p.lastRun ? p.lastRun.checked : 0) } : null;
        return { on: !!this.cfg.recheck, queued: q.length, queuedMailboxes: waiting.size, bySource, progress,
            sweep: sw && sw.version ? { version: sw.version, queued: sw.queued || 0, max: sw.max || 0, startedAt: sw.startedAt || null, doneAt: sw.doneAt || null } : null,
            queueMax: RECHECK_QUEUE_MAX, perRun: RECHECK_PARALLEL };
    }

    // (0.6.67) What the checks are given for an email read again from a mailbox (a re-check, a reader's report): the same as
    // on arrival, in one place, so a new input reaches every path that judges stored mail.
    async analyzeCtx(user, msg, facts, { trusted, firstTime }) {
        const campaignKey = campaignOf((facts.senderAddress.split('@')[1] || '').toLowerCase(), facts.subject, user).key;
        const [allowLinkDomains, colleagues, lookalikes, brandSenders, threadInfo0, standingDoc, recipients] = await Promise.all([this.allowLinkDomainsNow(), this.colleagueNames(), this.lookalikeMap(), this.brandSenderSet(), this.threadInfoOf(user, msg.threadId, facts),
            this.standingDocFor(facts), this.copiesSoFar(campaignKey, this.dayOf(this.now())).catch(() => null)]);
        const threadInfo = threadInfo0 && this.threadUnknown(user, facts) ? null : threadInfo0;   // (0.6.96, 0.6.97)
        return { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), historySince: await this.historySince(), mailbox: user, orgDomains: this.cfg.orgDomains, allowLinkDomains, trusted, firstTime, intel: this.intel, colleagues, isTrusted: (a) => isAllowed(this.cfg, a), classroom: await this.classroomContext(), follow: this.linkFollower(), mailRecords: this.mailRecordsReader(), selfNameHash: this.selfNameHash(user), aiInside: this.aiReadsInside(), lookalikes, brandSenders,
            threadSize: threadInfo ? threadInfo.size : null, extraFacts: this.arrivalFacts(msg, facts, threadInfo, recipients), standingDoc, now: this.now(),
            correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache };
    }
    // One email checked again (item: { user, id, source: 'lists'|'lookalike'|'update'|'later', site, list, round, version }).
    async recheckMessage(item) {
        const { user, id } = item;
        const key = recordKey(user, id), now = this.now();
        const before = await timing.timed('Record read', () => this.store.getRecord(key));
        // A decision already made stands: moved or released, an admin's mark, the reader's own choice, a
        // re-check that already moved it or would; (0.6.59) promotional mail an admin kept in Review → Promotional.
        // (A copy held by a brake waits for the admins: the brake's resume on Today, or the campaign's decision
        // on Mail → Campaigns.) Reviewed mail is never judged again, by an update's re-check or any other.
        if (before && (before.state !== 'inbox' || reviewed(before) || (before.recheck && before.recheck.outcome !== 'flag'))) return { item, outcome: 'skipped' };
        let msg;
        try { msg = await timing.timed('Gmail fetch', () => this.gmail.raw(user, id)); }
        catch (e) { if (e instanceof GoogleApiError && e.status === 404) return { item, outcome: 'gone' }; throw e; }
        if (!msg || !msg.raw || !msg.raw.length || isSummary(msg.raw)) return { item, outcome: 'gone' };
        const labels = msg.labelIds || [];
        const where = labels.includes('INBOX') ? 'inbox' : labels.includes('SPAM') ? 'spam' : labels.includes('TRASH') ? 'trash' : 'archived';
        // Opened: Gmail's UNREAD label is gone (its reader opened it, or marked it read).
        const opened = !labels.includes('UNREAD');
        const facts = await this.withDmarcException(await timing.timed('Reading the email', () => readMessage(msg.raw, { ownDomains: this.cfg.orgDomains })));
        if (ownSentCopy(user, msg, facts)) return { item, outcome: 'skipped' };   // (its owner's own sent mail: 0.6.3)
        if (await this.trainingOf(facts)) return { item, outcome: 'skipped' };   // (a phishing-training email: 0.5.44)
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        // A new sender on arrival stays one (as for an admin's re-scan); unknown for mail not recorded then.
        const firstTime = before ? (before.arrival ? !!before.arrival.firstTime : (before.signals || []).some(x => x && x.kind === 'first-time')) : false;
        // (0.6.77) A re-check after an update may use lookup answers up to 6 hours old (Safe Browsing's clean answers,
        // Spamhaus): it is about the service's new checks, not about lists that changed since.
        const ctx = await timing.timed('Lists and thread (context)', () => this.analyzeCtx(user, msg, facts, { trusted: allowlisted && verified, firstTime }));
        // (0.6.111) A re-check because a list changed, a look-alike was found, or an hour or a day passed follows links afresh
        // (Settings → Policy → Follow links): a link's destination can be switched after the email arrived.
        const result = await timing.timed('Checks (all)', () => analyze(facts, Object.assign(ctx, { staleOk: item.source === 'update', followFresh: item.source !== 'update' })));
        result.allowlistedUnverified = allowlisted && !verified;
        result.gmailPromotions = (msg.labelIds || []).includes('CATEGORY_PROMOTIONS') || undefined;
        await this.applySpamMemory(user, facts, result);
        // (0.6.82) As on arrival: a sender on Trusted senders whose domain the 30-day check suspended is said so.
        result.allowSuspended = await this.allowSuspendedFor((facts.senderAddress.split('@')[1] || '').toLowerCase());
        await this.selfProof(user, facts, result);
        let decision = this.withTrustNote(decide(result, this.cfg, { brake: await this.brakeOn() }), result);
        // (0.6.76) Sender standing, as on arrival: a re-check doesn't move what standing keeps in Review.
        if (!(before && before.userPlaced)) ({ decision } = await this.applyStanding(facts, result, decision, { relay: !!platformNotification(facts, this.cfg.orgDomains), now }).catch(() => ({ decision })));
        const was = before ? before.action : 'none';
        if ((RECHECK_RANK[decision.action] || 0) <= (RECHECK_RANK[was] || 0)) {
            if (before && item.source === 'later') await this.store.updateRecord(key, { laterChecks: (before.laterChecks || 0) + 1, laterCheckAt: now });
            return { item, outcome: 'unchanged', action: decision.action };
        }
        const senderDomain = (facts.senderAddress.split('@')[1] || '').toLowerCase();
        const campaign = campaignOf(senderDomain, facts.subject, user);
        const campaignLabel = this.cfg.storeSubjects ? campaign.label : senderDomain;
        // (0.6.92) An email an admin already answered isn't put back in Review: marked safe (a remembered answer, a released
        // campaign, or another copy marked safe), it is left as it is, unless the re-check found strong evidence (a phishing
        // list, a dangerous link) the answer didn't know; answered Phishing or Spam on another copy (or its campaign confirmed),
        // this copy gets the same answer and is moved as that answer would move it.
        const fingerprint = remember.fingerprintOf(facts, user);
        result.fingerprint = fingerprint;   // (kept on the record, as on arrival)
        result.nearPrint = nearCopy.nearPrintOf(facts, user, spruce.load());   // (0.6.159)
        const earlier = await this.earlierAnswerOf(fingerprint, campaign.key, { result, verified, sender: facts.senderAddress, receivedAt: Number(msg.internalDate) || facts.date || 0 }).catch(() => null);
        const auto0 = earlier && earlier.safe ? null : await this.autoAnswerOf(result, verified, decision, campaign.key).catch(() => null);
        // (0.6.159) A near copy of an email answered Phishing or Spam gets that answer, as another copy's answer does (below); its
        // reader's own placing in the Inbox stands.
        const nearHard = auto0 && auto0.answer && auto0.answer !== 'safe' && !(before && before.userPlaced) ? auto0 : null;
        const auto = auto0 && !(auto0.answer && auto0.answer !== 'safe') ? auto0 : null;
        const strongNow = result.strong || (result.links || []).some(l => l.severity === 'danger');
        if (((earlier && earlier.safe) || auto) && !strongNow) return { item, outcome: 'answered', action: decision.action };
        const answer0 = earlier && !earlier.safe ? earlier : nearHard;
        // (0.6.176) Answered Safe by the service itself, and nothing strong found now: the answer stands.
        if (autoOnly(before) && before.falseAlarm === true && !strongNow && !answer0) return { item, outcome: 'answered', action: decision.action };
        const answer = earlier && !earlier.safe ? earlier : nearHard ? { safe: false, spam: nearHard.answer === 'spam', by: nearHard.by, near: nearHard } : null;
        if (answer && (decision.action === 'flag' || decision.action === 'none')) decision = Object.assign({}, decision, { action: this.cfg.mode === 'enforce' ? 'move' : 'would-move' });
        if (answer) decision = Object.assign({}, decision, { trigger: answer.spam ? 'spam' : decision.trigger === 'spam' ? 'rules' : decision.trigger, why: answer.near ? `${decision.why}; ${nearWhy(answer.near)}, so it is answered the same way` : `${decision.why}; ${answer.by} answered this email ${answer.spam ? 'Spam' : 'Phishing'} on another copy${answer.sameSender ? ' (the same sender and subject, written a little differently for each reader)' : ''}, so this copy is answered the same way` });
        let held = decision.braked ? 'brake' : null;
        if ((decision.action === 'move' || decision.action === 'would-move') && where !== 'inbox') {
            decision = { action: 'flag', trigger: decision.trigger, why: `${decision.why}; it had already left the Inbox (${WHERE_WORDS[where]}), so it wasn't moved` };
            held = null;
        } else if (decision.action === 'move') { result.senderVerified = verified; ({ decision, held } = await this.brakes(decision, result, campaign.key, campaignLabel, now)); }
        let state = 'inbox';
        // (0.6.266) Its kind label as it is now (Settings → Policy → Gmail labels): the one it had on arrival is replaced, so the
        // email carries one verdict in its mailbox (0.6.133: before, raised from suspicious, it had two).
        const kind = L.kindOfDecision(decision, result, this.cfg);
        if (decision.action === 'move') {
            await this.gmail.modify(user, id, ['SPAM', ...await this.moveLabels(user, kind)], ['INBOX']);
            state = 'moved';
        } else if (decision.action === 'would-move' && this.cfg.monitorLabel) {
            try { await this.gmail.modify(user, id, [await this.gmail.labelId(user, this.cfg.monitorLabel)], []); } catch (e) { this.log.error(`monitor label ${user} ${id}:`, e); }
        }
        const had = before ? (before.gmailLabel || (before.suspiciousLabel ? 'suspicious' : before.adultLabel ? 'adult' : null)) : null;
        let gmailLabel = had;
        if ((state === 'moved' || where === 'inbox') && had !== kind) {
            try { if (await this.setKindLabel({ user, messageId: id, gmailLabel: had, suspiciousLabel: had === 'suspicious', adultLabel: had === 'adult' || had === 'sextortion' }, kind, { save: false })) gmailLabel = L.labelFor(this.cfg, kind) ? kind : null; }
            catch (e) { this.log.error(`${kind || 'kind'} label ${user} ${id}:`, e); }
        }
        const labeled = gmailLabel === 'suspicious', adultLabeled = gmailLabel === 'adult' || gmailLabel === 'sextortion';
        const found = foundWords(item);
        decision = Object.assign({}, decision, { why: `found on a re-check (${found}): ${decision.why}` });
        const outcome = state === 'moved' ? 'moved' : decision.action === 'would-move' ? (held ? 'held' : 'would-move') : where !== 'inbox' ? 'not-in-inbox' : 'flag';
        const recheck = { at: now, source: item.source, site: item.site || null, list: item.list || null, round: item.round || null, version: item.version || null,
            before: was, beforeScore: before ? before.score : null, outcome, where, opened, movedAt: state === 'moved' ? now : null, clicks: null };
        await this.linkSitesNew(result, msg, user).catch(() => {});
        const rec = this.recordOf(user, msg, facts, result, decision, { now, campaign, campaignLabel, senderDomain, held, state, labeled });
        if (adultLabeled) rec.adultLabel = true;
        rec.gmailLabel = gmailLabel || null;
        rec.recheck = recheck;
        const answeredAs = answer ? (answer.near ? Object.assign({ answeredFrom: 'a near copy' }, autoAnswerFields(answer.near, now)) : { falseAlarm: false, spam: !!answer.spam, markedBy: answer.by, answeredFrom: 'another copy' }) : null;
        if (answeredAs) Object.assign(rec, answeredAs);
        if (item.source === 'later') rec.laterChecks = ((before && before.laterChecks) || 0) + 1;
        if (before) {
            const keep = new Set(['key', 'user', 'messageId', 'threadId', 'readHistoryId', 'processedAt', 'releasedBy', 'releasedAt', 'falseAlarm', 'markedBy', 'unclear', 'userPlaced']);
            const patch = Object.fromEntries(Object.entries(rec).filter(([k, v]) => !keep.has(k) && v !== undefined));
            if (answeredAs) Object.assign(patch, answeredAs);
            // (0.6.176) The service's own Safe answer outweighed by strong evidence found now: it is judged afresh.
            if (!answeredAs && autoOnly(before) && before.falseAlarm === true) Object.assign(patch, { falseAlarm: null, markedBy: null, spam: false, autoAnswered: null, undo: null, autoAnswerOverridden: { at: now, was: before.autoAnswered.kind || 'remembered', by: before.markedBy || null } });
            if (before.suspiciousLabel && !labeled) patch.suspiciousLabel = null;
            if (before.adultLabel && !adultLabeled) patch.adultLabel = null;
            patch.arrival = before.arrival || { at: before.processedAt, score: before.score, status: before.status, action: before.action, firstTime,
                ai: before.ai && typeof before.ai.probability === 'number' ? { probability: before.ai.probability, model: before.ai.model || null } : null,
                ...(before.ver ? { ver: before.ver } : {}), signs: training.signsOf(before.signals), ...(before.judgedBy ? { judgedBy: before.judgedBy } : {}) };
            await timing.timed('Record write', () => this.store.updateRecord(key, patch));
        } else {
            // Clean on arrival (nothing was recorded then): recorded now.
            rec.arrival = { at: rec.receivedAt, action: 'none' };
            await timing.timed('Record write', () => this.store.saveRecord(rec));
        }
        await this.count(this.dayOf(now), state === 'moved' ? 'moved' : decision.action === 'would-move' ? 'wouldMove' : 'flagged');
        return { item, outcome, key, user, opened, where, sender: rec.sender.address, campaign: campaign.key, campaignLabel, site: item.site || '', list: item.list || '', source: item.source, version: item.version || null };
    }

    // The admins are told what a run found: an alert (emailed) when phishing had been delivered, in Activity
    // only when an email is now just suspicious.
    async recheckReport(results) {
        const bad = results.filter(r => ['moved', 'would-move', 'held', 'not-in-inbox'].includes(r.outcome));
        const sus = results.filter(r => r.outcome === 'flag');
        if (bad.length) {
            const n = (o) => bad.filter(r => r.outcome === o).length;
            const camps = [...new Set(bad.map(r => r.campaignLabel))];
            const why = [...new Set(bad.filter(r => r.source && r.source !== 'later').map(r => foundWords(r, { delivered: false })))].slice(0, 3);
            const parts = [n('moved') ? `${n('moved')} moved to Spam` : '', n('would-move') ? `${n('would-move')} would be moved (monitor mode: left in the Inbox)` : '',
                n('held') ? `${n('held')} left in the Inbox by a brake` : '', n('not-in-inbox') ? `${n('not-in-inbox')} had already left the Inbox` : ''].filter(Boolean);
            const opened = bad.filter(r => r.opened).length;
            await this.alert('recheck', `Re-checked mail: ${bad.length} ${bad.length === 1 ? 'email' : 'emails'} delivered earlier ${bad.length === 1 ? 'is' : 'are'} now found to be phishing`
                + `${why.length ? ` (${why.join('; ')})` : ''}, from ${camps.slice(0, 3).map(c => `"${c}"`).join(', ')}${camps.length > 3 ? ` and ${camps.length - 3} more` : ''}: ${parts.join(', ')}. `
                + `${opened ? `${opened} had been opened. ` : 'None had been opened. '}Who got them, when, and what Gmail's logs say they did: dashboard, Mail → Found later. More: docs/ALERTS.md, "Re-checked mail".`,
                { rechecked: bad.length });
        }
        if (sus.length) await this.store.addEvent({ kind: 'recheck', text: `Re-checked mail: ${sus.length} ${sus.length === 1 ? 'email' : 'emails'} delivered earlier ${sus.length === 1 ? 'is' : 'are'} now found suspicious and left in the Inbox (${[...new Set(sus.map(r => r.campaignLabel))].slice(0, 3).join(', ')}). Mail → Found later lists them.` });
    }

    // Settings → Link clicks (0.5.35; off by default): Gmail's logs (Admin SDK Reports API) read as an admin
    // with the Reports privilege, for each re-checked email: when its reader first opened it, and whether
    // they clicked a link in it.
    // (0.6.62) Read as DIRECTORY_ADMIN (deploy/settings.env), the account the service acts as for the directory: admin is
    // that, never stored (0.6.67).
    async clickLogs() { return Object.assign({ on: false }, await this.store.getState('clickLogs'), { admin: this.cfg.directoryAdmin || '' }); }
    // One email's events in its reader's Gmail log, from 5 minutes before it arrived: mail_event_type 15 and 16
    // (a link clicked), 7 (opened), each matched to the email by its Message-ID; the first time of each.
    // prev: the earlier check (the re-check's by default; Review's own for an email waiting there, 0.6.286), counted.
    // (0.6.293) The reads at once (before, one after another), and an open already found is not looked for again: type 7 is
    // the first open only, so what was found stays (its time too).
    async clicksOf(rec, admin, prev = rec.recheck && rec.recheck.clicks) {
        const now = this.now();
        const from = (Number(rec.receivedAt) || now - this.cfg.recheckDays * DAY) - 5 * 60 * 1000;
        const known = !!(prev && prev.checkedAt && prev.opened && prev.openedAt);
        const out = { checkedAt: now, checks: ((prev && prev.checks) || 0) + 1, clicked: false, clickedAt: null, opened: known, openedAt: known ? prev.openedAt : null, named: !!(known && prev.named) };
        const types = known ? [15, 16] : [15, 16, 7];
        const read = await Promise.all(types.map(type => this.gmail.gmailEvents(admin, rec.user, { startTime: from, endTime: now, filters: `event_info.mail_event_type==${type}`, max: 2000 })
            .then(evs => ({ type, evs }))));
        for (const { type, evs } of read) {
            for (const ev of evs) {
                if (!eventNames(ev, rec.rfc822MessageId)) continue;
                out.named = true;
                const at = Date.parse(ev.id && ev.id.time) || null;
                const t = eventType(ev) || type;
                if (t === 15 || t === 16) { out.clicked = true; if (at && (!out.clickedAt || at < out.clickedAt)) out.clickedAt = at; }
                if (t === 7) { out.opened = true; if (at && (!out.openedAt || at < out.openedAt)) out.openedAt = at; }
            }
        }
        return out;
    }
    // (0.6.293) The copies the hourly job reads Gmail's logs for, kept in state (name): { cursor, items: { key: entry } }, an
    // entry { a: when it started being followed (the re-check's time, or when it arrived; followed CLICK_FOLLOW_MS), p: when it
    // arrived, ph: 1 when answered Phishing, n: checks, t: last checked, c: 1 when a click was found }. entryOf(record) gives a
    // record's entry, or null when it isn't followed. Each run reads only the records changed since the run before
    // (listRecordsChangedSince, within scanMs; the rest the next run), so a copy is found however much mail came after it.
    // Before, the last days' newest 5,000 records were read: in a big district only the last hours, so the older copies of a
    // campaign were never read again.
    async clickWatch(name, entryOf, { scanMs }) {
        const t0 = Date.now(), now = this.now();
        const st = (await this.store.getState(name)) || {};
        const items = new Map(Object.entries(st.items && typeof st.items === 'object' ? st.items : {}));
        let cursor = Number(st.cursor) || now - CLICK_FOLLOW_MS, after = null, caughtUp = false, read = 0;
        const since = Math.max(0, cursor - CLICK_WATCH_OVERLAP);
        while (Date.now() - t0 < scanMs) {
            const page = await this.store.listRecordsChangedSince(since, CLICK_SCAN_PAGE, after);
            read += page.length;
            for (const r of page) {
                if (!r || !r.key) continue;
                const e = entryOf(r);
                if (e) items.set(r.key, e); else items.delete(r.key);
            }
            if (page.length) {
                const last = page[page.length - 1];
                after = { updatedAt: last.updatedAt || last.processedAt || 0, id: last.key };
                cursor = Math.max(cursor, after.updatedAt);
            }
            if (page.length < CLICK_SCAN_PAGE) { caughtUp = true; break; }
        }
        for (const [k, e] of items) if (!e || !(now - (Number(e.a) || 0) < CLICK_FOLLOW_MS)) items.delete(k);
        if (items.size > CLICK_WATCH_MAX) {
            const keep = [...items].sort(([, x], [, y]) => ((y.ph || 0) - (x.ph || 0)) || ((y.p || 0) - (x.p || 0))).slice(0, CLICK_WATCH_MAX);
            items.clear(); for (const [k, e] of keep) items.set(k, e);
        }
        return { items, caughtUp, read, save: () => this.store.setState(name, { cursor, items: Object.fromEntries(items), at: now, caughtUp }) };
    }
    // (0.6.293) A watch's due copies (no click found, fewer than 4 checks, none in the last 3 hours), those answered Phishing
    // first, then the newest, CLICK_PARALLEL at once within budgetMs (half of it at most for finding them): each copy's record
    // read again (an answer since can end it), then check(record) gives { clicks, clicked }. The first error stops the run.
    async followWatched(name, entryOf, check, { budgetMs, max }) {
        const started = Date.now(), now = this.now();
        const w = await this.clickWatch(name, entryOf, { scanMs: budgetMs / 2 });
        const due = (e) => !!e && !e.c && (e.n || 0) < 4 && now - (e.t || 0) >= 3 * HOUR;
        const todo = [...w.items].filter(([, e]) => due(e)).sort(([, x], [, y]) => ((y.ph || 0) - (x.ph || 0)) || ((y.p || 0) - (x.p || 0))).slice(0, max);
        let checked = 0, failed = null;
        const clicked = [];
        await pool(todo, CLICK_PARALLEL, async ([key]) => {
            try {
                const r = await this.store.getRecord(key);
                const e = r ? entryOf(r) : null;
                if (!e) { w.items.delete(key); return; }
                if (!due(e)) { w.items.set(key, e); return; }   // (Check now read it since)
                const c = await check(r);
                checked++;
                if (c.clicked) clicked.push(Object.assign({}, r, { clickedAt: c.clickedAt }));
                w.items.set(key, Object.assign({}, e, { n: c.checks || 0, t: c.checkedAt || now, c: c.clicked ? 1 : 0 }));
            } catch (err) { if (!failed) failed = err; }
        }, () => !!failed || Date.now() - started > budgetMs);
        await w.save();
        return { checked, clicked, failed, waiting: todo.length - checked, caughtUp: w.caughtUp };
    }
    // The watch entries (clickWatch): the re-checked mail's (followClicks) and Review's (followReviewClicks).
    recheckClickEntry(r) {
        if (!r || !r.rfc822MessageId || !r.recheck || !RECHECK_CLICK_OUTCOMES.includes(r.recheck.outcome)) return null;
        const c = r.recheck.clicks || {};
        return { a: Number(r.recheck.at) || 0, p: Number(r.processedAt) || 0, ph: 0, n: c.checks || 0, t: c.checkedAt || 0, c: c.clicked ? 1 : 0 };
    }
    reviewClickEntry(r) {
        if (!r || !r.rfc822MessageId || r.recheck) return null;
        const ph = answeredPhishing(r);
        if (!ph && !['moved', 'suspicious', 'reported'].includes(RQ.baseQueueOf(r, { cfg: this.cfg }))) return null;
        const c = r.clicks || {};
        return { a: Number(r.processedAt) || 0, p: Number(r.processedAt) || 0, ph: ph ? 1 : 0, n: c.checks || 0, t: c.checkedAt || 0, c: c.clicked ? 1 : 0 };
    }
    // Gmail's logs for re-checked emails: first at the hourly run (usually the one that re-checked it), then again (Google's logs can take hours)
    // every 3 hours, 4 times in all, within 3 days of the re-check, until a click is found. A click found
    // is an alert; logs that can't be read are an alert once a day.
    // (0.6.293) The re-checked copies are kept in state clickWatchRecheck (clickWatch): found however much mail came after them.
    async followClicks({ budgetMs = 15000, max = 100 } = {}) {
        const cl = await this.clickLogs();
        const reader = this.cfg.directoryAdmin;   // (0.6.62) DIRECTORY_ADMIN, as for User reports
        if (!cl.on || !reader) return null;
        const now = this.now();
        const run = await this.followWatched('clickWatchRecheck', (r) => this.recheckClickEntry(r), async (r) => {
            const c = await this.clicksOf(r, reader);
            await this.store.updateRecord(r.key, { recheck: Object.assign({}, r.recheck, { clicks: c }) });
            return c;
        }, { budgetMs, max });
        const clicked = run.clicked;
        let failed = null;
        if (run.failed) { const p = reportsProblem(run.failed, reader); failed = `${p.why} ${p.fix}`; }
        const checked = run.checked;
        await this.store.setState('clickLogsHealth', { at: now, ok: !failed, error: failed, checked });
        if (failed) await this.alertDaily('click-logs', `Gmail's logs couldn't be read for re-checked mail (Settings → Link clicks, as ${reader}, DIRECTORY_ADMIN): ${failed} More: docs/ALERTS.md, "Gmail's logs couldn't be read".`);
        if (clicked.length) {
            const who = clicked.slice(0, 5).map(r => `${r.user} (an email from ${r.sender.address}${r.clickedAt ? `, at ${new Date(r.clickedAt).toISOString().slice(0, 16).replace('T', ' ')} UTC` : ''})`);
            await this.alert('recheck-click', `A link was clicked in mail later found to be phishing: ${who.join('; ')}${clicked.length > 5 ? ` and ${clicked.length - 5} more` : ''}. Their password may have been given away: consider resetting it, ending their sessions and checking their sign-ins (Admin console). Dashboard: Mail → Found later. More: docs/ALERTS.md, "A link was clicked".`, { clicked: clicked.length });
        }
        return { checked, clicked: clicked.length, error: failed };
    }
    // (0.6.287) And in an email answered Phishing (by an admin, a moderator or a remembered answer): where a click matters most.
    // (0.6.286) Who clicked a link in an email waiting in Review (Moved, Suspicious, Reported; Settings → Link clicks on): each copy's reader's Gmail log, as
    // for the re-checked mail (clicksOf), kept on the copy's record (rec.clicks: when checked, opened and when, a link clicked
    // and when). Review shows it on the email, so an admin answering Phishing knows whose password may have been given away.
    // The waiting copies of the last REVIEW_CLICK_DAYS, newest first, each checked up to 4 times, 3 hours apart, until a click
    // is found; at most max a run, within budgetMs. Nothing is moved or alerted: Review is where it is seen.
    // (0.6.293) The copies are kept in state clickWatchReview (clickWatch), CLICK_PARALLEL read at once; the hourly job runs it
    // alongside the re-checks, with time of its own (before, it ran last, with what was left of 91 seconds: mostly nothing).
    async followReviewClicks({ budgetMs = 15000, max = 300 } = {}) {
        const cl = await this.clickLogs();
        const reader = this.cfg.directoryAdmin;
        if (!cl.on || !reader) return null;
        const run = await this.followWatched('clickWatchReview', (r) => this.reviewClickEntry(r), async (r) => {
            const c = keptClicks(r.clicks, await this.clicksOf(r, reader, r.clicks));
            await this.store.updateRecord(r.key, { clicks: c });
            return c;
        }, { budgetMs, max });
        let failed = null;
        if (run.failed) { const p = reportsProblem(run.failed, reader); failed = `${p.why} ${p.fix}`; }
        if (failed) await this.alertDaily('click-logs', `Gmail's logs couldn't be read for the emails in Review (Settings → Link clicks, as ${reader}, DIRECTORY_ADMIN): ${failed} More: docs/ALERTS.md, "Gmail's logs couldn't be read".`);
        return { checked: run.checked, clicked: run.clicked.length, error: failed };
    }
    // (0.6.286) Review's "Check now": the copies' Gmail logs read at once (at most REVIEW_CLICK_KEYS copies), whatever was found
    // before. { copies: [{ key, user, clicked, clickedAt, opened, openedAt, checkedAt }], more } or { error }.
    // (0.6.293) CLICK_PARALLEL copies at once, REVIEW_CLICK_KEYS a request; read: how many of the keys given were taken (the
    // dashboard sends the rest again), more: how many were left (before, it also counted the keys that had nothing to read).
    async reviewClicks(keys, by) {
        const cl = await this.clickLogs();
        const reader = this.cfg.directoryAdmin;
        if (!cl.on) return { error: 'Link clicks is off: an admin can turn it on in Settings → Staff reports & clicks → Link clicks.', status: 400 };
        if (!reader) return { error: 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env: Link clicks reads Gmail\'s logs as that account.', status: 400 };
        const all = [...new Set((keys || []).map(String))];
        const take = all.slice(0, REVIEW_CLICK_KEYS);
        const found = new Map();
        let failed = null;
        await pool(take, CLICK_PARALLEL, async (key) => {
            const r = await this.store.getRecord(key);
            if (!r || !r.rfc822MessageId) return;
            let c;
            try { c = keptClicks(r.clicks, await this.clicksOf(r, reader, r.clicks)); }
            catch (e) { if (!failed) failed = e; return; }
            await this.store.updateRecord(key, { clicks: c });
            found.set(key, { key, user: r.user, clicked: c.clicked, clickedAt: c.clickedAt, opened: c.opened, openedAt: c.openedAt, checkedAt: c.checkedAt });
        }, () => !!failed);
        if (failed) { const p = reportsProblem(failed, reader); return { error: `Gmail's logs couldn't be read: ${p.why} ${p.fix}`, status: 502 }; }
        const copies = take.filter(k => found.has(k)).map(k => found.get(k));
        if (copies.some(c => c.clicked)) await this.store.addEvent({ kind: 'check', text: `${by} checked Gmail's logs for an email in Review: ${copies.filter(c => c.clicked).length} of ${copies.length} ${copies.length === 1 ? 'copy' : 'copies'} with a link clicked.` });
        return { copies, read: take.length, more: all.length - take.length };
    }
    // Settings → Link clicks: on or off; Test reads the directory admin's own mailbox's log for the last day, and says
    // whether its events name the emails they are about. (0.6.62) Always read as DIRECTORY_ADMIN (deploy/settings.env):
    // an address typed on the page before is no longer used.
    async setClickLogs(on, by) {
        const a = this.cfg.directoryAdmin;
        if (on && !a) return { error: 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env: Link clicks reads Gmail\'s logs as that account.', status: 400 };
        const v = { on: !!on, by, at: this.now() };
        await this.store.setState('clickLogs', v);
        await this.adminNotice('settings', `${by} turned ${on ? `on Link clicks (Gmail's logs read as ${a}, DIRECTORY_ADMIN)` : 'off Link clicks'}.`);
        return { clickLogs: Object.assign({}, v, { admin: a }) };
    }
    // (0.6.287) The log read is the mailbox of the admin who pressed Test (one of the organization's: a mailbox that gets mail),
    // still as DIRECTORY_ADMIN: the directory account itself usually gets no mail, so "no events" proved nothing.
    async testClickLogs(by) {
        const a = this.cfg.directoryAdmin;
        if (!a) return { error: 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env: Link clicks reads Gmail\'s logs as that account.', status: 400 };
        const now = this.now();
        const byDomain = String(by || '').toLowerCase().split('@')[1] || '';
        const mailbox = by && (this.cfg.orgDomains || []).some(d => byDomain === d || byDomain.endsWith('.' + d)) ? String(by).toLowerCase() : a;
        let evs;
        try { evs = await this.gmail.gmailEvents(a, mailbox, { startTime: now - DAY, endTime: now, max: 200 }); }
        catch (e) {
            const p = reportsProblem(e, a);
            const error = `${p.why} ${p.fix}`;
            await this.store.setState('clickLogsTest', { at: now, by, admin: a, mailbox, ok: false, error, why: p.why, fix: p.fix });
            return { ok: false, error, why: p.why, fix: p.fix };
        }
        const named = evs.filter(eventHasMessageId).length;
        const t = { at: now, by, admin: a, mailbox, ok: true, events: evs.length, named };
        await this.store.setState('clickLogsTest', t);
        return t;
    }

    // --- User reports (0.6.60; Settings → User reports; off by default) -----------------------------------------------
    // When someone clicks Gmail's own "Report phishing", Google moves the email to their Spam folder and raises a "User
    // reported phishing" alert in its Alert Center, naming each email's recipient and Message-ID. Turned on (with the admin
    // whose rights read the Alert Center), each hourly run reads the new alerts and puts every reported email of a watched
    // mailbox in Review → Reported: its record (or, for an email the checks had let through, a new one: the email read and
    // checked again) gets userReported. Nothing is moved by a report (Gmail already moved it), and an admin's answer is
    // recorded as usual (Mark safe leaves it where its reader put it). State userReports: { on, admin, by, at, cursor (the
    // last alert's time), seen (the last alerts read) }; userReportsHealth, userReportsTest.
    async userReports() { return Object.assign({ on: false }, await this.store.getState('userReports'), { admin: this.cfg.directoryAdmin || '' }); }
    // (0.6.61) Whether it is on, read at most once a minute (Review shows its Reported tab only then: GET /api/review, pending).
    async userReportsOn() {
        if (!this._userReportsOn || this.now() - this._userReportsOn.at > 60000) this._userReportsOn = { at: this.now(), on: !!(await this.userReports()).on };
        return this._userReportsOn.on;
    }
    async setUserReports(on, by) {
        const was = await this.userReports();
        const a = this.cfg.directoryAdmin;
        if (on && !a) return { error: 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env: User reports reads the Alert Center as that account.', status: 400 };
        const now = this.now();
        // Turned on: reports from the last day are read too; turned on again later, from where it stopped.
        const v = { on: !!on, by, at: now, cursor: was.cursor || (on ? now - DAY : null), seen: was.seen || [] };
        await this.store.setState('userReports', v);
        this._userReportsOn = null;
        await this.adminNotice('settings', `${by} turned ${on ? `on User reports (Gmail's Report phishing reports read from the Alert Center as ${a}, DIRECTORY_ADMIN; they go to Review → Reported)` : 'off User reports'}.`);
        return { userReports: Object.assign({}, v, { admin: a }) };
    }
    async testUserReports(by) {
        const a = this.cfg.directoryAdmin;
        if (!a) return { error: 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env: User reports reads the Alert Center as that account.', status: 400 };
        const now = this.now();
        let alerts;
        try { alerts = await this.gmail.alerts(a, { filter: `type="${USER_REPORT_TYPE}" AND createTime >= "${new Date(now - 7 * DAY).toISOString()}"`, max: 100 }); }
        catch (e) {
            const p = alertsProblem(e, a), error = `${p.why} ${p.fix}`;
            await this.store.setState('userReportsTest', { at: now, by, admin: a, ok: false, error, why: p.why, fix: p.fix });
            return { ok: false, error, why: p.why, fix: p.fix };
        }
        const t = { at: now, by, admin: a, ok: true, alerts: alerts.length, emails: alerts.reduce((n, x) => n + (((x.data || {}).messages || []).length), 0) };
        await this.store.setState('userReportsTest', t);
        return t;
    }
    // The hourly run: the alerts since the last one read, oldest first, within budgetMs.
    async followUserReports({ budgetMs = 15000, max = 200 } = {}) {
        const st = await this.userReports();
        const reader = this.cfg.directoryAdmin;
        if (!st.on || !reader) return null;
        const started = Date.now(), now = this.now();
        const since = Math.max(Number(st.cursor) || now - DAY, now - 30 * DAY);
        let alerts, failed = null;
        try { alerts = await this.gmail.alerts(reader, { filter: `type="${USER_REPORT_TYPE}" AND createTime >= "${new Date(since).toISOString()}"`, max }); }
        catch (e) { const p = alertsProblem(e, reader); failed = `${p.why} ${p.fix}`; alerts = []; }
        const seen = new Set(st.seen || []);
        let cursor = since, done = 0, emails = 0;
        const found = { added: 0, marked: 0, notWatched: 0, notFound: 0, already: 0 };
        // (0.6.66) Every message of an alert (one alert can list many people's reports of one campaign); an alert left
        // half-read when the time runs out isn't marked read, and the next run reads it again (its messages already in
        // Review count as 'already').
        let outOfTime = false;
        const users = new Map();   // recipient → its watched-mailbox record, read once per run
        for (const al of alerts) {
            if (Date.now() - started > budgetMs) break;
            const at = Date.parse(al.createTime) || now;
            if (al.deleted || seen.has(al.alertId)) { cursor = Math.max(cursor, at); continue; }
            // (0.6.67) Five at a time (each waits on Gmail's search and Firestore); each recipient read once per run.
            const msgs = (al.data && al.data.messages) || [];
            let doneHere = 0, err = null;
            await pool(msgs, 5, async (m) => {
                try {
                    const r = await this.reportedEmail(String(m.recipient || '').toLowerCase(), String(m.messageId || ''), { at, alertId: al.alertId }, users);
                    emails++; doneHere++;
                    if (found[r] !== undefined) found[r]++;
                } catch (e) { err = err || e; }
            }, () => !!err || Date.now() - started > budgetMs);
            if (err) { const p = alertsProblem(err, reader); failed = `${p.why} ${p.fix}`; break; }
            if (doneHere < msgs.length) outOfTime = true;
            if (outOfTime) break;
            seen.add(al.alertId); done++;
            cursor = Math.max(cursor, at);
        }
        const fresh = await this.userReports();
        const { admin: _shown, ...kept } = fresh;   // (the admin isn't stored: DIRECTORY_ADMIN)
        await this.store.setState('userReports', Object.assign({}, kept, { cursor, seen: [...seen].slice(-1000) }));
        await this.store.setState('userReportsHealth', { at: now, ok: !failed, error: failed, alerts: done, emails, found });
        if (failed) await this.alertDaily('user-reports', `Gmail's Report phishing reports couldn't be read from the Alert Center (Settings → User reports, as ${reader}, DIRECTORY_ADMIN): ${failed}`);
        const waiting = found.added + found.marked;
        if (waiting) await this.store.addEvent({ kind: 'user-report', text: `${waiting} email${waiting === 1 ? '' : 's'} reported as phishing by ${waiting === 1 ? 'its reader' : 'their readers'} in Gmail ${waiting === 1 ? 'is' : 'are'} waiting in Review → Reported.` });
        return { alerts: done, emails, found, error: failed };
    }
    // One reported email: found in its reader's mailbox by its Message-ID (Spam and Trash included), its record marked
    // userReported (or recorded now). 'added', 'marked', 'already', 'notWatched' or 'notFound'.
    async reportedEmail(user, rfcId, report, users = null) {
        const mid = String(rfcId || '').trim().replace(/^<|>$/g, '');
        if (!user || !mid || !this.cfg.orgDomains.includes(user.split('@')[1] || '')) return 'notWatched';
        if (users && !users.has(user)) users.set(user, this.store.getUser(user));
        const u = await (users ? users.get(user) : this.store.getUser(user));
        if (!u || !u.watched) return 'notWatched';   // only the mailboxes the service checks
        // (0.6.66) The Message-ID is the sender's own text: one with spaces, quotes or angle brackets inside isn't searched for
        // (it could carry search words that find other emails), and only a message whose own Message-ID is exactly it counts.
        if (mid.length > 300 || /[\s"<>()]/.test(mid)) return 'notFound';
        const ids = (await this.gmail.search(user, `rfc822msgid:"${mid}"`, { max: 5, includeSpamTrash: true })).ids || [];
        let id = null;
        for (const x of ids) {
            const hd = await this.gmail.headers(user, x).catch(() => null);
            if (hd && messageIdOf(hd.messageId).toLowerCase() === mid.toLowerCase()) { id = x; break; }
        }
        if (!id) return 'notFound';
        const key = recordKey(user, id), now = this.now();
        const userReported = { at: report.at || now, alertId: report.alertId || null };
        const before = await this.store.getRecord(key);
        if (before) {
            if (before.userReported) return 'already';
            await this.store.updateRecord(key, { userReported });
            return 'marked';
        }
        // Let through on arrival (nothing was recorded): read and checked again, and recorded for review.
        const msg = await this.gmail.raw(user, id);
        if (!msg || !msg.raw || !msg.raw.length) return 'notFound';
        const labels = msg.labelIds || [];
        const where = labels.includes('INBOX') ? 'inbox' : labels.includes('SPAM') ? 'spam' : labels.includes('TRASH') ? 'trash' : 'archived';
        const facts = await this.withDmarcException(await readMessage(msg.raw, { ownDomains: this.cfg.orgDomains }));
        const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
        const result = await analyze(facts, await this.analyzeCtx(user, msg, facts, { trusted: allowlisted && verified, firstTime: false }));
        const senderDomain = (facts.senderAddress.split('@')[1] || '').toLowerCase();
        const campaign = campaignOf(senderDomain, facts.subject, user);
        const campaignLabel = this.cfg.storeSubjects ? campaign.label : senderDomain;
        const decision = { action: 'flag', trigger: null, why: `its reader reported it as phishing in Gmail (Report phishing); ${result.status === 'clean' && !(result.ai && result.ai.probability >= (this.cfg.aiSuspicious || AI_SUSPICIOUS)) ? 'the checks had found nothing' : `the checks: ${suspiciousWhy(result, this.cfg)}`}` };
        const rec = this.recordOf(user, msg, facts, result, decision, { now, campaign, campaignLabel, senderDomain, held: null, state: where === 'inbox' ? 'inbox' : 'reported', labeled: false });
        rec.userReported = userReported;
        rec.arrival = { at: rec.receivedAt, action: 'none' };
        await this.store.saveRecord(rec);
        return 'added';
    }

    // --- The look-alike watch (0.5.36) ------------------------------------------------------------------
    // src/lookalike.js says what it does. State (state/lookalikeWatch): { cursor, passStartedAt, passes,
    // baselineDone, lastPassAt, found: { domain: { domain, first, last, mx, web, ageDays, status, gone,
    // by, at } } }. status: 'baseline' (there before the watch), 'new' (appeared since, or registered in the
    // last 30 days), 'threat', 'ours', 'harmless' (an admin's marks).
    // The look-alikes that count in mail ({ domain → weight }), from a copy kept 5 minutes per instance (and
    // dropped at once when this instance changes the list). (0.6.7) One read at a time per instance: when the
    // copy expires, the emails being checked at that moment wait for the same read (each read the document before).
    lookalikeMap() {
        if (this.lookalikeCache && Date.now() - this.lookalikeCache.at < 5 * 60 * 1000) return Promise.resolve(this.lookalikeCache.map);
        return this.lookalikeLoading || (this.lookalikeLoading = this.loadLookalikeMap().finally(() => { this.lookalikeLoading = null; }));
    }
    async loadLookalikeMap() {
        const map = new Map();
        try {
            const w = await this.store.getState('lookalikeWatch');
            for (const e of Object.values((w && w.found) || {})) { const k = lookalikeWeight(e); if (k) map.set(e.domain, k); }
        } catch (e) { /* none this time */ }
        this.lookalikeCache = { at: Date.now(), map };
        return map;
    }
    // The next candidates (a pass over all of them at most once a day), up to batch, within budgetMs; new
    // look-alikes are an alert. The first pass only learns what is already there (baseline), unless RDAP says
    // a domain was registered within LOOKALIKE_NEW_DAYS.
    async lookalikeStep({ budgetMs = 12000, batch = LOOKALIKE_BATCH } = {}) {
        if (!this.cfg.lookalikeWatch || !this.intel || !this.intel.dnsCheck || !this.cfg.orgDomains.length) return null;
        const started = Date.now(), now = this.now();
        const w = Object.assign({ cursor: 0, passStartedAt: 0, passes: 0, baselineDone: false, lastPassAt: null, found: {} }, await this.store.getState('lookalikeWatch'));
        const cands = lookalikeVariants(spruce.load(), this.cfg.orgDomains);
        if (w.cursor >= cands.length || !w.passStartedAt) {
            if (w.passStartedAt && now - w.passStartedAt < DAY) return { idle: true };
            w.cursor = 0; w.passStartedAt = now;
        }
        const newly = [];
        let asked = 0, failed = 0;
        while (w.cursor < cands.length && asked < batch && Date.now() - started < budgetMs) {
            const part = cands.slice(w.cursor, Math.min(cands.length, w.cursor + 8, w.cursor + batch - asked));
            const answers = await Promise.all(part.map(d => this.intel.dnsCheck(d)));
            for (const [i, d] of part.entries()) {
                const r = answers[i];
                if (!r) { failed++; continue; }
                const e = w.found[d];
                if (!r.exists) { if (e && !e.gone) e.gone = now; continue; }
                if (e) {
                    const back = !!e.gone;
                    Object.assign(e, { last: now, mx: r.mx, web: r.web, gone: null });
                    // Gone and registered again: someone else may have it now.
                    if (back && !['ours'].includes(e.status)) { e.status = 'new'; e.first = now; newly.push(e); delete e.fromFile; continue; }
                    // (0.6.173) A mark from an imported settings file, for a domain this watch hadn't found then: it stands only
                    // for a domain registered before the file was made (one its admins could have reviewed). Registered since,
                    // or within LOOKALIKE_NEW_DAYS, it is new, as any: a file can't mark a look-alike harmless before it exists.
                    // Without RDAP's answer, it is asked again on the next pass (the mark meanwhile gives no sign either way).
                    if (e.fromFile) {
                        const age = this.intel.rdap ? await this.intel.rdap.ageDays(d).catch(() => null) : null;
                        if (typeof age === 'number') {
                            const madeAt = Number(e.fromFile.madeAt) || 0;
                            if ((age < LOOKALIKE_NEW_DAYS || now - age * DAY > madeAt) && e.status !== 'threat') { e.status = 'new'; e.first = now; newly.push(e); }
                            e.ageDays = age;
                            delete e.fromFile;
                        }
                    }
                    continue;
                }
                const ageDays = this.intel.rdap ? await this.intel.rdap.ageDays(d).catch(() => null) : null;
                const fresh = typeof ageDays === 'number' && ageDays < LOOKALIKE_NEW_DAYS;
                const entry = { domain: d, first: now, last: now, mx: r.mx, web: r.web, ageDays: typeof ageDays === 'number' ? ageDays : null, status: w.baselineDone || fresh ? 'new' : 'baseline', gone: null };
                w.found[d] = entry;
                if (entry.status === 'new') newly.push(entry);
            }
            w.cursor += part.length; asked += part.length;
        }
        if (w.cursor >= cands.length) { w.passes = (w.passes || 0) + 1; w.baselineDone = true; w.lastPassAt = now; }
        w.candidates = cands.length;
        await this.store.setState('lookalikeWatch', w);
        this.lookalikeCache = null;
        await this.lookalikesFound(newly);
        return { asked, failed, cursor: w.cursor, of: cands.length, found: Object.keys(w.found).length, newly: newly.length };
    }
    // New look-alikes, from the DNS watch or (0.6.162) the certificate logs: delivered mail from them, asking for replies to them
    // or linking to them is checked again (0.5.51), and the admins are alerted.
    async lookalikesFound(newly) {
        if (!newly.length) return;
        try { await this.recheckFromLists([{ name: 'found', source: 'lookalike', kind: 'domain', entries: newly.map(e => e.domain) }]); }
        catch (e) { this.log.error('re-check, look-alikes:', e); }
        const day = (t) => Math.max(0, Math.floor((this.now() - t) / DAY));
        const words = (e) => `${e.domain} (mail servers: ${e.mx ? 'yes' : 'no'}; a website: ${e.web ? 'yes' : 'no'}${typeof e.ageDays === 'number' ? `; registered ${e.ageDays} day${e.ageDays === 1 ? '' : 's'} ago` : ''}`
            + `${e.source === 'ct' && e.ct ? `; found in certificate logs${e.ct.issued ? `: a certificate issued ${day(e.ct.issued)} day${day(e.ct.issued) === 1 ? '' : 's'} ago` : ''}${e.ct.names && e.ct.names[0] ? ` for ${e.ct.names[0]}` : ''}` : ''})`;
        await this.alert('lookalike', `${newly.length === 1 ? 'A domain that imitates yours was registered' : `${newly.length} domains that imitate yours were registered`}: ${newly.slice(0, 5).map(words).join('; ')}${newly.length > 5 ? ` and ${newly.length - 5} more` : ''}. `
            + `Mail from ${newly.length === 1 ? 'it' : 'them'}, replies to ${newly.length === 1 ? 'it' : 'them'} and links to ${newly.length === 1 ? 'it' : 'them'} now count as strong signs of phishing. If the district registered ${newly.length === 1 ? 'it' : 'one'} itself, mark it so: dashboard, Settings → Look-alikes. More: docs/ALERTS.md, "A look-alike of your domain".`,
            { domains: newly.map(e => e.domain).slice(0, 20) });
    }
    // (0.6.162) Settings → Policy → Certificate logs (CERT_WATCH, off by default; src/intel/certlog.js): a second source for the
    // look-alike watch. One label a run (at most one run an hour), every label once a day; a failure is tried again the next
    // hour. A domain whose own name imitates yours, not yet on the list, joins it ("found in certificate logs": source 'ct'):
    // new when its certificate was issued in the last LOOKALIKE_NEW_DAYS days, else there before the watch; one the DNS watch
    // already lists only gets the note. A name DNS says doesn't exist (any more) is left out. The judging code is the same: the
    // list only grows, as with the DNS watch. State (state/certWatch): { cursor, roundStartedAt, lastRoundAt, lastAt, lastTryAt,
    // error, runs, found, labels }.
    certLog() {
        if (this._certLog !== undefined) return this._certLog;
        const own = this.intel && this.intel.certLog;
        this._certLog = own || (this.intel && this.intel.http ? require('./intel/certlog').createCertLog({ http: this.intel.http }) : null);
        return this._certLog;
    }
    // (0.6.185) Health → Cloud billing (src/billing.js): this project's costs, once a day; force: the page's Refresh now.
    async billingStep({ budgetMs = 20000, force = false } = {}) {
        if (!this.appOptimize || !this.cfg.project) return null;
        return require('./billing').billingStep({ store: this.store, ao: this.appOptimize, project: this.cfg.project, now: this.now(), budgetMs, force, log: this.log });
    }
    async certWatchStep({ budgetMs = 40000 } = {}) {
        if (!this.cfg.certWatch || !this.cfg.lookalikeWatch || !this.cfg.orgDomains.length) return null;
        const CL = require('./intel/certlog'), log = this.certLog();
        if (!log) return null;
        const E = spruce.load(), now = this.now();
        const c = Object.assign({ cursor: 0, roundStartedAt: 0, lastRoundAt: null, lastAt: null, lastTryAt: null, error: null, runs: 0, found: 0 }, await this.store.getState('certWatch'));
        const labels = CL.labelsOf(E, this.cfg.orgDomains);
        c.labels = labels.map(l => l.label);
        if (!labels.length) { c.error = `Your domain's name is shorter than ${CL.MIN_LABEL} letters: the certificate search would match far too much, so it isn't asked.`; await this.store.setState('certWatch', c); return { skipped: 'short' }; }
        if (c.cursor >= labels.length || !c.roundStartedAt) {
            if (c.roundStartedAt && now - c.roundStartedAt < DAY) return { idle: true };
            c.cursor = 0; c.roundStartedAt = now;
        }
        if (c.lastTryAt && now - c.lastTryAt < 50 * 60 * 1000) return { idle: true };   // (at most one query an hour)
        const { label } = labels[c.cursor];
        c.lastTryAt = now;
        let rows;
        try {
            rows = await Promise.race([log.search(label), new Promise((_, rej) => setTimeout(() => rej(new Error('crt.sh: no answer in time')), Math.max(1000, budgetMs)).unref())]);
        } catch (e) {
            c.error = String(e && e.message || e).slice(0, 200);
            await this.store.setState('certWatch', c);
            this.log.warn && this.log.warn(`certificate logs: ${c.error}`);
            return { failed: c.error };
        }
        const hits = CL.lookalikesIn(E, rows, this.cfg.orgDomains);
        const w = Object.assign({ cursor: 0, passStartedAt: 0, passes: 0, baselineDone: false, lastPassAt: null, found: {} }, await this.store.getState('lookalikeWatch'));
        const newly = [];
        let added = 0;
        for (const h of hits.values()) {
            const e = w.found[h.domain];
            if (e) {   // (on the list already, from DNS or an earlier query: only the note)
                e.ct = { first: (e.ct && e.ct.first) || now, issued: Math.max((e.ct && e.ct.issued) || 0, h.issued || 0) || null, names: h.names };
                continue;
            }
            const r = this.intel && this.intel.dnsCheck ? await this.intel.dnsCheck(h.domain).catch(() => null) : null;
            if (r && !r.exists) continue;
            const ageDays = this.intel && this.intel.rdap ? await this.intel.rdap.ageDays(h.domain).catch(() => null) : null;
            const fresh = (h.issued && now - h.issued < LOOKALIKE_NEW_DAYS * DAY) || (typeof ageDays === 'number' && ageDays < LOOKALIKE_NEW_DAYS);
            const entry = { domain: h.domain, first: now, last: now, mx: r ? r.mx : null, web: r ? r.web : null, ageDays: typeof ageDays === 'number' ? ageDays : null,
                status: fresh ? 'new' : 'baseline', gone: null, source: 'ct', ct: { first: now, issued: h.issued || null, names: h.names } };
            w.found[h.domain] = entry;
            added++;
            if (entry.status === 'new') newly.push(entry);
        }
        await this.store.setState('lookalikeWatch', w);
        this.lookalikeCache = null;
        c.cursor++; c.runs = (c.runs || 0) + 1; c.lastAt = now; c.error = null;
        c.found = Object.values(w.found).filter(e => e.ct).length;
        if (c.cursor >= labels.length) c.lastRoundAt = now;
        await this.store.setState('certWatch', c);
        await this.lookalikesFound(newly);
        return { label, certificates: rows.length, matched: hits.size, added, newly: newly.length };
    }
    // An admin's mark on a found look-alike: ours, harmless, threat, or back to watching as found.
    async markLookalike(domain, status, by) {
        if (!['ours', 'harmless', 'threat', 'watch'].includes(status)) return { error: 'Choose ours, harmless, threat or watch.', status: 400 };
        const w = await this.store.getState('lookalikeWatch');
        const e = w && w.found && w.found[String(domain || '').toLowerCase()];
        if (!e) return { error: 'That domain isn\'t on the list.', status: 404 };
        // (what the watch found it as, for "watch it again")
        if (!e.firstStatus) e.firstStatus = e.status === 'new' || e.status === 'baseline' ? e.status : 'baseline';
        const weightBefore = lookalikeWeight(e);
        e.status = status === 'watch' ? e.firstStatus : status;
        Object.assign(e, { by, at: this.now() });
        delete e.fromFile;   // (0.6.173) an admin's own mark here: no longer only a file's
        await this.store.setState('lookalikeWatch', w);
        this.lookalikeCache = null;
        const words = { ours: 'the district\'s own (no sign in mail)', harmless: 'someone else\'s, harmless (no sign in mail)', threat: 'a threat (a strong sign in mail)', watch: 'watched as found' }[status];
        await this.adminNotice('lookalike-mark', `${by} marked the look-alike ${e.domain} as ${words}.`);
        // (0.5.51) Marked a threat (it was a weak sign or none): delivered mail from it, asking for replies to it
        // or linking to it is checked again, at the next hourly run.
        let recheck = null;
        if (status === 'threat' && lookalikeWeight(e) === 'strong' && weightBefore !== 'strong') {
            try { recheck = await this.recheckFromLists([{ name: 'marked', source: 'lookalike', kind: 'domain', entries: [e.domain] }]); }
            catch (err) { this.log.error('re-check, look-alike marked:', err); }
        }
        return { entry: e, recheck };
    }

    // --- Phishing-training emails (0.5.44; Settings → Phishing training) ------------------------------------
    // src/simulations.js says how they are recognized. state/phishTraining: { rules: [{ id, name, header,
    // headerShown, valueHash, ips }], domains: [], by, at } (a secret value only as a one-way hash);
    // state/phishTrainingSeen: { [name]: lastSeen } (each instance writes it at most every 10 minutes).
    // The settings are read at most once a minute per instance (a failed read keeps the last copy).
    trainingSettings() {
        if (this.trainingCache && Date.now() - this.trainingCache.at < 60 * 1000) return Promise.resolve(this.trainingCache.v);
        return this.trainingLoading || (this.trainingLoading = this.loadTrainingSettings().finally(() => { this.trainingLoading = null; }));   // (0.6.7) one read at a time
    }
    async loadTrainingSettings() {
        let v = null;
        try { v = await this.store.getState('phishTraining'); } catch (e) { v = (this.trainingCache && this.trainingCache.v) || null; }
        this.trainingCache = { at: Date.now(), v };
        return v;
    }
    async trainingOf(facts) {
        const st = await this.trainingSettings();
        if (!st) return null;
        try { return await sims.matchTraining(spruce.load(), facts, st); } catch (e) { this.log.error('phishing training:', e); return null; }
    }
    async noteTraining(t) {
        this.trainingSeen = this.trainingSeen || new Map();
        this.trainingSeen.set(t.name, this.now());
        if (this.trainingSeenAt && Date.now() - this.trainingSeenAt < 10 * 60 * 1000) return;
        this.trainingSeenAt = Date.now();
        try { await this.store.setState('phishTrainingSeen', Object.assign({}, await this.store.getState('phishTrainingSeen'), Object.fromEntries(this.trainingSeen))); } catch (e) { /* next time */ }
    }
    // (0.6.32) An email with a rule's header that didn't match it: state/phishTrainingMissed { [rule id]: { count, first,
    // last, why, ip } }, shown on the rule's row, and noted in Activity the first time (and again after a day).
    async trainingMissOf(facts) {
        const st = await this.trainingSettings();
        if (!st || !(st.rules || []).length) return [];
        try { return await sims.trainingMiss(spruce.load(), facts, st); } catch (e) { this.log.error('phishing training (miss):', e); return []; }
    }
    async noteTrainingMiss(facts) {
        const miss = await this.trainingMissOf(facts);
        if (!miss.length) return;
        const all = Object.assign({}, (await this.store.getState('phishTrainingMissed')) || {});
        for (const m of miss) {
            const e = all[m.id] = Object.assign({ count: 0, first: this.now(), notedAt: 0 }, all[m.id], { last: this.now(), why: m.why, ip: m.ip, name: m.name });
            e.count++;
            if (this.now() - (e.notedAt || 0) > DAY) {
                e.notedAt = this.now();
                await this.store.addEvent({ kind: 'training-miss', text: `An email had the "${m.name}" phishing-training rule's header but didn't match the rule: ${m.why}. It was checked like any email. If it was the vendor's training email, edit the rule in Settings → Phishing training.` });
            }
        }
        await this.store.setState('phishTrainingMissed', all);
    }
    async trainingChange(change, by, words) {
        const cur = Object.assign({ rules: [], domains: [] }, await this.store.getState('phishTraining'));
        const next = change(cur);
        if (next.error) return next;
        const v = Object.assign({}, cur, next, { by, at: this.now() });
        await this.store.setState('phishTraining', v.rules.length || v.domains.length ? v : null);
        this.trainingCache = null;
        await this.adminNotice('settings', `${by} ${words(next)}.`);
        return { ok: true };
    }
    addTrainingRule(input, by) {
        const r = sims.ruleFrom(input || {});
        if (r.error) return Promise.resolve({ error: r.error, status: 400 });
        return this.trainingChange((cur) => (cur.rules.length >= sims.MAX_RULES ? { error: `At most ${sims.MAX_RULES} rules.`, status: 400 } : { rules: [...cur.rules, r.rule] }), by,
            () => `added the phishing-training rule "${r.rule.name}" (header ${r.rule.headerShown}${r.rule.valueHash ? ', with a secret value' : ''}${r.rule.ips.length ? `, from ${r.rule.ips.length} sending address${r.rule.ips.length === 1 ? '' : 'es'}` : ''}): emails it matches are let through unchecked`);
    }
    removeTrainingRule(id, by) {
        let gone = null;
        return this.trainingChange((cur) => { gone = cur.rules.find(x => x.id === id); return gone ? { rules: cur.rules.filter(x => x.id !== id) } : { error: 'That rule isn\'t there.', status: 404 }; }, by,
            () => `removed the phishing-training rule "${gone.name}"`);
    }
    // (0.5.61) Edit a rule in place (same id, so its "last matched" stays): name, header, sending addresses; the
    // secret value is kept (it is stored only as a hash of the header and the value, so a new header needs it typed
    // again), replaced when a new one is typed, or removed (clearValue: then sending addresses are needed).
    editTrainingRule(id, input, by) {
        let before = null, after = null;
        return this.trainingChange((cur) => {
            before = cur.rules.find(x => x.id === id);
            if (!before) return { error: 'That rule isn\'t there (another admin may have removed it). Nothing was changed.', status: 404 };
            const header = String(input.header || '').trim();
            const typed = typeof input.value === 'string' ? input.value.trim() : '';
            const keep = !typed && !input.clearValue && !!before.valueHash;
            if (keep && header.toLowerCase() !== before.header) return { error: 'The secret value is kept only as a one-way hash of the header and the value, so with a new header it has to be typed again. Nothing was changed.', status: 400 };
            const r = sims.ruleFrom({ name: input.name, header, value: keep ? 'kept' : typed, ips: input.ips });
            if (r.error) return { error: `${r.error} Nothing was changed.`, status: 400 };
            after = Object.assign({}, r.rule, { id: before.id, valueHash: keep ? before.valueHash : r.rule.valueHash });
            return { rules: cur.rules.map(x => (x.id === id ? after : x)) };
        }, by, () => `edited the phishing-training rule "${before.name}"${after.name !== before.name ? ` (now "${after.name}")` : ''}: header ${after.headerShown}${after.valueHash ? (after.valueHash === before.valueHash ? ', secret value kept' : ', with a new secret value') : ', no secret value'}${after.ips.length ? `, from ${after.ips.length} sending address${after.ips.length === 1 ? '' : 'es'}` : ', from any address'}`);
    }
    setTrainingDomains(text, by) {
        const d = sims.domainsFrom(spruce.load(), text);
        if (d.invalid.length) return Promise.resolve({ error: `Not a domain: ${d.invalid.slice(0, 5).join(', ')}. Nothing was changed.`, status: 400 });
        if (d.refused.length) return Promise.resolve({ error: `Never a training domain: ${d.refused.slice(0, 5).map(x => `${x.domain} (${x.why})`).join('; ')}. A real phishing email linking only there would be let through. List only domains your vendor owns. Nothing was changed.`, status: 400 });
        return this.trainingChange(() => ({ domains: d.domains }), by,
            () => (d.domains.length ? `set the phishing-training link domains (${d.domains.length}: ${d.domains.slice(0, 5).join(', ')}${d.domains.length > 5 ? '…' : ''}): an email whose links all go there is let through unchecked` : 'removed the phishing-training link domains'));
    }

    // --- The weekly summary email (Settings → Weekly summary; off by default) --------------------------
    // To the dashboard's admins in the organization: ADMIN_EMAILS and the members of ADMIN_GROUP.
    async digestRecipients() {
        const out = new Set(this.cfg.adminEmails);
        for (const g of this.cfg.adminGroups) for (const u of await this.gmail.groupMembers(this.cfg.directoryAdmin, g, this.cfg.orgDomains)) out.add(u);
        return [...out].filter(a => this.cfg.orgDomains.includes(a.split('@')[1]));
    }
    // (0.6.265) records: the week's records when the caller has them already (the dashboard's preview, from its cache),
    // instead of reading them all from the store again.
    async digestContent(now = this.now(), { records: given = null } = {}) {
        const records = Array.isArray(given) ? given : await this.store.listRecords({ sinceMs: now - 8 * DAY, limit: 100000 });
        const stats = await this.store.getStats(this.dayOf(now - 7 * DAY), this.dayOf(now));
        const events = await this.store.listEvents(now - 7 * DAY);
        const users = (await this.store.listUsers()).filter(u => u.watched);
        const held = (await this.store.listHeldCampaigns()).filter(c => !c.decision).length;
        const readiness = this.cfg.mode === 'enforce' ? null : A.readiness(records, { now, days: 7, mode: this.cfg.mode, installedAt: await this.store.getState('installedAt'),
            brakeLimit: await this.brakeLimit(), holdAfter: this.cfg.campaignHoldAfter, watched: users.length,
            lastNotification: Math.max(0, ...users.map(u => Number(u.lastNotification) || 0)) || null, quietHours: this.cfg.quietHours, renew: null });
        return buildDigest(records, stats, events, { now, mode: this.cfg.mode, timeZone: this.cfg.timeZone, dashboardUrl: this.cfg.dashboardUrl,
            watched: users.length, held, brake: !this.brakeIsOff() && !!(await this.store.getState('brake')), brakeOff: await this.brakeOffInfo(), brakeOffDays: BRAKE_OFF_DAYS, readiness });
    }
    // Puts this week's summary in each admin's Inbox now. { sent, to, failed }.
    async sendDigest({ by = null } = {}) {
        const to = await this.digestRecipients();
        if (!to.length) return { sent: 0, to: [], failed: [], error: 'nobody to send it to (ADMIN_EMAILS, ADMIN_GROUP)' };
        const d = await this.digestContent();
        const org = this.cfg.orgDomains[0] || 'localhost';
        const from = `"S.P.R.U.C.E Mail Protection Service" <${this.cfg.directoryAdmin || `no-reply@${org}`}>`;
        const out = { sent: 0, to, failed: [] };
        for (const user of to) {
            try {
                const raw = mime({ from, to: user, subject: d.subject, text: d.text, date: new Date(this.now()), messageId: `<spruce-summary-${this.now()}-${crypto.randomBytes(6).toString('hex')}@${org}>` });
                const r = await this.gmail.insert(user, raw, ['INBOX', 'UNREAD']);
                if (r && r.id) await this.store.markSeen(user, r.id);   // (and isSummary) never judged
                out.sent++;
            } catch (e) { out.failed.push(user); this.log.error(`weekly summary to ${user}:`, e); }
        }
        const st = (await this.store.getState('digest')) || {};
        await this.store.setState('digest', Object.assign({}, st, { lastSentAt: this.now(), lastSentBy: by }));
        await this.store.addEvent({ kind: 'digest', text: `The weekly summary was put in ${out.sent} admin Inbox${out.sent === 1 ? '' : 'es'}${by ? ` (sent now by ${by})` : ''}${out.failed.length ? `; ${out.failed.length} couldn't be reached` : ''}.` });
        return out;
    }
    // From the hourly job: on Monday from 7 AM (TIME_ZONE), once a week, when it is on.
    async maybeDigest() {
        const st = (await this.store.getState('digest')) || {};
        if (!st.enabled) return null;
        const t = localParts(this.now(), this.cfg.timeZone);
        if (t.weekday !== 1 || t.hour < 7) return null;
        if (!(await this.store.setStateIfUnset(`digest-${t.week}`, { at: this.now() }))) return null;   // once, whichever instance
        return this.sendDigest();
    }
    async setDigest(enabled, by) {
        const st = (await this.store.getState('digest')) || {};
        await this.store.setState('digest', Object.assign({}, st, { enabled: !!enabled, updatedBy: by, updatedAt: this.now() }));
        await this.store.addEvent({ kind: 'settings', text: `${by} turned the weekly summary email ${enabled ? 'on' : 'off'}.` });
        return { enabled: !!enabled };
    }

    // --- The retraining export (Health → Retraining examples; off until an admin allows it in Settings → Retraining)
    // The emails an admin marked (confirmed phishing; with falseAlarms, false alarms too), one per
    // campaign, newest first, read from Gmail now and turned into the extension's training format with
    // the people taken out (src/training.js). Nothing of them is stored: the rows are only returned.
    // Judged again (without the colleague, look-alike and thread lookups) for the facts the model reads;
    // nothing is counted.
    // (0.6.123) records: the dashboard's own list of the period's records, when it has one: the export read every record of
    // the period again (up to 100,000) beside the dashboard's copy, on a 1 GB instance.
    // (0.6.285) part: the campaigns in the order picked, max at a time (part 1: the first max, part 2: the next…), so that a
    // few downloads hold every marked email of the period, not the same first 100 each time. A part reads only its own
    // campaigns (one no longer in a mailbox, or not in English, isn't replaced by the next part's): parts never overlap
    // while no new answer comes in between them.
    async trainingExport({ days = 90, falseAlarms = false, by = '', max = 100, budgetMs = 150000, records: given = null, part = 1 } = {}) {
        const st = (await this.store.getState('trainingExport')) || {};
        if (!st.enabled) return { error: 'off' };
        const records = Array.isArray(given) ? given.filter(r => r && r.processedAt >= this.now() - days * DAY) : await this.store.listRecords({ sinceMs: this.now() - days * DAY, limit: 100000 });
        const { groups: all, conflicting } = training.pickRecords(records, { falseAlarms });
        const parts = Math.max(1, Math.ceil(all.length / max));
        part = Math.min(Math.max(1, Math.floor(Number(part)) || 1), parts);
        const groups = all.slice((part - 1) * max, part * max);
        const rows = [], counts = { phishing: 0, genuine: 0, gone: 0, failed: 0, notReached: 0, notEnglish: 0, conflicting, candidates: all.length, part, parts };
        const started = Date.now();
        let reached = 0;
        // The newest copy still in a mailbox (up to 3 tried): a copy deleted since doesn't lose the campaign.
        const readOne = async (copies) => {
            for (const rec of copies.slice(0, 3)) {
                let msg;
                try { msg = await this.gmail.raw(rec.user, rec.messageId); }
                catch (e) { if (e && e.status === 404) continue; throw e; }
                if (msg && msg.raw && msg.raw.length && !isSummary(msg.raw)) return { rec, msg };
            }
            return null;
        };
        // (0.6.122) Two at a time (four ran a 1 GB instance out of memory with large pictures to read: HTTP 503).
        // (0.6.123) One at a time: decoding an email's photos alone (looking for QR codes) peaks at about 500 MB.
        await pool(groups, 1, async (copies) => {
            reached++;
            try {
                const got = await readOne(copies);
                if (!got) { counts.gone++; return; }
                // (0.6.285) The whole record: the dashboard's copy (records: given) is slimmed (src/dashboard/cache.js) and has
                // none of the facts kept on arrival (aiContext: the sender's history, the conversation, the copies; aiFacts5;
                // route), so every exported row had them unknown from 0.6.123 to 0.6.284.
                const { msg } = got;
                const rec = Array.isArray(given) ? (await this.store.getRecord(got.rec.key).catch(() => null)) || got.rec : got.rec;
                const facts = await this.withDmarcException(await readMessage(msg.raw, { ownDomains: this.cfg.orgDomains }));
                const allowlisted = (await this.allowedNow(facts.senderAddress)).allowed && !viaSharedException(facts), verified = senderVerified(facts);
                // (0.6.85) The facts beyond the email as they were on arrival (the record's aiContext; an email recorded before
                // 0.6.85: Gmail's category and the unsubscribe marker read now, the rest unknown), and the words in its
                // documents and pictures, read now (never stored).
                const result = await analyze(facts, { pictureChecks: this.cfg.pictureChecks, adultPictures: this.cfg.adultPictures, staff: this.staffDirectory(), staffNameSenders: await this.staffNameSendersSet(), knownPhones: await this.knownPhonesMap(), reportedPhone: await this.reportedLookup(), learnedPhones: await this.learnedPhonesMap(), historySince: await this.historySince(), mailbox: rec.user, orgDomains: this.cfg.orgDomains, allowLinkDomains: await this.allowLinkDomainsNow(), trusted: allowlisted && verified, firstTime: false, intel: this.intel, keepAiFacts: true, brandSenders: await this.brandSenderSet(), correspondents: await this.correspondentKeys(), correspondentCache: this.correspondentCache,
                    // (0.6.123) Pictures read for words as on arrival (an email of pictures only), not every email's photos.
                    extraFacts: rec.aiContext || this.arrivalFacts(msg, facts, null, null), now: rec.receivedAt || this.now() });
                // The model learns English only (an email clearly in another language is left out, and counted).
                if (!result.language.english) { counts.notEnglish++; return; }
                const label = rec.falseAlarm === false ? 1 : 0;
                // (0.6.26) The three-way class (genuine, spam, phishing) beside the two-way label the training reads today.
                // (0.5.56) The whole body (aiFacts holds only what the model is given, at most 8,000 characters).
                // (0.6.161) And the facts recorded for a future input format, as they were on arrival (rec.aiFacts5; none for an email
                // recorded before 0.6.161): no page is read for the export.
                rows.push({ at: rec.processedAt, lesson: training.lessonOf(rec).why, row: training.example(rec, label, Object.assign({}, result.aiFacts, { bodyText: String(facts.visibleText || ''), routeListed: (rec.route && rec.route.listed) || (result.route && result.route.listed) || [] }, rec.aiFacts5 ? { aiFacts5: rec.aiFacts5 } : {}), facts.people, this.cfg.orgDomains) });
            } catch (e) { counts.failed++; this.log.error(`retraining export ${copies[0].key}:`, e); }
        }, () => rows.length >= max || Date.now() - started > budgetMs);
        counts.notReached = groups.length - reached;
        // (0.6.234) The first max in the order picked (the kinds taking turns; 0.6.236: within each, what teaches the model most
        // first), then newest first.
        const kept = rows.slice(0, max);
        // (0.6.236) How many teach the model most: the AI wrong on arrival, unsure, or the rules and the AI disagreeing.
        counts.aiWrong = kept.filter(x => x.lesson === 'ai-wrong').length; counts.aiUnsure = kept.filter(x => x.lesson === 'ai-unsure').length;
        counts.rulesDiffer = kept.filter(x => x.lesson === 'rules-differ').length;
        const out = kept.sort((a, b) => b.at - a.at).map(x => x.row);
        counts.phishing = out.filter(r => r.label === 1).length; counts.genuine = out.length - counts.phishing;
        counts.spam = out.filter(r => r.class === 'spam').length;
        await this.store.addEvent({ kind: 'training', text: `${by} downloaded the retraining export: ${out.length} example${out.length === 1 ? '' : 's'} (${counts.phishing} phishing or spam${counts.spam ? `, ${counts.spam} of them marked as spam` : ''}${falseAlarms ? `, ${counts.genuine} false alarm${counts.genuine === 1 ? '' : 's'}` : ''}) from the last ${days} days${parts > 1 ? ` (part ${part} of ${parts})` : ''}${counts.gone ? `; ${counts.gone} no longer in a mailbox` : ''}; ${counts.aiWrong} the AI got wrong on arrival, ${counts.aiUnsure} it was unsure of, ${counts.rulesDiffer} the rules and the AI disagreed on. Nothing of them was stored.` });
        return { rows: out, counts, days, falseAlarms, part, parts };
    }
    async setTrainingExport(enabled, by) {
        const st = (await this.store.getState('trainingExport')) || {};
        await this.store.setState('trainingExport', Object.assign({}, st, { enabled: !!enabled, updatedBy: by, updatedAt: this.now() }));
        await this.store.addEvent({ kind: 'settings', text: `${by} ${enabled ? 'allowed' : 'turned off'} the retraining export (Health → Retraining examples: Download for retraining).` });
        return { enabled: !!enabled };
    }

    // --- Several emails at once (Messages, and Review) -----------------------------------------------
    // action: release | false-alarm | phishing | unclear (set aside). { done, skipped, failed }. Each works as
    // for one email: phishing still in the Inbox is moved to Spam too (enforce mode; moved says how many), a
    // false alarm in Spam goes back to the Inbox (released says how many). One Activity line for all of them.
    async bulk(keys, action, by, { addSender = false, addUnverified = false, takeover = false, allowLinks = false } = {}) {
        const out = { done: 0, skipped: 0, failed: 0, spamSendersAdded: [] };
        if (action === 'phishing' || action === 'spam') out.moved = 0;
        if (action === 'false-alarm') out.released = 0;
        // (0.6.44) One email that Gmail keeps waiting is given up after BULK_ITEM_MS (counted as failed: answer it again),
        // so the others' answers come back; a slow batch is logged with its slowest email, to find what was slow.
        const started = Date.now();
        let slowest = 0;
        const limit = (p) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error(`no answer from Gmail within ${BULK_ITEM_MS / 1000} s`)), BULK_ITEM_MS).unref())]);
        await pool(keys, 10, async (key) => {
            const t0 = Date.now();
            try {
                const r = await limit(action === 'release' ? this.release(key, by, { quiet: true }) : action === 'unclear' ? this.setAside(key, by, { quiet: true })
                    : this.mark(key, action === 'false-alarm', by, { move: action === 'phishing' || action === 'spam', quiet: true, spam: action === 'spam', addSender: action === 'spam' && addSender, addUnverified: action === 'spam' && addUnverified, takeover: action === 'phishing' && takeover, allowLinks: action === 'false-alarm' && allowLinks }));
                if (r && r.record) out.done++; else out.skipped++;
                if (r && r.linkDomainsAdded) out.linkDomainsAdded = (out.linkDomainsAdded || []).concat(r.linkDomainsAdded);   // (0.6.278)
                if (r && r.moved === 'moved') out.moved++;
                if (r && r.released) out.released++;
                if (r && r.spamSenderAdded && !out.spamSendersAdded.includes(r.spamSenderAdded)) out.spamSendersAdded.push(r.spamSenderAdded);
                if (r && r.spamSenderAdded && r.spamSenderUnverified) { out.spamSendersUnverified = out.spamSendersUnverified || []; if (!out.spamSendersUnverified.includes(r.spamSenderAdded)) out.spamSendersUnverified.push(r.spamSenderAdded); }
                if (r && r.spamSenderNotAdded) { out.spamSendersNotAdded = out.spamSendersNotAdded || {}; out.spamSendersNotAdded[r.spamSenderNotAdded] = (out.spamSendersNotAdded[r.spamSenderNotAdded] || 0) + 1; }
            } catch (e) { out.failed++; this.log.error(`bulk ${action} ${key}:`, e); }
            finally { slowest = Math.max(slowest, Date.now() - t0); }
        });
        const took = Date.now() - started;
        if (took > 20000) this.log.warn(`bulk ${action}: ${keys.length} emails took ${Math.round(took / 1000)} s (the slowest ${Math.round(slowest / 1000)} s; ${out.failed} failed)`);
        const what = { release: 'moved back to the Inbox', 'false-alarm': 'marked as false alarms', phishing: 'confirmed as phishing', spam: 'confirmed as spam', unclear: 'set aside as unclear (left as they are, not used for retraining)' }[action];
        if (out.done) await this.store.addEvent({ kind: action === 'release' ? 'release' : 'mark', text: `${by} ${what} ${out.done} email${out.done === 1 ? '' : 's'} at once${out.moved ? ` (${out.moved} moved to Spam)` : ''}${out.released ? ` (${out.released} moved back to the Inbox)` : ''}.` });
        if (!out.spamSendersAdded.length) delete out.spamSendersAdded;
        return out;
    }

    // Whether the service is getting Gmail's notifications at all, and its watches are renewed. Each
    // problem is alerted once a day: no notification for QUIET_HOURS for any watched mailbox (they may be
    // refused before reaching the service), ERRORS_ALERT errors or more in the last hour (0.5.29), or watches
    // ending within a day (the daily re-read failing). The hourly job runs it.
    // (Counted, not read: three small queries, not 10,000 documents an hour.)
    async health() {
        const now = this.now();
        const sum = await this.store.mailboxSummary(now + DAY);
        const out = { watched: sum.watched };
        if (!sum.watched) return out;
        const once = async (name, kind, text) => {
            if (now - (Number(await this.store.getState(name)) || 0) < DAY) return;
            await this.store.setState(name, now);
            await this.alert(kind, text);
        };
        const last = sum.lastNotification || 0;
        const since = last || Number(await this.store.getState('installedAt')) || now;
        out.lastNotification = last || null;
        if (now - since > this.cfg.quietHours * HOUR) {
            out.quiet = true;
            await once('quietAlertAt', 'quiet', `No notification from Gmail for ${Math.round((now - since) / HOUR)} hours, for any of the ${sum.watched} watched mailboxes. Gmail's notifications may be refused before they reach the service: docs/INSTALL.md, Troubleshooting, "The jobs and notifications are refused".`);
        }
        // Many errors in the last hour (0.5.29): something stopped working (Firestore, Gmail, the model…).
        try {
            const errs = (await this.store.listEvents(now - HOUR)).filter(e => e.kind === 'error').length;
            out.errorsLastHour = errs;
            if (errs >= ERRORS_ALERT) await this.alertDaily('errors', `${errs} errors in the last hour: something may have stopped working. Health → Activity → Errors and gaps says what failed; Health → Service status, and bash deploy/doctor.sh, check the rest.`);
        } catch (e) { /* the next hour */ }
        out.expiring = sum.ending;
        if (out.expiring) await once('expiringAlertAt', 'watch-expiring', `${out.expiring} mailbox watches end within a day and weren't renewed: the daily re-read of the group (spruce-renew-watches) may be failing. Settings → Mailboxes says when it last reached the service.`);
        return out;
    }
}

require('./allowwatch').install(Service, { isAllowed });

module.exports = { BRAKE_OFF_DAYS, TAKEOVER_SPREAD, Service, ownSentCopy, campaignOf, senderHash, recordKey, dayOf, POLICY_KEYS, policyValue, STAT_FLUSH_MS, Slots, EMAIL_SLOTS, LARGE_SLOTS, recheckErrorKind, PROMO_KEPT_MAX, BRAND_SENDERS_MAX, SPAM_RESCUED_MAX, DMARC_EXCEPTIONS_MAX, DOMAIN_RE, sharedSending };
