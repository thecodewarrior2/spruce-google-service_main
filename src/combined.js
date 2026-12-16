'use strict';
// (0.6.195) The combined score, in preview (shadow): one judgment that weighs together what the rules found, whether the
// email acts like its sender normally does, and the AI's reading, instead of letting either the rules or the AI decide
// alone. It CHANGES NO VERDICT: it is worked out beside the policy's (src/policy.js decide), kept on the email's record
// (rec.shadow) and, for a sample of the mail nothing was recorded about, as numbers only (state/shadow-<day>), so that
// Health → Combined score can show where it would decide differently, on answered emails and on ordinary mail, before
// anyone decides to use it.
//
// Three questions, each adding evidence in log-odds (0 = even; +3 is 95% sure phishing, -3 95% sure not):
//   1. Who is the sender? Its kind sets the starting point (PRIOR): a company Gmail confirmed (DMARC), a personal
//      free-mail account, a sender Gmail couldn't confirm, or inside the organization. A first email from the address adds
//      a little. "Outside the organization" and "first email" are this context here, not points.
//   2. What did the rules find? PROOF (a sender on a threat list, a look-alike of your own domain or a company you deal
//      with, your Lumu incidents) decides on its own, as today. Every other sign is a CLUE: related clues are grouped and a
//      group counts its strongest sign once (a sender and its link on the same Spamhaus list are one fact), each point worth
//      CLUE_PER_POINT.
//   3. Does it act like its sender? For a sender with clean mail before (its standing profile, src/standing.js, as the
//      context facts give it: src/context-facts.js historyOf), what is new this time: links to a site it never used, a new
//      Reply-To, a first attachment, another signing domain or mail service, many of your people at once. A taken-over
//      account of a school you deal with passes every sender check; this is where it shows.
//   (0.6.196) Spam evidence (a sender or link on Spamhaus's spam list, a mail system's spam mark, a bulk tool's
//   placeholders or home-made tool, the padded-filler rule, the AI's spam answer) is not phishing evidence: it adds no
//   points here and leads to its own outcome, Spam, when nothing points at phishing. And a CLUE never moves an email
//   alone: a move needs proof, or two unrelated kinds of evidence (two clue groups, a clue and the AI, a clue and a change
//   from the sender's usual mail), or the AI alone sure enough where it reads well.
//   And the AI: its log-odds, weighed by how far it can be trusted here (AI_TRUST): fully for a sender Gmail couldn't
//   confirm (it reads those well), hardly for an established sender writing the way it always does (most of its false
//   alarms), fully again when that sender's mail changed.
//
// Lines: MOVE_AT and SUSPICIOUS_AT. Mail from inside the organization is never moved on the AI or the change alone: only
// proof or the clues alone reach "move" (the safety rule of the policy). Every number here is a starting value to be
// measured on the page, not a finding: they change only in a later version, on the comparison's evidence.
const crypto = require('crypto');

const VERSION = 4;   // (0.6.234: a new mail setup counts once; 0.6.248: Trusted senders never moved)
const MOVE_AT = 3, SUSPICIOUS_AT = 1;
const PRIOR = { inside: -3, company: -0.5, personal: -0.25, unconfirmed: 0 };
const FIRST_EMAIL = 0.5;
const CLUE_PER_POINT = 1.0;
// The AI's "looks safe" counts at most AI_LOW_FLOOR against: it scores much real phishing from genuine accounts near 0
// (on one district's answered phishing from companies Gmail confirmed, 44 of 61 under 10%), so a low score proves little.
const AI_LOW_FLOOR = -0.5;
const AI_TRUST = { unconfirmed: 0.6, personal: 0.5, companyNew: 0.5, companyUsual: 0.1, changed: 0.6, inside: 0.3 };
const CHANGE = { links: 1.0, reply: 1.2, attach: 0.6, dkim: 0.8, via: 0.6, fanout: 0.6, fanoutWide: 1.0 };
const CHANGE_MAX = 2.5;
const OWN_THREAD = -1.0;          // an answer in a conversation the reader wrote in
const FANOUT = 10, FANOUT_WIDE = 30;
const ESTABLISHED_EMAILS = 10;

// Signs that decide on their own: what the email can't have by accident.
const PROOF = new Set(['sender-domain-blocked', 'sender-domain-listed', 'scam-sender-list', 'lumu-header', 'org-domain-inside',
    'watched-lookalike-sender', 'watched-lookalike-reply-to', 'young-lookalike-sender',
    // (0.6.196) Headers a mail program writes once, repeated: forgery, not a clue (on one district's answers, alone it was
    // on 9 phishing emails and 3 genuine ones).
    'duplicate-headers']);
// (0.6.196) Spam evidence, in two groups (each counts its strongest sign once): lists, and the marks of bulk mail.
const SPAM = { 'sender-domain-spam': 'spam-list', 'spamhaus-spam-link': 'spam-list', 'spam-flag': 'bulk', placeholders: 'bulk', 'local-tool': 'bulk' };
const SPAM_AT = 2;                 // spam points (or the padded-filler rule, or the AI's spam answer) for the Spam outcome
const AI_SPAM_AT = 0.9;            // the AI's spam answer, for a sender Gmail couldn't confirm (as the policy uses it)
const AI_SOURCE_AT = 1;            // the AI's part that counts as a second kind of evidence beside a clue
// Signs that are context, not evidence of their own.
const CONTEXT = new Set(['outside-org', 'first-time']);
// Related clues: one fact found several ways counts once (the group's strongest sign).
const GROUPS = [
    ['lists', /^(sender-domain-reported|spamhaus-(?!spam-link$)|reported-link|zrd-)/],
    ['colleague', /colleague|^inside-name-|^relay-colleague|^spoofed-inside/],
    ['headers', /^(forged-|duplicate-headers|broken-to|unfilled-placeholder|markup|google-added-message-id|fake-signature)/],
    ['signature', /^dkim-|^route-/],
    ['links', /^(dangerous-links|hidden-decoy-link|mailer-link|known-lookalike-link|watched-lookalike-link|established-typo-link|apps-script-link|qr-code)$/],
    ['callback', /^callback-|^brand-billing/],
    ['brand', /^brand-|^known-lookalike-(sender|reply-to)|^platform-/],
    ['request', /^(high-risk-request|share-lure|safety-claim|ai-directed|mass-share)$/],
    ['new-domain', /^(young-sender-domain|sender-domain-missing)$/],
    ['reply-chain', /^fake-reply$/]
];
// A sign without a kind, grouped by what its words say (as the dashboard groups them).
function groupOf(s) {
    const k = String((s && s.kind) || '');
    if (k) { for (const [g, re] of GROUPS) if (re.test(k)) return g; return k; }
    const t = String((s && s.text) || '');
    if (/DMARC|sender's verification|signature/.test(t)) return 'signature';
    if (/sender's name says|look-alike|imitat|mixes letters/.test(t)) return 'brand';
    if (/call|phone number/.test(t)) return 'callback';
    return 'other';
}

const logit = (p) => { const q = Math.min(0.999, Math.max(0.001, p)); return Math.log(q / (1 - q)); };
const sigmoid = (z) => 1 / (1 + Math.exp(-z));
const r1 = (x) => Math.round(x * 10) / 10;

// The sender kind, as Health → Proposed weights reads it (src/dashboard/weights.js senderKind).
function kindOf(result, facts, isPersonal) {
    if (result && (result.inside || result.classroomInside || result.shareInside)) return 'inside';
    const domain = String((facts && facts.senderAddress) || '').toLowerCase().split('@')[1] || '';
    let personal = false;
    try { personal = !!(isPersonal && domain && isPersonal(domain)); } catch (e) { personal = false; }
    if (personal) return 'personal';
    const a = (facts && facts.auth) || {};
    return a.dmarc === 'pass' && result && result.verified !== false ? 'company' : 'unconfirmed';
}

// What is new this time for a sender with clean mail before: codes, and their evidence.
function changesOf(ctx) {
    const h = ctx && ctx.history;
    const out = [];
    if (!h || h.first || !(h.emails > 0)) return { codes: out, evidence: 0, established: false, known: !!(h && !h.first && h.days > 0) };
    for (const b of h.breaks || []) if (CHANGE[b]) out.push(b);
    const bulk = (ctx.unsubscribe && ctx.unsubscribe !== null) || ['promotions', 'social', 'forums'].includes(ctx.category);
    const n = typeof ctx.recipients === 'number' ? ctx.recipients : 0;
    if (!bulk && n >= FANOUT_WIDE) out.push('fanoutWide'); else if (!bulk && n >= FANOUT) out.push('fanout');
    // (0.6.234) A new mail setup is one fact, not four: a sender that moves to another mail service or signing domain
    // (dkim, via) usually brings that service's Reply-To and links too. Those four count once, as the largest of them;
    // a taken-over account sends from its own setup, so its new links and Reply-To still count in full. (Neighboring
    // districts' newsletters from a new service were moved on these four alone.)
    const SETUP = ['dkim', 'via', 'reply', 'links'];
    const setup = out.includes('dkim') || out.includes('via');
    const sum = setup ? Math.max(...out.filter(c => SETUP.includes(c)).map(c => CHANGE[c])) + out.filter(c => !SETUP.includes(c)).reduce((a, c) => a + CHANGE[c], 0)
        : out.reduce((a, c) => a + CHANGE[c], 0);
    const evidence = Math.min(CHANGE_MAX, sum);
    return { codes: out, evidence, newSetup: setup, established: h.emails >= ESTABLISHED_EMAILS && !h.phish, known: true };
}

// The combined judgment of one email: { v, L, p, verdict, parts, proof, changes, clues }. signals: the rules' signs (kind,
// weight, text); ai: the AI's phishing probability or null; ctx: the context facts (result.extraFacts / rec.aiContext).
// trusted (0.6.248): the sender is on Trusted senders (Settings → Sender lists) and Gmail confirmed it, as the policy decides
// (src/policy.js: never moved, whatever the checks say). Its score is still worked out and kept, but its verdict is none:
// the preview showed a district's own student-information system (staff names as display names, "RE:" subjects) as
// mail it would move.
function judge({ signals = [], ai = null, aiSpam = null, spamRule = false, kind = 'unconfirmed', ctx = null, inside = false, trusted = false } = {}) {
    const k = inside ? 'inside' : (PRIOR[kind] !== undefined ? kind : 'unconfirmed');
    const proof = [], groups = new Map(), spamGroups = new Map();
    let firstEmail = false;
    for (const s of signals || []) {
        if (!s) continue;
        const kk = String(s.kind || '');
        if (kk === 'first-time' && Number(s.weight) > 0) firstEmail = true;
        if (CONTEXT.has(kk) || !(Number(s.weight) > 0)) continue;
        if (PROOF.has(kk)) { proof.push(kk); continue; }
        if (SPAM[kk]) { spamGroups.set(SPAM[kk], Math.max(spamGroups.get(SPAM[kk]) || 0, Number(s.weight))); continue; }
        const g = groupOf(s);
        groups.set(g, Math.max(groups.get(g) || 0, Number(s.weight)));
    }
    const ch = changesOf(ctx);
    const prior = PRIOR[k] + (firstEmail && !ch.known ? FIRST_EMAIL : 0);
    const cluePoints = [...groups.values()].reduce((a, b) => a + b, 0);
    const clues = cluePoints * CLUE_PER_POINT;
    let trust = 0;
    if (typeof ai === 'number') {
        if (k === 'inside') trust = AI_TRUST.inside;
        else if (ch.codes.length) trust = AI_TRUST.changed;
        else if (k === 'company') trust = ch.established ? AI_TRUST.companyUsual : AI_TRUST.companyNew;
        else trust = AI_TRUST[k];
    }
    const aiPart = typeof ai === 'number' ? Math.max(AI_LOW_FLOOR, trust * logit(ai)) : 0;
    const thread = ctx && ctx.thread && ctx.thread.reply && ctx.thread.readerWrote === true ? OWN_THREAD : 0;
    const L = prior + clues + aiPart + ch.evidence + thread;
    let verdict = proof.length ? 'move' : L >= MOVE_AT ? 'move' : L >= SUSPICIOUS_AT ? 'suspicious' : 'none';
    // Inside: never moved on the AI or the change alone (only proof, or the clues alone with the starting point).
    if (k === 'inside' && verdict === 'move' && !proof.length && prior + clues + thread < MOVE_AT) verdict = 'suspicious';
    // (0.6.196) A move needs two unrelated kinds of evidence (or proof, or the AI alone at the line): one clue alone is
    // suspicious at most, however many points it carries.
    const sources = groups.size + (aiPart >= AI_SOURCE_AT ? 1 : 0) + (ch.evidence > 0 ? 1 : 0);
    const single = verdict === 'move' && !proof.length && sources < 2 && aiPart < MOVE_AT;
    if (single) verdict = 'suspicious';
    // (0.6.196) Spam: its own outcome, only when nothing points at phishing, never for mail from inside.
    const spamPoints = [...spamGroups.values()].reduce((a, b) => a + b, 0);
    const aiSpamSure = typeof aiSpam === 'number' && aiSpam >= AI_SPAM_AT && k === 'unconfirmed';
    const spam = k !== 'inside' && (spamPoints >= SPAM_AT || !!spamRule || aiSpamSure);
    if (verdict === 'none' && spam) verdict = 'spam';
    const scored = verdict;
    if (trusted) verdict = 'none';
    return {
        v: VERSION, L: r1(L), p: Math.round(sigmoid(L) * 1000) / 1000, verdict, kind: k, ai: typeof ai === 'number' ? Math.round(ai * 1000) / 1000 : null,
        parts: { prior: r1(prior), clues: r1(clues), ai: r1(aiPart), trust, change: r1(ch.evidence), thread: r1(thread), spam: r1(spamPoints) },
        proof: proof.slice(0, 3), changes: ch.codes, groups: Object.fromEntries([...groups].slice(0, 8)), single,
        ...(trusted ? { trusted: true, scored } : {})
    };
}

// The record's compact copy (rec.shadow): what the page needs, no text.
function shadowOf(result, facts, E) {
    try {
        const isPersonal = E && typeof E.isPersonalMailDomain === 'function' ? (d) => E.isPersonalMailDomain(d) : null;
        const p = result && result.ai && typeof result.ai.probability === 'number' ? result.ai.probability : null;
        const q = result && result.ai && typeof result.ai.spam === 'number' ? result.ai.spam : null;
        return judge({ signals: (result && result.signals) || [], ai: p, aiSpam: q, spamRule: !!(result && result.spam), kind: kindOf(result, facts, isPersonal), ctx: (result && result.extraFacts) || null, trusted: !!(result && result.status === 'trusted') });
    } catch (e) { return null; }
}

// Today's verdict in the same words: 'move' (moved or "would move"), 'spam' (moved as spam, 0.6.196), 'suspicious' (left
// for review) or 'none'.
function todayOf(action, trigger) {
    const moved = action === 'move' || action === 'would-move';
    return moved && trigger === 'spam' ? 'spam' : moved ? 'move' : action === 'flag' ? 'suspicious' : 'none';
}

// ---- The sample of mail nothing was recorded about (numbers only) -----------------------------------------------------
// Of the emails left alone (nothing recorded: most mail), one in SAMPLE_EVERY is kept as a row of numbers, and every one the
// combined score would flag or move: that is the only way to see what it would add where today's checks are silent. A row:
//   { k: sender kind, a: AI score (2 decimals) or null, L, v: its verdict, t: today's ('none' or 'promo'), ch: change codes,
//     g: clue groups' points, sg: (0.6.196) the signs' kinds and points, for Health → Proposed weights (how often each
//     sign is on mail today's checks leave alone) }
// and, only for a row it would flag or move, where to find the email: { u: the mailbox, m: Gmail's message id, d: the
// sender's domain }, as an email's record keeps them. Added up in memory and written every FLUSH_MS (one write, no read).
// (0.6.233) Written as mail is handled (maybeFlush, from the pipeline), not only on the timer: Cloud Run gives an instance CPU
// only while it handles a request, so the timer alone ran late. Each instance writes its own documents
// (shadow/<day>-<instance>-<part>, a new part every PER_DOC rows, far under Firestore's 1 MB): before 0.6.233 every
// instance added to one document a day and stopped at 1,500 rows a day, and a district's ordinary day is more. A row that
// can't be kept (the buffer full while the store is down, a day's MAX_PER_DAY reached, a write refused) is counted as
// dropped: written beside the rows, shown on Health -> Combined score, and noted in Activity once a day.
const SAMPLE_EVERY = 20;
const FLUSH_MS = 10 * 60 * 1000;
const FLUSH_ROWS = 300;   // written at once when this many wait
const MAX_BUFFER = 3000, MAX_PER_DAY = 20000, PER_DOC = 2500;
const INSTANCE = crypto.randomBytes(3).toString('hex');
let buffer = [], written = { day: '', n: 0, part: 0 }, dropped = { day: '', n: 0, pending: 0, noted: '' }, lastFlush = Date.now();
function drop(n, now = Date.now()) {
    const day = dayOf(now);
    if (dropped.day !== day) dropped = { day, n: 0, pending: 0, noted: dropped.noted };
    dropped.n += n; dropped.pending += n;
}
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
function signsRow(signals) {
    const out = {};
    for (const s of signals || []) {
        const k = s && s.kind ? String(s.kind).slice(0, 60) : '';
        if (!k || !(Number(s.weight) > 0) || Object.keys(out).length >= 16) continue;
        out[k] = Math.max(out[k] || 0, Number(s.weight));
    }
    return out;
}
function noteUnrecorded(shadow, { action, user, messageId, senderDomain, signals = null, random = Math.random, now = Date.now() } = {}) {
    if (!shadow) return false;
    const flags = shadow.verdict !== 'none', sampled = random() < 1 / SAMPLE_EVERY;
    if (!flags && !sampled) return false;
    if (buffer.length >= MAX_BUFFER) { drop(1, now); return false; }
    // s: 1 when drawn at random (the page's "per 1,000 emails" counts only these), 0 when kept only because it flags.
    const row = { id: crypto.randomBytes(5).toString('hex'), k: shadow.kind, a: typeof shadow.ai === 'number' ? Math.round(shadow.ai * 100) / 100 : null, L: shadow.L, v: shadow.verdict,
        t: action === 'promo' ? 'promo' : 'none', ch: shadow.changes, g: shadow.groups, sg: signsRow(signals), s: sampled ? 1 : 0 };
    if (flags) Object.assign(row, { u: String(user || '').slice(0, 320), m: String(messageId || '').slice(0, 64), d: String(senderDomain || '').slice(0, 200) });
    buffer.push(row);
    return true;
}
function take() { const out = buffer; buffer = []; return out; }
// Writes what waits: { written, dropped }. A refused write is tried again with the next one (kept in the buffer), unless
// Firestore says the document is too large: then a new part is started and those rows are counted as dropped.
async function flush(store, now = Date.now()) {
    if (!store || typeof store.addShadowRows !== 'function') return { written: 0, dropped: 0 };
    lastFlush = now;
    const day = dayOf(now);
    if (written.day !== day) written = { day, n: 0, part: 0 };
    let rows = take();
    const room = Math.max(0, MAX_PER_DAY - written.n);
    if (rows.length > room) { drop(rows.length - room, now); rows = rows.slice(0, room); }
    const lost = dropped.day === day ? dropped.pending : 0;
    if (!rows.length && !lost) return { written: 0, dropped: 0 };
    let done = 0;
    while (rows.length || (lost && !done)) {
        const part = Math.floor(written.n / PER_DOC);
        const chunk = rows.splice(0, Math.max(0, (part + 1) * PER_DOC - written.n));
        const note = done ? 0 : lost;
        try {
            await store.addShadowRows(day, chunk, { doc: `${day}-${INSTANCE}-${part}`, dropped: note });
            written.n += chunk.length; done += chunk.length || 0;
            if (note) dropped.pending -= note;
            if (!chunk.length) break;
        } catch (e) {
            if (/too large|exceeds|maximum.*size/i.test(String(e && e.message))) {
                drop(chunk.length, now); written.n = (part + 1) * PER_DOC; continue;
            }
            buffer = chunk.concat(rows, buffer);
            if (buffer.length > MAX_BUFFER) { drop(buffer.length - MAX_BUFFER, now); buffer = buffer.slice(0, MAX_BUFFER); }
            throw e;
        }
    }
    return { written: done, dropped: lost };
}
// (0.6.233) From the pipeline, as mail is handled: writes when FLUSH_MS has passed or FLUSH_ROWS wait.
async function maybeFlush(store, now = Date.now()) {
    if (!buffer.length && !(dropped.pending > 0)) return null;
    if (now >= lastFlush && now - lastFlush < FLUSH_MS && buffer.length < FLUSH_ROWS) return null;   // (a clock behind the last write: written)
    return flush(store, now);
}
// (0.6.233) Once a day per instance, the words for Activity when rows of the sample couldn't be kept (null otherwise).
function dropNote(now = Date.now()) {
    const day = dayOf(now);
    if (dropped.day !== day || !dropped.n || dropped.noted === day) return null;
    dropped.noted = day;
    return `Health → Combined score: ${dropped.n} row${dropped.n === 1 ? '' : 's'} of its sample of ordinary mail couldn't be kept today on one instance of the service (more mail than it keeps, or the database refused them). Its numbers per 1,000 emails rest on fewer emails; nothing else is affected.`;
}
let timer = null;
function start(store, { log = console } = {}) {
    if (timer) return;
    timer = setInterval(() => { if (buffer.length || dropped.pending > 0) flush(store).catch(e => log.error('combined score sample:', e)); }, FLUSH_MS);
    timer.unref();
}

module.exports = { SPAM, SPAM_AT, AI_SPAM_AT, signsRow, VERSION, MOVE_AT, SUSPICIOUS_AT, PRIOR, AI_TRUST, CHANGE, CLUE_PER_POINT, PROOF, GROUPS, SAMPLE_EVERY, FLUSH_MS,
    groupOf, kindOf, changesOf, judge, shadowOf, todayOf, noteUnrecorded, take, flush, maybeFlush, dropNote, start, dayOf, MAX_BUFFER, MAX_PER_DAY, PER_DOC,
    _reset: (at = Date.now()) => { buffer = []; written = { day: '', n: 0, part: 0 }; dropped = { day: '', n: 0, pending: 0, noted: '' }; lastFlush = at; } };
