'use strict';
// (0.6.164) The answers log: a compact entry for each email an admin answered Phishing, Safe or Spam, kept ANSWERS_LOG_DAYS
// (Settings → Policy → Answers kept for Proposed weights; 90 days by default, 35 to 365), so that Health → Proposed weights
// (src/dashboard/weights.js) can learn from more answers than the records hold (RETENTION_DAYS, 35 by default). Nothing that
// judges email reads it.
//
// An entry holds ONLY what weights.js reads: the answer (phishing / safe / spam), when it was given, the sign kinds and their
// points (the dashboard's answerSigns: no sign's words), the rule score and status, the AI's phishing score, the sender kind
// (company / personal / unconfirmed / inside: worked out here, the domain itself not kept), a one-way hash of the campaign
// key (to count one per campaign) and the version that judged the email (app, checks level, AI model). Never a subject, an
// address, a domain, a name, a link, a sign's words or any of the email's text. Its id is a one-way hash of the record's key.
//
// The stores (store/memory.js, store/firestore.js) keep it up to date themselves: whenever a record's answer is written
// (answered, changed, undone, Not sure, a re-scan), the record's entry is written again or deleted (sync). Answers given by
// themselves (a remembered answer, a near copy), Not sure, promotional mail and a reader's own move back aren't kept. Entries
// older than the window are deleted by the hourly job's cleanup (purge). Records answered before 0.6.164 that are still kept
// are copied in once (Service.seedAnswersLog, the hourly job).
const crypto = require('crypto');

const DEFAULT_DAYS = 90, MIN_DAYS = 35, MAX_DAYS = 365;
const MAX_SIGNS = 60;
const KINDS = ['company', 'personal', 'unconfirmed', 'inside'];
// A record's fields that carry its answer: a patch touching any of them writes the entry again (or deletes it).
const ANSWER_FIELDS = ['falseAlarm', 'spam', 'unclear', 'markedBy', 'autoAnswered', 'action', 'undo'];

const hash = (s) => crypto.createHash('sha256').update(`spruce-answers-log|${s}`).digest('hex').slice(0, 32);
// The entry's id: a one-way hash of the record's key (which holds a mailbox address).
const idOf = (key) => hash(`key|${key}`);
// The campaign, one-way: copies of one email count once (weights.js), whether they are in the records or only here.
const campaignHashOf = (r) => hash(`campaign|${(r && (r.campaign || r.key)) || ''}`);

// The answer an admin gave, as the log keeps it, or null (not answered, Not sure, answered by itself, promotional).
function answerOf(r) {
    if (!r || !r.markedBy || r.autoAnswered || r.unclear || r.action === 'promo') return null;
    if (r.falseAlarm === true) return 'safe';
    if (r.falseAlarm === false) return r.spam ? 'spam' : 'phishing';
    return null;
}
const touches = (patch) => !!patch && ANSWER_FIELDS.some(k => Object.prototype.hasOwnProperty.call(patch, k));

// What is needed to work out the sender kind and a sign's group (read once, lazily: the engine and the dashboard's groups).
let personalFn, categoryFn;
function isPersonalDefault(domain) {
    if (personalFn === undefined) { try { personalFn = require('./engine/spruce').load().isPersonalMailDomain; } catch (e) { personalFn = null; } }
    return personalFn ? personalFn(domain) : false;
}
function categoryDefault(x) {
    if (categoryFn === undefined) { try { categoryFn = require('./dashboard/aggregate').signalCategory; } catch (e) { categoryFn = null; } }
    return categoryFn ? categoryFn(x) : 'Other signs';
}
const short = (s, n) => String(s == null ? '' : s).slice(0, n);

// The entry for a whole record (as the store holds it), or null when it isn't an admin's answer.
// opts: { now, isPersonal, category } (isPersonal and category: the engine's and the dashboard's by default).
function entryOf(r, { now = Date.now(), isPersonal = isPersonalDefault, category = categoryDefault } = {}) {
    const a = answerOf(r);
    if (!a) return null;
    const W = require('./dashboard/weights');
    const signs = new Map();
    for (const s of W.signsOf(r, category)) {
        const k = short(s.key, 80);
        if (!signs.has(k) || signs.get(k) < s.weight) signs.set(k, s.weight);
    }
    const p = r.ai && typeof r.ai.probability === 'number' && Number.isFinite(r.ai.probability) ? Math.round(r.ai.probability * 10000) / 10000 : null;
    const ver = r.ver && typeof r.ver === 'object' ? { app: short(r.ver.app, 24), checks: Number(r.ver.checks) || 0, model: short(r.ver.model, 60) } : null;
    const at = Number((r.undo && r.undo.at) || 0) || now;
    return {
        a, at,
        s: [...signs].slice(0, MAX_SIGNS).map(([k, w]) => ({ k, w })),
        sc: typeof r.score === 'number' && Number.isFinite(r.score) ? r.score : [...signs.values()].reduce((x, y) => x + y, 0),
        st: short(r.status, 16),
        ai: p,
        kd: W.senderKind(r, isPersonal),
        c: campaignHashOf(r),
        v: ver,
        ...(a === 'phishing' && r.takeover === true ? { tk: 1 } : {})   // (0.6.198) a real account taken over
    };
}
// The entry a record answered before the log existed gets (the hourly job's seeding): its answer's date as the record says it.
function seedEntryOf(r, opts = {}) {
    const at = Number((r && r.undo && r.undo.at) || (r && r.releasedAt) || (r && r.updatedAt) || (r && r.processedAt) || 0) || Date.now();
    return entryOf(r, Object.assign({}, opts, { now: at }));
}

// Keeps a record's entry in step with it (called by the stores after a record is saved or changed). Never throws: the log
// is for a proposal, and an answer must never fail because of it.
async function sync(store, r, { onlySave = false } = {}) {
    try {
        if (!r || !r.key) return;
        const e = entryOf(r);
        if (e) await store.putAnswer(idOf(r.key), e);
        else if (!onlySave) await store.deleteAnswer(idOf(r.key));
    } catch (err) {
        ((store && store.log && store.log.error) ? store.log : console).error('answers log:', err && err.message ? err.message : err);
    }
}

// A log entry as weights.js reads a record (answeredRows): the answer, the signs, the scores, the sender kind, the campaign.
function asRecord(e) {
    if (!e || !['phishing', 'safe', 'spam'].includes(e.a)) return null;
    return { key: `log:${e.id}`, logId: e.id, campaignHash: e.c, markedBy: 'answers log', falseAlarm: e.a === 'safe', spam: e.a === 'spam',
             answerSigns: Array.isArray(e.s) ? e.s : [], ai: typeof e.ai === 'number' ? { probability: e.ai } : null,
             score: typeof e.sc === 'number' ? e.sc : undefined, status: e.st || '', logKind: KINDS.includes(e.kd) ? e.kd : 'unconfirmed', answeredAt: e.at, fromLog: true,
             ...(e.v && typeof e.v === 'object' ? { ver: { checks: Number(e.v.checks) || 0, model: typeof e.v.model === 'string' ? e.v.model : '' } } : {}) };   // (0.6.196: its checks level, for today's points; 0.6.256: and its AI model)
}

// The setting: a whole number of days from MIN_DAYS to MAX_DAYS, or null.
const validDays = (v) => { const n = Number(v); return Number.isInteger(n) && n >= MIN_DAYS && n <= MAX_DAYS ? n : null; };

module.exports = { entryOf, seedEntryOf, answerOf, touches, sync, idOf, campaignHashOf, asRecord, validDays, DEFAULT_DAYS, MIN_DAYS, MAX_DAYS, ANSWER_FIELDS, KINDS };
