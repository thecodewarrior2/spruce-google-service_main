'use strict';
// (0.6.160) Health → Proposed weights: what each rule sign's points would be if they were learned from the organization's
// own answers, as a PROPOSAL. Nothing here judges email: the points used to judge stay in the engine (vendor/spruce/,
// src/engine/), and only a later version, made by the maintainer, can change them. This file reads stored records only
// (never an email's text: none is stored) and works out:
//
//   1. The data: every email an admin answered (Review, Mark safe, an email's page, a campaign's answer, a reader's report
//      once an admin answered it), in the records kept and (0.6.164) in the answers log (src/answers-log.js: a compact entry
//      per answer, kept ANSWERS_LOG_DAYS, 90 by default), one entry per answered email (a record still kept is read from
//      the records, its log entry left out). Phishing = 1, Safe = 0. Spam answers are left out of the fit (spam isn't phishing, and
//      the move and suspicious lines are about phishing): they are only counted. Answers given by themselves (a remembered
//      answer, a near copy, a dismissed campaign: autoAnswered), "Not sure", a reader's own move back with no admin answer,
//      and promotional mail are left out. Copies of one email (a campaign) count once per answer, so that one campaign of 300
//      copies doesn't outweigh 300 different emails. An undone answer is gone from the record, so it isn't counted.
//   2. The features of each answered email: each sign kind present (yes or no), the AI's phishing score (its log-odds; and
//      whether it had none), and the sender kind (a company Gmail confirmed with DMARC, a personal free-mail account, a
//      sender Gmail couldn't confirm, or inside the organization). Signs seen on fewer than MIN_SIGN answered emails don't
//      get their own weight ("not enough answers"); their points go into one shared feature (per point), so they don't
//      lean on the others.
//   3. The fit: a logistic regression with an L2 penalty (LAMBDA, not on the intercept), each class weighted so that Safe
//      and Phishing count equally however many of each there are, by Newton's method. Only with at least MIN_CLASS answered
//      Phishing and MIN_CLASS answered Safe; otherwise "not enough answers" and nothing else.
//   4. Points: a sign's coefficient is in log-odds; its proposed points are coefficient ÷ b, where b is what one of TODAY's
//      points is worth in log-odds on the same answered emails: the same fit with today's points as one feature (beside the
//      AI score and the sender kind). So one proposed point is the same amount of evidence as one point today, on average,
//      and the lines keep their meaning (3 suspicious, 5 moved); only how the points are shared between the signs moves.
//      When today's points carry almost nothing (b under 0.05), a fixed scale is used instead: 5 points = log(19), the odds
//      of 95 to 5. Proposed points are never below 0 (the rules don't subtract) and are rounded to half a point.
//   5. Intervals: BOOT bootstrap resamples (the answered emails drawn again with replacement, fitted again with the same s),
//      the 2.5th and 97.5th percentiles. A sign whose current points are inside its interval: "keep".
//   6. The expected effect: FOLDS-fold cross-validation (each email judged with weights fitted without it): how many answered
//      emails would be moved, or at least suspicious, with the proposal compared with today's points.
//   7. The AI's move line per sender kind, by cross-validation: in each fold, the middle of the range of lines that keep false
//      alarms (answered Safe at or above the line) at or below today's count while catching at least today's answered
//      Phishing on the training part, measured on the held-out part; the proposal is the folds' median line.
//   (0.6.196) Three corrections:
//   8. Today's points: a record keeps the points its sign had when it was judged, so an answer from before a change of
//      points (duplicate-headers went from 2 to 4 in 0.6.169) told the fit and the page the old points. Each row keeps its
//      checks level (the record's ver.checks, the answers log's v.checks); a sign whose points are one number at each
//      checks level is given the points it has at the newest level seen (todayOf), and the row's score is corrected by
//      the difference. A sign whose points vary at one level (several levels of evidence) keeps each row's own.
//   9. How the policy uses points: it moves on 5 points OR the AI at its line, never adding the two. So the points are
//      learned where they decide: on the answered emails the AI's score alone doesn't move (outside the organization at
//      or above the move line: left out of the fit and counted), and without the AI's score as evidence beside them.
//  11. (0.6.198) A sign with several levels of evidence (its points vary at one checks level: dangerous-links is 2, 3 or 5
//      by what the link checks found) is fitted per level: each level is its own feature, "kind@points"
//      ("dangerous-links@5"), with its own proposal, interval and minimum of answers, instead of one weight for all levels.
//  10. The mail nobody answers: only flagged mail is recorded, so the answers can't say how often a sign is on ordinary
//      mail. The combined score's sample (src/combined.js: one email in 20 of the mail today's checks leave alone, its
//      signs' kinds and points, no text) gives, per sign, how often it is there per 1,000 such emails, and how many of
//      them the proposal would flag or move that today's points don't.
//  (0.6.256) Five corrections:
//  12. Level 0 (an answer from before levels were kept) is no checks level: it holds every version before them. Today's
//      points are read only from levels above 0, and a sign "varies" only when it has two points at one of those. A sign
//      seen only at level 0 has no points known today, and a sign with several levels of evidence (the engine's, ENGINE_LEVELS,
//      or two points at one level above 0) is never re-read at one level's points, and keeps only the points
//      seen within RECENT_LEVELS of the newest level that has it: an answered email carrying such a sign at points no
//      longer given (or not known) is left out of the fit and the expected effect ("points changed since", listed by
//      sign), unless the AI's score alone moves it (its points don't decide). With no level above 0 at all, level 0 is
//      read as one level, as before.
//  13. The AI's move line (7) is worked out on every answered email: those the AI's score moves are the ones at the line.
//  14. "A flag that wasn't from the points" is read from the points the email had when it was judged, not today's: an
//      email moved on its points whose points are lower today is no longer counted as moved by something else.
//  15. The verdict: worse when it would miss phishing or move more genuine mail (answered Safe, or the mail left alone);
//      mixed when it flags more genuine mail somewhere and fewer elsewhere; better when only fewer.
//  16. The answers by checks level (recent, older, before levels were kept), and each answer's status and AI model in
//      the export.
//  (0.6.257) The method:
//  17. The penalty pulls each sign towards TODAY's points (in log-odds, by the same scale), not towards 0: a sign with few
//      answers stays near where it is instead of drifting to "lower", and only answers that disagree move it.
//  18. Copies: an answered email's group is its answer, signs, AI score and sender kind (copies of one email that kept no
//      campaign code share them). The intervals resample groups, not rows, and work the scale out again in each resample;
//      the cross-validation's folds keep a group together, so a copy is never judged with points fitted on its twin.
//  19. The AI's move line (7) uses only the answers scored by today's AI model (opts.model): another model's scores say
//      nothing about today's line. The page lists the answers by model.
//  20. The mail nobody answers, as evidence: only flagged mail gets answered, so the answered Safe are false alarms of
//      today's checks, and a sign that caused them looks like evidence of genuine mail. A second fit (withOrdinary) adds
//      the combined score's sample of the mail left alone as Safe, weighted together as much as the answered Safe, and
//      shows its points, held-out effect (the sample is in every fold's training part) and verdict beside the first.
const AL = require('../answers-log');
const DAY = 24 * 60 * 60 * 1000;
const MIN_CLASS = 30, MIN_SIGN = 10, MIN_KIND = 10, MAX_SIGNS = 40, BOOT = 200, FOLDS = 5, LAMBDA = 1, RECENT_LEVELS = 10;
const MOVE = 5, SUSPICIOUS = 3;
const FIXED_SCALE = 5 / Math.log(19);
const KINDS = ['company', 'personal', 'unconfirmed', 'inside'];
// (0.6.168) Signs that say only where the sender is: outside-org is on every email from outside the organization, so beside
// the intercept and the "inside" sender kind it carries no evidence of its own, and the fit loaded points on it instead of the
// intercept (one organization's answers proposed 9 points for it, which would move nearly all outside mail). Left out of the
// fit and the proposal; their points stay as they are, and the page says so.
const BASELINE_SIGNS = new Set(['outside-org']);
// (0.6.256) The signs whose points the engine sets by what it found (dangerous-links: 2, 3 or 5 by what the link checks
// found), as the engine's code gives them: their points are never read as "changed since" (each answer keeps its own), even
// when the answers show only one of their levels. test/weights.test.js reads the engine's code and fails when a sign with
// several points there is missing here. The groups ("other: …") are several signs each, so they always count as several.
const ENGINE_LEVELS = new Set(['adult-picture', 'app-consent', 'attachment-otx', 'brand-name-likely', 'callback-bill-other', 'callback-number-reported',
    'classroom-invite-outside', 'dangerous-links', 'device-code', 'fake-reply', 'file-named-for-reader', 'forged-check-text', 'forged-received',
    'hidden-decoy-link', 'paste-command', 'safety-claim', 'sender-colleague-name', 'sender-domain-spam', 'sliced-picture-body', 'young-link-domain',
    // (0.6.275) the newer signs with several levels, and two raised by what else the email holds; (0.6.284) scareware, odd-archive; (0.6.291) gov-registration-fee
    'user-page-lure', 'link-carries-reader', 'job-scam', 'high-risk-request', 'qr-code', 'scareware', 'odd-archive', 'gov-registration-fee']);
const severalLevels = (k) => ENGINE_LEVELS.has(k) || /^other:/.test(k);
const KIND_WORDS = { company: 'A company Gmail confirmed (DMARC passed)', personal: 'A personal free-mail account', unconfirmed: 'A sender Gmail couldn\'t confirm', inside: 'Inside the organization' };

// A small seeded random generator (the same answers give the same intervals each time).
function rng(seed) {
    let a = seed >>> 0;
    return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

// The sign keys and points on a record: the dashboard's cache keeps them for answered records (answerSigns, src/dashboard/
// cache.js); a whole record from the store has its signals. Only signs that count (points above 0) and the measured route
// signs (0 for now). A sign without a kind is grouped as the dashboard groups it ("other: …").
function signsOf(r, category) {
    if (Array.isArray(r.answerSigns)) return r.answerSigns.map(s => ({ key: s.k, weight: Number(s.w) || 0 }));
    const out = [];
    for (const s of r.signals || []) {
        if (!s || !(s.weight > 0 || /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(String(s.kind || '')))) continue;
        out.push({ key: s.kind || `other:${category ? category(s) : 'Other signs'}`, weight: Number(s.weight) || 0 });
    }
    return out;
}
const regOf = (d) => String(d || '').toLowerCase().split('.').slice(-2).join('.');
// The sender kind: inside (the record's own verdict, or a Classroom notification or share from one of your people), a personal
// free-mail account, a company Gmail confirmed (DMARC passed for the From domain's organization), or unconfirmed.
function senderKind(r, isPersonal) {
    if (r.logKind && KINDS.includes(r.logKind)) return r.logKind;   // (0.6.164: an answers-log entry keeps only the kind)
    if (r.inside === true || r.classroomInside || r.shareInside) return 'inside';
    const domain = String((r.sender && r.sender.domain) || '').toLowerCase();
    let personal = false;
    try { personal = !!(isPersonal && domain && isPersonal(domain)); } catch (e) { personal = false; }
    if (personal) return 'personal';
    const a = r.auth || {};
    if (a.dmarc === 'pass' && domain && (!a.headerFrom || regOf(a.headerFrom) === regOf(domain))) return 'company';
    return 'unconfirmed';
}
const labelOf = (r) => (r.falseAlarm === true ? 0 : r.falseAlarm === false && !r.spam && !r.unclear ? 1 : null);

// The answered emails, one row each (copies of one email once per answer), and what was left out.
// (0.6.164) log: the answers log's entries (src/answers-log.js; { id, a, at, s, sc, st, ai, kd, c, v }) answered since
// logSince: each one whose record isn't among the records read is added (an email whose record is still kept is read from
// its record, the one the dashboard shows). Copies of one campaign count once whichever of the two they come from (its key
// one-way, as the log keeps it). fromLog: how many rows came from the log only; oldest: the earliest answer among them.
function answeredRows(records, { isPersonal = null, category = null, log = null, logSince = 0 } = {}) {
    const rows = [], seen = new Set();
    const left = { spam: 0, auto: 0, notSure: 0, readerOnly: 0, promotional: 0, copies: 0 };
    let all = records || [], fromLog = 0, oldest = null;
    if (Array.isArray(log) && log.length) {
        const kept = new Set();
        for (const r of all) if (r && r.key) kept.add(AL.idOf(r.key));
        const extra = log.filter(e => e && e.id && !kept.has(e.id) && (Number(e.at) || 0) >= logSince).map(AL.asRecord).filter(Boolean);
        all = all.concat(extra);
    }
    for (const r of all) {
        if (!r) continue;
        if (r.action === 'promo') { if (r.markedBy) left.promotional++; continue; }
        if (!r.markedBy) { if (r.falseAlarm === true && r.releasedByUser) left.readerOnly++; continue; }
        if (r.autoAnswered) { left.auto++; continue; }
        if (r.unclear) { left.notSure++; continue; }
        if (r.falseAlarm === false && r.spam) { left.spam++; continue; }
        const y = labelOf(r);
        if (y === null) continue;
        const id = `${r.campaignHash || AL.campaignHashOf(r)}|${y}`;
        if (seen.has(id)) { left.copies++; continue; }
        seen.add(id);
        if (r.fromLog) { fromLog++; if (oldest === null || r.answeredAt < oldest) oldest = r.answeredAt; }
        const signs = new Map();
        for (const s of signsOf(r, category)) if (!signs.has(s.key) || signs.get(s.key) < s.weight) signs.set(s.key, s.weight);
        const p = r.ai && typeof r.ai.probability === 'number' ? r.ai.probability : null;
        const checks = Number((r.ver && r.ver.checks) || 0) || 0;
        const score = typeof r.score === 'number' ? r.score : [...signs.values()].reduce((a, b) => a + b, 0);
        // (0.6.256) judged: the score the email had when it was judged (14, at the top); model: the AI model that scored it.
        const model = String((r.ver && r.ver.model) || (r.ai && r.ai.model) || '') || null;
        const kind = senderKind(r, isPersonal);
        // (0.6.257) group: copies of one email share it (18, at the top).
        const group = JSON.stringify([y, [...signs].sort((a, b) => a[0].localeCompare(b[0])), p === null ? null : Math.round(p * 10000), kind]);
        rows.push({ y, signs, ai: p, kind, score, judged: score, status: r.status || '', checks, model, group });
    }
    return { rows, left, fromLog, oldest };
}

// (0.6.196) Today's points (8, at the top): { today: Map(kind → points), level, remapped: rows changed, varies: [kinds] }.
// Changes the rows in place (their signs' points and score).
// (0.6.256, 12 at the top) And current: Map(kind → Set(points given today)) for the signs that vary, unknown: [kinds seen
// only at level 0], with level 0 no level of its own (unless no answer has a level above 0).
function todayPoints(rows, level = null) {
    const byKind = new Map();   // kind → Map(level → Set(points))
    let top = Number(level) || 0, known = false;
    for (const r of rows) {
        if (!level && r.checks > top) top = r.checks;
        if (r.checks > 0) known = true;
        for (const [k, w] of r.signs) {
            const m = byKind.get(k) || new Map(); const set = m.get(r.checks) || new Set();
            set.add(w); m.set(r.checks, set); byKind.set(k, m);
        }
    }
    const today = new Map(), varies = [], current = new Map(), unknown = [];
    for (const [k, m] of byKind) {
        // The levels that say what the points are: above 0 (or every one, 0 included, when no answer has a level).
        const lv = [...m.keys()].filter(x => !known || x > 0);
        if (!lv.length) { unknown.push(k); continue; }
        const newest = Math.max(...lv);
        if (lv.some(x => m.get(x).size > 1) || (known && severalLevels(k))) {
            varies.push(k);
            const now = new Set();
            for (const x of lv) if (!known || x >= newest - RECENT_LEVELS) for (const w of m.get(x)) now.add(w);
            current.set(k, now);
            continue;
        }
        // The newest level that has the sign (0 = a record from before levels were kept: only when no answer has a level).
        if (newest > 0 || !known) today.set(k, [...m.get(newest)][0]);
    }
    let remapped = 0;
    for (const r of rows) {
        let changed = false;
        for (const [k, w] of r.signs) {
            const t = today.get(k);
            if (t === undefined || t === w) continue;
            r.signs.set(k, t); r.score += t - w; changed = true;
        }
        remapped += changed;
    }
    // (0.6.256) Each row's signs whose points today aren't known: r.stale (kinds), or none.
    for (const r of rows) {
        const st = [];
        for (const [k, w] of r.signs) {
            if (BASELINE_SIGNS.has(k)) continue;
            if (unknown.includes(k) || (current.has(k) && !current.get(k).has(w))) st.push(k);
        }
        r.stale = st.length ? st : null;
    }
    return { today, level: top, remapped, varies, current, unknown };
}

// (0.6.256) The answered emails by the checks level that judged them: within RECENT_LEVELS of today's level, older, and
// before levels were kept (0).
function byLevelOf(rows, level) {
    const out = { level, recentFrom: Math.max(1, level - RECENT_LEVELS), recent: { phishing: 0, safe: 0 }, older: { phishing: 0, safe: 0 }, unknown: { phishing: 0, safe: 0 } };
    for (const r of rows) {
        const b = !r.checks ? out.unknown : r.checks >= out.recentFrom ? out.recent : out.older;
        if (r.y === 1) b.phishing++; else b.safe++;
    }
    return out;
}

// (0.6.198) The signs with several levels (11, at the top): each row's sign renamed "kind@points". Returns the kinds split.
const levelKey = (k, w) => `${k}@${Math.round(w * 10) / 10}`;
function splitLevels(rows, varies) {
    const split = new Set((varies || []).filter(k => !BASELINE_SIGNS.has(k)));
    if (!split.size) return split;
    for (const r of rows) {
        let changed = false;
        const next = new Map();
        for (const [k, w] of r.signs) { if (split.has(k)) { next.set(levelKey(k, w), w); changed = true; } else next.set(k, w); }
        if (changed) r.signs = next;
    }
    return split;
}

// (0.6.196) The fit's rows (9, at the top): the answered emails the AI's score alone doesn't move.
const aiMoves = (r, cfg) => r.kind !== 'inside' && r.ai !== null && r.ai >= cfg.aiThreshold;

// Solves A x = b (A symmetric positive definite after the penalty) by Gaussian elimination with partial pivoting.
function solve(A, b) {
    const n = b.length, M = A.map((row, i) => row.concat([b[i]]));
    for (let c = 0; c < n; c++) {
        let p = c;
        for (let r = c + 1; r < n; r++) if (Math.abs(M[r][c]) > Math.abs(M[p][c])) p = r;
        if (Math.abs(M[p][c]) < 1e-12) return null;
        if (p !== c) { const t = M[p]; M[p] = M[c]; M[c] = t; }
        for (let r = c + 1; r < n; r++) {
            const f = M[r][c] / M[c][c];
            if (!f) continue;
            for (let k = c; k <= n; k++) M[r][k] -= f * M[c][k];
        }
    }
    const x = new Array(n).fill(0);
    for (let r = n - 1; r >= 0; r--) { let s = M[r][n]; for (let k = r + 1; k < n; k++) s -= M[r][k] * x[k]; x[r] = s / M[r][r]; }
    return x;
}
const sigmoid = (z) => (z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z)));

// L2-penalized, weighted logistic regression by Newton's method. X: sparse rows ([[index, value], …]; index 0, the intercept,
// is on every row and isn't penalized), y: 0/1, w: each row's weight, d: the number of coefficients.
// (0.6.257) center: what the penalty pulls each coefficient towards (0 when none), 17 at the top.
function fitLogistic(X, y, w, d, { lambda = LAMBDA, start = null, iters = 30, center = null } = {}) {
    let beta = start ? start.slice() : center ? center.slice() : new Array(d).fill(0);
    for (let it = 0; it < iters; it++) {
        const g = new Array(d).fill(0), H = Array.from({ length: d }, () => new Array(d).fill(0));
        for (let i = 0; i < X.length; i++) {
            const row = X[i];
            let z = 0;
            for (const [j, v] of row) z += beta[j] * v;
            const p = sigmoid(z), wi = w[i], r = wi * (p - y[i]), q = wi * p * (1 - p);
            for (const [j, v] of row) { g[j] += r * v; const Hj = H[j]; for (const [k, u] of row) Hj[k] += q * v * u; }
        }
        for (let j = 0; j < d; j++) { const l = j === 0 ? 1e-6 : lambda; g[j] += (j === 0 ? 0 : lambda * (beta[j] - (center ? center[j] || 0 : 0))); H[j][j] += l; }
        const step = solve(H, g);
        if (!step) break;
        let big = 0;
        for (let j = 0; j < d; j++) { beta[j] -= step[j]; big = Math.max(big, Math.abs(step[j])); }
        if (big < 1e-7) break;
    }
    return beta;
}

// The design: [intercept, (unused: the AI, 0.6.196), (unused), personal, unconfirmed, inside, rarer signs (per point), each
// sign…]. (0.6.196) The AI's score isn't evidence beside the points: the policy never adds them (9, at the top).
function designOf(rows, keys) {
    const at = new Map(keys.map((k, i) => [k, 7 + i]));
    return rows.map(r => {
        const x = [[0, 1]];
        if (r.kind === 'personal') x.push([3, 1]); else if (r.kind === 'unconfirmed') x.push([4, 1]); else if (r.kind === 'inside') x.push([5, 1]);
        let rare = 0;
        for (const [k, wt] of r.signs) { if (BASELINE_SIGNS.has(k)) continue; const j = at.get(k); if (j !== undefined) x.push([j, 1]); else rare += wt; }
        if (rare) x.push([6, rare]);
        return x;
    });
}
const D_FIXED = 7;
// (0.6.257) wt: each row's own weight (1, or the mail left alone's: 20 at the top); the classes still count equally.
function classWeights(y, wt = null) {
    let n1 = 0, n0 = 0;
    y.forEach((v, i) => { const a = wt ? wt[i] : 1; if (v === 1) n1 += a; else n0 += a; });
    const n = n1 + n0;
    return y.map((v, i) => (wt ? wt[i] : 1) * (v === 1 ? n / (2 * Math.max(1e-9, n1)) : n / (2 * Math.max(1e-9, n0))));
}
const weightsOf = (rows) => (rows.some(r => r.wt !== undefined && r.wt !== 1) ? rows.map(r => (r.wt === undefined ? 1 : r.wt)) : null);
// Points per unit of log-odds (see the top): 1 ÷ what one of today's points is worth, fitted on the same rows.
const MIN_POINT_LOGODDS = 0.05;
function scaleOf(rows) {
    const X = rows.map(r => {
        const x = [[0, 1]];
        if (r.kind === 'personal') x.push([3, 1]); else if (r.kind === 'unconfirmed') x.push([4, 1]); else if (r.kind === 'inside') x.push([5, 1]);
        if (r.score) x.push([6, r.score]);
        return x;
    });
    const y = rows.map(r => r.y);
    const b = fitLogistic(X, y, classWeights(y, weightsOf(rows)), 7)[6];
    if (b >= MIN_POINT_LOGODDS) return { s: 1 / b, anchor: 'today', perPoint: b };
    return { s: FIXED_SCALE, anchor: 'fixed', perPoint: b };
}
const half = (x) => Math.round(x * 2) / 2;
const pointsOf = (b, s) => Math.max(0, b * s);
function quantile(sorted, q) {
    if (!sorted.length) return null;
    const pos = (sorted.length - 1) * q, lo = Math.floor(pos), hi = Math.ceil(pos);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}
const mode = (list) => { const c = new Map(); for (const v of list) c.set(v, (c.get(v) || 0) + 1); return [...c].sort((a, b) => b[1] - a[1] || b[0] - a[0])[0][0]; };

// How an answered email would be judged with these points (a simplification of policy.js decide, for counting only): moved
// on 5 points, a flag that wasn't from the points (a phishing list, a dangerous link), or the AI at the move line for a sender
// outside; suspicious on 3 points (not from a company Gmail confirmed with the AI under the suspicious line), a caution that
// wasn't from the points, or the AI at the suspicious line.
function judgeRow(r, points, cfg) {
    const ai = r.ai, outside = r.kind !== 'inside';
    // (0.6.256) From the points it had when it was judged (14, at the top), not today's.
    const judged = typeof r.judged === 'number' ? r.judged : r.score;
    const baseFlag = r.status === 'flagged' && judged < MOVE, baseCaution = r.status === 'caution' && judged < SUSPICIOUS;
    const moved = points >= MOVE || baseFlag || (ai !== null && outside && ai >= cfg.aiThreshold);
    const aiSusp = ai !== null && ai >= cfg.aiSuspicious;
    const rulesSusp = points >= SUSPICIOUS && !(r.kind === 'company' && !aiSusp);
    return { moved, flagged: moved || rulesSusp || baseCaution || aiSusp };
}
// The email's points with proposed points for the signs that have them (the others keep their own).
function proposedPoints(r, proposed) {
    let p = r.score;
    for (const [k, wt] of r.signs) if (proposed.has(k)) p += proposed.get(k) - wt;
    return p;
}

// (0.6.257) What the penalty pulls towards (17, at the top): today's points in log-odds (1 ÷ s per point), 0 for the context.
function centerOf(keys, current, s) {
    const c = new Array(D_FIXED + keys.length).fill(0);
    c[6] = 1 / s;
    keys.forEach((k, i) => { c[D_FIXED + i] = (Number(current && current.get(k)) || 0) / s; });
    return c;
}
// (0.6.257) The scale, then the fit pulled towards today's points, then the proposed points.
function fitPoints(rows, keys, current) {
    const sc = scaleOf(rows);
    const { beta, X, y, w } = fitAll(rows, keys, { center: centerOf(keys, current, sc.s) });
    return Object.assign({ beta, X, y, w, proposed: new Map(keys.map((k, i) => [k, half(pointsOf(beta[D_FIXED + i], sc.s))])) }, sc);
}
// (0.6.257) The groups (18, at the top): each group's row indices, in first-seen order.
function groupsOf(rows) {
    const at = new Map(), out = [];
    rows.forEach((r, i) => { const g = r.group || `row${i}`; if (!at.has(g)) { at.set(g, out.length); out.push([]); } out[at.get(g)].push(i); });
    return out;
}
function fitAll(rows, keys, opts = {}) {
    const X = designOf(rows, keys), y = rows.map(r => r.y), w = classWeights(y, weightsOf(rows));
    const beta = fitLogistic(X, y, w, D_FIXED + keys.length, opts);
    return { beta, X, y, w };
}

// The proposal. records: the stored records (the dashboard's cache); opts: { now, aiThreshold, aiSuspicious, isPersonal,
// category, days, recordDays, log, boot, folds, seed }. days: the answers log's window (ANSWERS_LOG_DAYS), recordDays: the
// records' (both for the page); log: the answers log's entries (answered in the last `days`).
function proposal(records, opts = {}) {
    const now = opts.now || Date.now();
    const cfg = { aiThreshold: typeof opts.aiThreshold === 'number' ? opts.aiThreshold : 0.9, aiSuspicious: typeof opts.aiSuspicious === 'number' ? opts.aiSuspicious : 0.65 };
    const answered = answeredRows(records, Object.assign({}, opts, { logSince: opts.days ? now - opts.days * DAY : 0 }));
    const { left, fromLog, oldest } = answered;
    const points = todayPoints(answered.rows, opts.checksLevel);
    const levels = splitLevels(answered.rows, points.varies);
    // (0.6.256) The answers whose points today aren't known (12, at the top): left out unless the AI's score alone moves them.
    const usable = answered.rows.filter(r => !r.stale || aiMoves(r, cfg));
    const staleRows = answered.rows.filter(r => r.stale && !aiMoves(r, cfg)), staleBy = new Map();
    for (const r of staleRows) for (const k of r.stale) staleBy.set(k, (staleBy.get(k) || 0) + 1);
    const stale = { phishing: staleRows.filter(r => r.y === 1).length, safe: staleRows.filter(r => r.y === 0).length,
                    signs: [...staleBy].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 20).map(([key, n]) => ({ key, n, unknown: points.unknown.includes(key) })) };
    const rows = usable.filter(r => !aiMoves(r, cfg));
    const aiDecided = { phishing: usable.filter(r => aiMoves(r, cfg) && r.y === 1).length, safe: usable.filter(r => aiMoves(r, cfg) && r.y === 0).length };
    const phishing = answered.rows.filter(r => r.y === 1).length, safe = answered.rows.length - phishing;
    const fitPhishing = rows.filter(r => r.y === 1).length, fitSafe = rows.length - fitPhishing;
    const base = { aiDecided, todayPoints: { level: points.level, remapped: points.remapped, varies: points.varies.slice(0, 40), split: [...levels].slice(0, 40), unknown: points.unknown.slice(0, 40), recentLevels: RECENT_LEVELS }, stale, byLevel: byLevelOf(answered.rows, points.level), models: modelsOf(answered.rows), model: opts.model || null, at: now, days: opts.days || null, recordDays: opts.recordDays || null, answers: answered.rows.length, fromLog, oldestFromLog: oldest, phishing, safe, left, minimums: { perAnswer: MIN_CLASS, perSign: MIN_SIGN, perKind: MIN_KIND }, aiThreshold: cfg.aiThreshold, aiSuspicious: cfg.aiSuspicious };
    if (fitPhishing < MIN_CLASS || fitSafe < MIN_CLASS) {
        const ai = aiDecided.phishing + aiDecided.safe ? ` (left out: ${aiDecided.phishing + aiDecided.safe} the AI's score moves on its own, where points don't decide)` : '';
        const old = stale.phishing + stale.safe ? ` (left out: ${stale.phishing + stale.safe} whose signs' points changed since they were judged)` : '';
        return Object.assign(base, { enough: false, why: `Not enough answers yet: ${fitPhishing} answered Phishing and ${fitSafe} answered Safe${ai}${old}; at least ${MIN_CLASS} of each are needed before anything is proposed.` });
    }
    // Each sign: how many answered emails carry it, and its points today (the most common; the range when it varies).
    const stats = new Map();
    const baseline = new Map();
    for (const r of rows) for (const [k, wt] of r.signs) {
        if (BASELINE_SIGNS.has(k)) { const b = baseline.get(k) || { key: k, phishing: 0, safe: 0, weights: [] }; if (r.y === 1) b.phishing++; else b.safe++; b.weights.push(wt); baseline.set(k, b); continue; }
        const s = stats.get(k) || { key: k, phishing: 0, safe: 0, weights: [] };
        if (r.y === 1) s.phishing++; else s.safe++;
        s.weights.push(wt);
        stats.set(k, s);
    }
    const all = [...stats.values()].map(s => Object.assign(s, { n: s.phishing + s.safe }));
    const keys = all.filter(s => s.n >= MIN_SIGN).sort((a, b) => b.n - a.n || a.key.localeCompare(b.key)).slice(0, MAX_SIGNS).map(s => s.key);
    const current = new Map(all.map(s => [s.key, points.today.has(s.key) ? points.today.get(s.key) : mode(s.weights)]));
    const { beta, X, y, s, anchor, perPoint, proposed } = fitPoints(rows, keys, current);
    // The intervals: BOOT resamples, each fitted again (from the fit's own coefficients, so a few steps each).
    // (0.6.257) Of the groups, not the rows (copies together), with the scale worked out again in each (18, at the top).
    const boot = Math.max(0, opts.boot === undefined ? BOOT : opts.boot), rand = rng(opts.seed || 20261205);
    const draws = keys.map(() => []), ctx = [[], [], [], []], groups = groupsOf(rows);
    for (let b = 0; b < boot; b++) {
        const pick = [];
        for (let g = 0; g < groups.length; g++) for (const i of groups[Math.floor(rand() * groups.length)]) pick.push(i);
        const Xb = pick.map(i => X[i]), yb = pick.map(i => y[i]);
        if (!yb.some(v => v === 1) || !yb.some(v => v === 0)) continue;
        const sb = scaleOf(pick.map(i => rows[i])).s;
        const bb = fitLogistic(Xb, yb, classWeights(yb), beta.length, { start: beta, center: centerOf(keys, current, sb) });
        keys.forEach((k, i) => draws[i].push(pointsOf(bb[D_FIXED + i], sb)));
        [3, 4, 5, 6].forEach((j, i) => ctx[i].push(bb[j] * sb));
    }
    const interval = (list) => { const so = list.slice().sort((a, b) => a - b); return so.length ? [half(quantile(so, 0.025)), half(quantile(so, 0.975))] : null; };
    const signs = keys.map((k, i) => {
        const st = stats.get(k), ci = interval(draws[i]), cur = current.get(k), lo = st.weights.reduce((m, w) => Math.min(m, w), Infinity), hi = st.weights.reduce((m, w) => Math.max(m, w), -Infinity);   // (0.6.181: no spread)
        const change = !ci ? 'unknown' : cur < ci[0] ? 'raise' : cur > ci[1] ? 'lower' : 'keep';
        return { key: k, current: cur, currentRange: lo === hi ? null : [lo, hi], proposed: proposed.get(k), interval: ci, change, n: st.n, phishing: st.phishing, safe: st.safe, measured: /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(k) && cur === 0 };
    });
    const few = all.filter(x => !keys.includes(x.key)).sort((a, b) => b.n - a.n || a.key.localeCompare(b.key)).slice(0, 60)
        .map(x => ({ key: x.key, current: current.get(x.key), n: x.n, phishing: x.phishing, safe: x.safe, measured: /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(x.key) && current.get(x.key) === 0 }));
    // The context the fit controls for (not signs: shown for reading only), in the same points.
    const ctxRows = [['personal', 3], ['unconfirmed', 4], ['inside', 5], ['rarer', 6]].map(([key, j], i) => ({ key, points: Math.round(beta[j] * s * 10) / 10, interval: ctx[i].length ? (() => { const so = ctx[i].slice().sort((a, b) => a - b); return [Math.round(quantile(so, 0.025) * 10) / 10, Math.round(quantile(so, 0.975) * 10) / 10]; })() : null,
        n: key === 'rarer' ? rows.filter(r => [...r.signs.keys()].some(k => !keys.includes(k))).length : rows.filter(r => r.kind === key).length }));
    const excluded = [...baseline.values()].map(b => ({ key: b.key, current: mode(b.weights), n: b.phishing + b.safe, phishing: b.phishing, safe: b.safe,
        why: 'Only says the sender is outside the organization: the kind of sender already counts that, so it isn\'t given points of its own.' }));
    const effect = crossValidate(usable, keys, cfg, opts, { current });   // (every answered email whose points are known: those the AI moves stay moved)
    const ordinary = ordinaryOf(opts.sample, proposed, points.today, cfg, levels);
    if (ordinary) for (const sg of signs.concat(few)) { const c = ordinary.perSign[sg.key]; sg.ordinaryPer1000 = c === undefined ? 0 : c; }
    // (0.6.257) The second fit, with the mail left alone as Safe (20, at the top).
    let withOrdinary = null;
    const ord = ordinaryRowsOf(opts.sample, points.today, levels, cfg);
    if (ord.length) {
        const wt = fitSafe / ord.length;
        for (const r of ord) r.wt = wt;
        const alt = fitPoints(rows.concat(ord), keys, current);
        const altEffect = crossValidate(usable, keys, cfg, opts, { current, extra: ord });
        const altOrdinary = ordinaryOf(opts.sample, alt.proposed, points.today, cfg, levels);
        for (const sg of signs) sg.withOrdinary = alt.proposed.get(sg.key);
        withOrdinary = { sampled: ord.length, weightEach: Math.round(wt * 1000) / 1000, proposed: Object.fromEntries(alt.proposed), effect: altEffect, ordinary: altOrdinary,
                         verdict: verdictOf(altEffect, altOrdinary), scale: { pointsPerLogOdds: Math.round(alt.s * 1000) / 1000, anchor: alt.anchor } };
    }
    return Object.assign(base, {
        enough: true, signs, few, excluded, context: ctxRows, verdict: verdictOf(effect, ordinary), ordinary, withOrdinary,
        scale: { pointsPerLogOdds: Math.round(s * 1000) / 1000, anchor, todayPointLogOdds: Math.round(perPoint * 1000) / 1000 },
        effect,
        aiLines: aiLines(answered.rows, cfg, opts),   // (0.6.256: every answered email, those at the line included: 13)
        boot, folds: opts.folds || FOLDS
    });
}

// (0.6.168) Whether the proposal as a whole is worth taking, by its held-out effect.
// (0.6.256, 15 at the top) worse: it would catch fewer answered Phishing, move more answered Safe or newly move mail today's
// checks leave alone, or flag more genuine mail with nothing fewer; mixed: more genuine mail flagged somewhere (answered Safe
// or the mail left alone) and fewer elsewhere; better: fewer and no more anywhere; otherwise the same.
function verdictOf(e, ordinary = null) {
    if (!e || !e.safe || !e.phishing) return null;
    const o = ordinary && ordinary.sampled ? ordinary : null;
    const fewerCaught = e.phishing.flaggedAfter < e.phishing.flaggedNow || e.phishing.movedAfter < e.phishing.movedNow;
    const moreMoved = e.safe.movedAfter > e.safe.movedNow || !!(o && o.newlyMoved > 0);
    const moreFlagged = e.safe.flaggedAfter > e.safe.flaggedNow || !!(o && o.newlyFlagged > 0);
    const fewerFalse = e.safe.movedAfter < e.safe.movedNow || e.safe.flaggedAfter < e.safe.flaggedNow || !!(o && (o.flaggedAfter < o.flaggedNow || o.movedAfter < o.movedNow));
    const moreFalse = moreMoved || moreFlagged;
    const why = { moreFalse, moreMoved, moreFlagged, fewerFalse, fewerCaught };
    if (fewerCaught || moreMoved || (moreFlagged && !fewerFalse)) return Object.assign({ kind: 'worse' }, why);
    if (moreFlagged) return Object.assign({ kind: 'mixed' }, why);
    if (fewerFalse) return Object.assign({ kind: 'better' }, why);
    return Object.assign({ kind: 'same' }, why);
}

// (0.6.196) On the mail today's checks leave alone (10, at the top): sample: the combined score's day documents
// ([{ day, rows }], rows with s 1 drawn at random); proposed: the proposed points; today: today's points (todayPoints).
// { sampled, perSign: kind → per 1,000, flaggedNow, flaggedAfter, movedNow, movedAfter, newlyFlagged, newlyMoved } (per
// 1,000 sampled), or null without a sample.
function ordinaryOf(sample, proposed, today, cfg, levels = new Set()) {
    const rows = (sample || []).flatMap(d => (d && d.rows) || []).filter(x => x && x.s === 1 && x.sg && typeof x.sg === 'object');
    if (!rows.length) return null;
    const perSign = {}, per = (n) => Math.round(1000 * n / rows.length * 10) / 10;
    const c = { flaggedNow: 0, flaggedAfter: 0, movedNow: 0, movedAfter: 0, newlyFlagged: 0, newlyMoved: 0 };
    for (const x of rows) {
        const signs = new Map();
        for (const [k, w] of Object.entries(x.sg)) {
            if (!(Number(w) > 0)) continue;
            const key = levels.has(k) ? levelKey(k, Number(w)) : k;
            signs.set(key, today && today.has(k) ? today.get(k) : Number(w));
            perSign[key] = (perSign[key] || 0) + 1;
        }
        const score = [...signs.values()].reduce((a, b) => a + b, 0);
        const r = { signs, score, ai: typeof x.a === 'number' ? x.a : null, kind: KINDS.includes(x.k) ? x.k : 'unconfirmed', status: '' };
        const a = judgeRow(r, score, cfg), b = judgeRow(r, proposedPoints(r, proposed), cfg);
        c.flaggedNow += a.flagged; c.flaggedAfter += b.flagged; c.movedNow += a.moved; c.movedAfter += b.moved;
        c.newlyFlagged += !a.flagged && b.flagged; c.newlyMoved += !a.moved && b.moved;
    }
    for (const k of Object.keys(perSign)) perSign[k] = per(perSign[k]);
    return Object.assign({ sampled: rows.length, perSign }, Object.fromEntries(Object.entries(c).map(([k, v]) => [k, per(v)])));
}

// The expected effect, on held-out folds: each answered email judged with the points fitted on the other folds.
// (0.6.257) Folds keep a group together (18, at the top); the fit pulls towards today's points (current); extra: rows added
// to every fold's training part (the mail left alone, 20), never judged.
function crossValidate(rows, keys, cfg, opts = {}, { current = null, extra = [] } = {}) {
    const k = Math.max(2, opts.folds || FOLDS), rand = rng((opts.seed || 20261205) + 1);
    // Stratified folds: each class's groups shuffled, then dealt out in turn.
    const fold = new Array(rows.length), groups = groupsOf(rows);
    for (const cls of [0, 1]) {
        const idx = groups.filter(g => rows[g[0]].y === cls);
        for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = idx[i]; idx[i] = idx[j]; idx[j] = t; }
        idx.forEach((g, n) => { for (const i of g) fold[i] = n % k; });
    }
    const out = { phishing: { movedNow: 0, movedAfter: 0, newlyMoved: 0, noLongerMoved: 0, flaggedNow: 0, flaggedAfter: 0, newlyFlagged: 0, noLongerFlagged: 0 },
                  safe: { movedNow: 0, movedAfter: 0, newlyMoved: 0, noLongerMoved: 0, flaggedNow: 0, flaggedAfter: 0, newlyFlagged: 0, noLongerFlagged: 0 }, folds: k, emails: rows.length };
    for (let f = 0; f < k; f++) {
        const train = rows.filter((r, i) => fold[i] !== f && !aiMoves(r, cfg)), test = rows.filter((r, i) => fold[i] === f);
        if (!test.length || !train.some(r => r.y === 1) || !train.some(r => r.y === 0)) continue;
        const { proposed } = fitPoints(train.concat(extra || []), keys, current);
        for (const r of test) {
            const a = judgeRow(r, r.score, cfg), b = judgeRow(r, proposedPoints(r, proposed), cfg), o = r.y === 1 ? out.phishing : out.safe;
            o.movedNow += a.moved; o.movedAfter += b.moved; o.newlyMoved += !a.moved && b.moved; o.noLongerMoved += a.moved && !b.moved;
            o.flaggedNow += a.flagged; o.flaggedAfter += b.flagged; o.newlyFlagged += !a.flagged && b.flagged; o.noLongerFlagged += a.flagged && !b.flagged;
        }
    }
    return out;
}

// (0.6.257) The answered emails with an AI score by the model that scored them (19, at the top), the most first.
function modelsOf(rows) {
    const m = new Map();
    for (const r of rows) {
        if (r.ai === null) continue;
        const k = r.model || '', e = m.get(k) || { model: r.model || null, phishing: 0, safe: 0 };
        if (r.y === 1) e.phishing++; else e.safe++;
        m.set(k, e);
    }
    return [...m.values()].sort((a, b) => (b.phishing + b.safe) - (a.phishing + a.safe) || String(a.model).localeCompare(String(b.model))).slice(0, 8);
}

// (0.6.257) The mail left alone as rows of the fit (20, at the top): the combined score's rows drawn at random, with today's
// points (as ordinaryOf reads them), Safe, in groups of their own. Their weight (wt) is set by the caller.
function ordinaryRowsOf(sample, today, levels, cfg) {
    const out = [];
    (sample || []).flatMap(d => (d && d.rows) || []).filter(x => x && x.s === 1 && x.sg && typeof x.sg === 'object').forEach((x, i) => {
        const signs = new Map();
        for (const [k, w] of Object.entries(x.sg)) {
            if (!(Number(w) > 0)) continue;
            signs.set(levels && levels.has(k) ? levelKey(k, Number(w)) : k, today && today.has(k) ? today.get(k) : Number(w));
        }
        const score = [...signs.values()].reduce((a, b) => a + b, 0);
        const r = { y: 0, signs, score, judged: score, ai: typeof x.a === 'number' ? x.a : null, kind: KINDS.includes(x.k) ? x.k : 'unconfirmed', status: '', checks: 0, model: null, group: `left-alone-${i}` };
        if (!aiMoves(r, cfg)) out.push(r);
    });
    return out;
}

// The AI's move line per sender kind (outside the organization: the AI alone never moves inside mail), chosen by FOLDS-fold
// cross-validation on the answered emails with an AI score (each class shuffled and dealt out in turn). In each fold, on its
// training part: today's false alarms (Safe at or above the move line) and catches (Phishing at or above it), and the range of
// lines, from the suspicious line to 99%, with no more false alarms and at least as many catches; the fold's line is the
// middle of that range (not its lowest edge, which sits right above a Safe answer). On the held-out part: what the fold's
// line catches and flags, beside today's line. The proposal is the median of the folds' lines, rounded to a whole percent,
// with the held-out catches and false alarms summed over the folds. A fold with no such line (or without both answers in
// its training part): "no line keeps today's catches without more false alarms" for that sender kind.
const NO_LINE = 'No line keeps today\'s catches without more false alarms.';
function aiLines(all, cfg, opts = {}) {
    // (0.6.257) Only the answers today's model scored (19, at the top), when it is known.
    const rows = opts.model ? all.filter(r => r.model === opts.model) : all;
    const T = cfg.aiThreshold, L = Math.min(cfg.aiSuspicious, T), k = Math.max(2, opts.folds || FOLDS);
    const lines = [];
    for (let c = Math.round(L * 100); c <= 99; c++) lines.push(c / 100);
    if (!lines.some(t => Math.abs(t - T) < 1e-9)) lines.push(T);
    const at = (list, t) => list.filter(p => p >= t - 1e-9).length;
    return KINDS.map((kind, ki) => {
        if (kind === 'inside') return { kind, label: KIND_WORDS[kind], enough: false, why: 'The AI\'s score alone never moves mail from inside the organization.' };
        const rs = rows.filter(r => r.kind === kind && r.ai !== null);
        const nPh = rs.filter(r => r.y === 1).length, nSf = rs.length - nPh;
        if (nPh < MIN_KIND || nSf < MIN_KIND) return { kind, label: KIND_WORDS[kind], enough: false, phishing: nPh, safe: nSf, why: `Not enough answers: ${nPh} Phishing and ${nSf} Safe with an AI score (at least ${MIN_KIND} of each).` };
        const rand = rng((opts.seed || 20261205) + 2 + ki), fold = new Array(rs.length);
        for (const cls of [0, 1]) {
            const idx = rs.map((r, i) => (r.y === cls ? i : -1)).filter(i => i >= 0);
            for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = idx[i]; idx[i] = idx[j]; idx[j] = t; }
            idx.forEach((i, n) => { fold[i] = n % k; });
        }
        const folds = [], today = { caught: 0, falseAlarms: 0 }, heldOut = { caught: 0, falseAlarms: 0 };
        for (let f = 0; f < k; f++) {
            const tr = rs.filter((r, i) => fold[i] !== f), te = rs.filter((r, i) => fold[i] === f);
            const ph = tr.filter(r => r.y === 1).map(r => r.ai), sf = tr.filter(r => r.y === 0).map(r => r.ai);
            const ok = ph.length && sf.length ? lines.filter(t => at(sf, t) <= at(sf, T) && at(ph, t) >= at(ph, T)).sort((a, b) => a - b) : [];
            if (!ok.length) return { kind, label: KIND_WORDS[kind], enough: true, noLine: true, phishing: nPh, safe: nSf, why: NO_LINE };
            const line = Math.round(((ok[0] + ok[ok.length - 1]) / 2) * 100) / 100;
            const tph = te.filter(r => r.y === 1).map(r => r.ai), tsf = te.filter(r => r.y === 0).map(r => r.ai);
            const row = { range: [ok[0], ok[ok.length - 1]], line, today: { caught: at(tph, T), falseAlarms: at(tsf, T) }, heldOut: { caught: at(tph, line), falseAlarms: at(tsf, line) } };
            today.caught += row.today.caught; today.falseAlarms += row.today.falseAlarms; heldOut.caught += row.heldOut.caught; heldOut.falseAlarms += row.heldOut.falseAlarms;
            folds.push(row);
        }
        const so = folds.map(x => x.line).sort((a, b) => a - b), mid = so.length % 2 ? so[(so.length - 1) / 2] : (so[so.length / 2 - 1] + so[so.length / 2]) / 2;
        return { kind, label: KIND_WORDS[kind], enough: true, phishing: nPh, safe: nSf, folds,
                 today: Object.assign({ line: T }, today), proposed: Object.assign({ line: Math.round(mid * 100) / 100 }, heldOut) };
    });
}

// (0.6.167) Health → Proposed weights → Download JSON: the proposal and its answered emails, for the maintainer to review it
// and try other weights on the same answers. Each row: y (1 Phishing, 0 Safe), the signs' kinds and points, the AI's
// phishing score (or null), the kind of sender and the rule score. Nothing else: no text, subject, address, domain, date,
// campaign code or who answered; the proposal's "by" (who worked it out) is left out too. Rows are sorted, not in answer order.
const EXPORT_FORMAT = 3;   // (0.6.234: checks, each answer's checks level; 0.6.256: status and model)
function exportRows(rows) {
    const out = (rows || []).map(r => ({ y: r.y, signs: Object.fromEntries([...r.signs].sort((a, b) => a[0].localeCompare(b[0]))), ai: typeof r.ai === 'number' ? Math.round(r.ai * 10000) / 10000 : null, kind: r.kind, score: typeof r.score === 'number' ? Math.round(r.score * 100) / 100 : null,
        // (0.6.234) The checks level that judged it (0: before levels were kept): a sign whose points changed since keeps its old points.
        checks: Number(r.checks) || 0,
        // (0.6.256) What the checks did with it when it was judged (flagged, caution, …) and the AI model that scored it.
        status: r.status || '', model: r.model || null }));
    return out.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}
function exportFile(proposal, rows, about = {}) {
    const p = Object.assign({}, proposal || {});
    delete p.by;
    return { format: EXPORT_FORMAT, kind: 'spruce-proposed-weights', exported: new Date(about.at || Date.now()).toISOString(), app: about.app || null, checksLevel: about.checksLevel || null,
             model: about.model || null, mode: about.mode || null, lines: { aiSuspicious: p.aiSuspicious, aiThreshold: p.aiThreshold, rulesSuspicious: SUSPICIOUS, rulesMove: MOVE },
             about: 'The proposal (Health → Proposed weights) and the answered emails it rests on: y 1 = answered Phishing, 0 = Safe; signs: each sign kind and its points today; ai: the AI phishing score; kind: the sender kind; checks: the checks level that judged it (0: before levels were kept; a sign whose points changed since keeps the points it had); status: what the checks did with it then; model: the AI model that scored it. No text, subject, address, domain, date or who answered.',
             proposal: p, answers: exportRows(rows) };
}

module.exports = { groupsOf, centerOf, modelsOf, ordinaryRowsOf, classWeights, ENGINE_LEVELS, byLevelOf, RECENT_LEVELS, splitLevels, levelKey, todayPoints, ordinaryOf, BASELINE_SIGNS, verdictOf, exportFile, exportRows, EXPORT_FORMAT, proposal, answeredRows, signsOf, fitLogistic, senderKind, crossValidate, aiLines, judgeRow, MIN_CLASS, MIN_SIGN, MIN_KIND, BOOT, FOLDS, LAMBDA, KIND_WORDS, DAY };
