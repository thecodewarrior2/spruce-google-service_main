'use strict';
// (0.6.195) Health → Combined score: where the combined score (src/combined.js, in preview) would decide differently from
// today's checks. Read from the records kept (rec.shadow, beside the verdict) and the sample of mail nothing was recorded
// about (state/shadow-<day>). Judges nothing.
const C = require('../combined');
const DAY = 24 * 60 * 60 * 1000;
const V = ['move', 'spam', 'suspicious', 'none'];   // (0.6.196: spam, its own outcome)

// The answer an admin gave: 'phishing', 'safe', 'spam', or null (none, "Not sure", or given by the service itself).
function answerOf(r) {
    if (!r || !r.markedBy || r.unclear || r.autoAnswered || r.action === 'promo') return null;
    if (r.falseAlarm === true) return 'safe';
    if (r.falseAlarm === false) return r.spam ? 'spam' : 'phishing';
    return null;
}
const flagged = (v) => v === 'move' || v === 'suspicious';
// (0.6.233) What decided an email outside the checks' signs, which the combined score would apply as today's checks do:
// 'spam-senders' (Settings → Sender lists → Spam senders), 'promotional' (a promotional sender answered Spam), 'learned'
// (spam learning) or 'answer' (an admin's earlier answer, remembered or a near copy). Kept on the record from 0.6.233
// (rec.shadow.by); read from an older record's reason and auto-answer.
function byOf(r) {
    if (r.shadow && r.shadow.by) return r.shadow.by;
    if (r.autoAnswered) return 'answer';
    const why = String(r.why || '');
    if (/^spam learning \(/.test(why)) return 'learned';
    if (/^spam: promotional mail /.test(why)) return 'promotional';
    if (/^spam: \S+ is on Settings → Sender lists → Spam senders/.test(why)) return 'spam-senders';
    return null;
}

function view(records, shadowDays, { now = Date.now(), days = 14 } = {}) {
    const since = now - days * DAY;
    // (0.6.233) Promotional mail too (today: left alone, with the promotional label); it was left out.
    const rs = (records || []).filter(r => r && r.processedAt >= since);
    const scored = rs.filter(r => r.shadow && r.shadow.verdict);
    // (0.6.233) Mail your lists or answers decided is counted apart: both judgments would apply them alike.
    const decided = {};
    const withShadow = scored.filter(r => { const b = byOf(r); if (b) decided[b] = (decided[b] || 0) + 1; return !b; });
    const matrix = Object.fromEntries(V.map(t => [t, Object.fromEntries(V.map(s => [s, 0]))]));
    const blank = () => ({ spamToday: 0, spamCombined: 0, n: 0, flaggedToday: 0, flaggedCombined: 0, movedToday: 0, movedCombined: 0, newlyFlagged: 0, noLongerFlagged: 0, newlyMoved: 0, noLongerMoved: 0 });
    const answered = { phishing: blank(), safe: blank(), spam: blank(), takeover: blank() };   // (0.6.198: takeover, among the phishing)
    const changes = {};
    const differ = [], takeovers = [];
    for (const r of withShadow) {
        const t = C.todayOf(r.action, r.trigger), s = V.includes(r.shadow.verdict) ? r.shadow.verdict : 'none';
        matrix[t][s]++;
        const a = answerOf(r);
        const tk = a === 'phishing' && r.takeover === true;
        for (const c of r.shadow.changes || []) { const x = changes[c] || (changes[c] = { all: 0, phishing: 0, safe: 0, takeover: 0 }); x.all++; if (a === 'phishing' || a === 'safe') x[a]++; if (tk) x.takeover++; }
        // (0.6.198) Every email answered as a real account taken over, with what each judgment made of it.
        if (tk) takeovers.push({ key: r.key, at: r.receivedAt || r.processedAt, sender: (r.sender && r.sender.domain) || '', today: t, combined: s, L: r.shadow.L, parts: r.shadow.parts, changes: r.shadow.changes || [], kind: r.shadow.kind, ai: r.shadow.ai });
        for (const o of a ? [answered[a]].concat(a === 'phishing' && r.takeover === true ? [answered.takeover] : []) : []) {
            o.n++; o.spamToday += t === 'spam'; o.spamCombined += s === 'spam'; o.flaggedToday += flagged(t); o.flaggedCombined += flagged(s); o.movedToday += t === 'move'; o.movedCombined += s === 'move';
            o.newlyFlagged += !flagged(t) && flagged(s); o.noLongerFlagged += flagged(t) && !flagged(s); o.newlyMoved += t !== 'move' && s === 'move'; o.noLongerMoved += t === 'move' && s !== 'move';
        }
        if (t !== s) differ.push({ takeover: r.takeover === true, key: r.key, at: r.receivedAt || r.processedAt, sender: (r.sender && r.sender.domain) || '', today: t, combined: s, answer: a,
            L: r.shadow.L, parts: r.shadow.parts, changes: r.shadow.changes || [], proof: r.shadow.proof || [], kind: r.shadow.kind, ai: r.shadow.ai });
    }
    // Answered first (they say who is right), then the newest.
    differ.sort((x, y) => (!!y.answer - !!x.answer) || (y.at - x.at));
    const rows = (shadowDays || []).flatMap(d => (d.rows || []).map(x => Object.assign({ day: d.day }, x))).filter(x => x.day >= new Date(since).toISOString().slice(0, 10));
    const sampled = rows.filter(x => x.s === 1);
    const per1000 = (v) => (sampled.length ? Math.round(1000 * sampled.filter(x => x.v === v).length / sampled.length * 10) / 10 : null);
    const extra = rows.filter(x => x.v !== 'none').sort((a, b) => (b.day < a.day ? -1 : b.day > a.day ? 1 : b.L - a.L)).slice(0, 60)
        .map(x => ({ day: x.day, user: x.u || '', messageId: x.m || '', sender: x.d || '', verdict: x.v, L: x.L, kind: x.k, ai: x.a, changes: x.ch || [], groups: x.g || {} }));
    return {
        days, recorded: rs.length, withShadow: withShadow.length, scored: scored.length, decided, matrix, answered, changes,
        differ: differ.slice(0, 80), differCount: differ.length, takeovers: takeovers.sort((x, y) => y.at - x.at).slice(0, 50), takeoverCount: takeovers.length,
        unrecorded: { dropped: (shadowDays || []).filter(d => d.day >= new Date(since).toISOString().slice(0, 10)).reduce((n, d) => n + (Number(d.dropped) || 0), 0), sampled: sampled.length, sampleEvery: C.SAMPLE_EVERY, flagsPer1000: per1000('suspicious'), movesPer1000: per1000('move'), spamPer1000: per1000('spam'), flaggedRows: rows.filter(x => x.v !== 'none').length, extra },
        values: { moveAt: C.MOVE_AT, suspiciousAt: C.SUSPICIOUS_AT, prior: C.PRIOR, aiTrust: C.AI_TRUST, change: C.CHANGE, cluePerPoint: C.CLUE_PER_POINT, proof: [...C.PROOF], version: C.VERSION }
    };
}

// (0.6.232) Health → Combined score → Download CSV: one row per email the page counts, with what each judgment made of
// it. "recorded": every recorded email with a combined score (no 80-row limit as on the page); "sample": the emails of
// the sample that the combined score would flag (the page's "mail today's checks leave alone"). The sender's domain,
// never its address; no subject or text. The sample's rows name a mailbox, as on the page.
function csv(records, shadowDays, { now = Date.now(), days = 14 } = {}) {
    // (A number is written as one: -0.5 is no formula, and a quote before it would make it text.)
    const cell = (v) => (typeof v === 'number' && Number.isFinite(v) ? String(v) : require('./aggregate').csvCell(v));
    const since = now - days * DAY;
    const cols = ['source', 'received_utc', 'mailbox', 'sender_domain', 'kind', 'today', 'combined', 'decided_by', 'answer', 'taken_over', 'score',
        'sender_part', 'rules_part', 'ai_part', 'change_part', 'ai', 'changes', 'proof', 'key', 'gmail_id'];
    const out = [];
    const recs = (records || []).filter(r => r && r.processedAt >= since && r.shadow && r.shadow.verdict)
        .sort((a, b) => (b.receivedAt || b.processedAt) - (a.receivedAt || a.processedAt));
    for (const r of recs) {
        const sh = r.shadow, p = sh.parts || {}, a = answerOf(r), at = r.receivedAt || r.processedAt;
        out.push(['recorded', at ? new Date(at).toISOString() : '', '', (r.sender && r.sender.domain) || '', sh.kind || '', C.todayOf(r.action, r.trigger),
            V.includes(sh.verdict) ? sh.verdict : 'none', byOf(r) || '', a || '', a === 'phishing' && r.takeover === true ? 'yes' : '', sh.L,
            p.prior, p.clues, p.ai, p.change, typeof sh.ai === 'number' ? Math.round(sh.ai * 1000) / 1000 : '', (sh.changes || []).join(' '), (sh.proof || []).join(' '), r.key || '', '']);
    }
    const day = new Date(since).toISOString().slice(0, 10);
    const rows = (shadowDays || []).flatMap(d => (d.rows || []).map(x => Object.assign({ day: d.day }, x))).filter(x => x.day >= day && x.v !== 'none')
        .sort((a, b) => (b.day < a.day ? -1 : b.day > a.day ? 1 : b.L - a.L));
    for (const x of rows) {
        out.push(['sample', x.day, x.u || '', x.d || '', x.k || '', 'none', x.v, '', '', '', x.L, '', '', '', '', typeof x.a === 'number' ? Math.round(x.a * 1000) / 1000 : '',
            (x.ch || []).join(' '), '', '', x.m || '']);
    }
    return [cols.join(','), ...out.map(r => r.map(v => cell(v === undefined ? '' : v)).join(','))].join('\r\n') + '\r\n';
}

module.exports = { view, answerOf, csv, byOf };
