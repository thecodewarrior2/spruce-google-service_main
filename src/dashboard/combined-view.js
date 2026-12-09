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

function view(records, shadowDays, { now = Date.now(), days = 14 } = {}) {
    const since = now - days * DAY;
    const rs = (records || []).filter(r => r && r.processedAt >= since && r.action !== 'promo');
    const withShadow = rs.filter(r => r.shadow && r.shadow.verdict);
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
        days, recorded: rs.length, withShadow: withShadow.length, matrix, answered, changes,
        differ: differ.slice(0, 80), differCount: differ.length, takeovers: takeovers.sort((x, y) => y.at - x.at).slice(0, 50), takeoverCount: takeovers.length,
        unrecorded: { sampled: sampled.length, sampleEvery: C.SAMPLE_EVERY, flagsPer1000: per1000('suspicious'), movesPer1000: per1000('move'), spamPer1000: per1000('spam'), flaggedRows: rows.filter(x => x.v !== 'none').length, extra },
        values: { moveAt: C.MOVE_AT, suspiciousAt: C.SUSPICIOUS_AT, prior: C.PRIOR, aiTrust: C.AI_TRUST, change: C.CHANGE, cluePerPoint: C.CLUE_PER_POINT, proof: [...C.PROOF], version: C.VERSION }
    };
}

module.exports = { view, answerOf };
