'use strict';
// 0.6.160: Health → Proposed weights (src/dashboard/weights.js), a proposal learned from the admins' answers that changes
// nothing about how email is judged. Every record here is made up (maple-schools.example).
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const W = require('../src/dashboard/weights');
const { RecordCache } = require('../src/dashboard/cache');
const { createApp } = require('../src/server');
const { loadConfig } = require('../src/config');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { fingerprint } = require('../src/checks-level');

const ORG = 'maple-schools.example', ADMIN = `it.helpdesk@${ORG}`;
const DAY = 24 * 60 * 60 * 1000;
function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }

// A made-up answered record. signs: [[kind, points], …]; answer: 'phishing' | 'safe' | 'spam'.
function rec(i, answer, signs, { ai = 0.5, dmarc = 'pass', domain = 'northfield-supply.example', campaign = null, extra = {} } = {}) {
    const signals = signs.map(([kind, weight]) => ({ kind, weight, text: `Made-up sign ${kind}.` }));
    const score = signals.reduce((a, s) => a + s.weight, 0);
    return Object.assign({ key: `staff${i}@${ORG}|m${i}`, user: `staff${i}@${ORG}`, processedAt: Date.now() - (i % 20) * 3600e3, campaign: campaign || `c${i}`,
        sender: { name: 'Notices', address: `notices@${domain}`, domain }, subject: 'Made-up subject', status: score >= 5 ? 'flagged' : score >= 3 ? 'caution' : 'clean', score, signals,
        ai: { probability: ai, model: 'phish-tiny' }, auth: { dmarc, headerFrom: domain }, action: 'flag', markedBy: ADMIN,
        falseAlarm: answer === 'safe', spam: answer === 'spam' }, extra);
}
// Synthetic answers with known effects: only-phish is only on phishing, even-split is on both alike, the AI score says little.
function synthetic(n = 400, seed = 7) {
    const r = rng(seed), out = [];
    for (let i = 0; i < n; i++) {
        const phish = r() < 0.35;
        const signs = [];
        if (phish && r() < 0.6) signs.push(['only-phish', 2]);
        if (r() < 0.4) signs.push(['even-split', 3]);
        if (r() < 0.03) signs.push(['rare-sign', 1]);
        out.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: Math.round(r() * 1000) / 1000, dmarc: r() < 0.5 ? 'pass' : 'fail' }));
    }
    return out;
}

test('the fit recovers known weights: a sign only on phishing gets many points, one split evenly next to none', () => {
    const p = W.proposal(synthetic(), { boot: 60 });
    assert.equal(p.enough, true);
    const only = p.signs.find(s => s.key === 'only-phish'), even = p.signs.find(s => s.key === 'even-split');
    assert.ok(only && even);
    assert.ok(only.proposed >= 5, `only on phishing: ${only.proposed} points`);
    assert.equal(only.change, 'raise');
    assert.ok(only.interval[0] > only.current, 'its whole interval is above today\'s points');
    assert.ok(even.proposed <= 1, `split evenly: ${even.proposed} points`);
    assert.equal(even.change, 'lower');
    assert.ok(even.interval[0] <= even.proposed && even.proposed <= even.interval[1]);
    assert.ok(p.signs.every(s => s.proposed >= 0 && s.interval[0] >= 0), 'never below 0 points');
    assert.ok(p.signs.every(s => Number.isInteger(s.proposed * 2)), 'rounded to half a point');
    assert.equal(p.scale.anchor, 'today');
    assert.ok(p.scale.todayPointLogOdds > 0.05);
    assert.equal(p.boot, 60);
});

test('the low-level fit: the logistic regression finds the coefficient that made the data, and the penalty pulls it in', () => {
    // y = 1 with probability sigmoid(-1 + 2x) for x in {0, 1}: half the rows with x, half without.
    const X = [], y = [], r = rng(3);
    for (let i = 0; i < 4000; i++) { const x = i % 2; X.push(x ? [[0, 1], [1, 1]] : [[0, 1]]); y.push(r() < 1 / (1 + Math.exp(-(-1 + 2 * x))) ? 1 : 0); }
    const w = y.map(() => 1);
    const b = W.fitLogistic(X, y, w, 2, { lambda: 1e-6 });
    assert.ok(Math.abs(b[0] + 1) < 0.15, `intercept ${b[0]}`);
    assert.ok(Math.abs(b[1] - 2) < 0.2, `slope ${b[1]}`);
    const shrunk = W.fitLogistic(X, y, w, 2, { lambda: 2000 });
    assert.ok(Math.abs(shrunk[1]) < Math.abs(b[1]), 'L2 pulls the coefficient towards 0');
    // Perfect separation stays finite with the penalty.
    const sep = W.fitLogistic([[[0, 1], [1, 1]], [[0, 1]], [[0, 1], [1, 1]], [[0, 1]]], [1, 0, 1, 0], [1, 1, 1, 1], 2, { lambda: 1 });
    assert.ok(Number.isFinite(sep[1]) && sep[1] > 0);
});

test('the minimums: 30 Phishing and 30 Safe before anything is proposed; a sign seen 10 times for its own weight', () => {
    const few = [];
    for (let i = 0; i < 29; i++) few.push(rec(i, 'phishing', [['only-phish', 2]]));
    for (let i = 29; i < 200; i++) few.push(rec(i, 'safe', []));
    const p = W.proposal(few, { boot: 10 });
    assert.equal(p.enough, false);
    assert.equal(p.phishing, 29); assert.equal(p.safe, 171);
    assert.match(p.why, /Not enough answers yet: 29 answered Phishing and 171 answered Safe; at least 30/);
    assert.equal(p.signs, undefined, 'nothing else is shown');
    assert.equal(p.effect, undefined);
    // Spam answers, answers given by themselves, Not sure, a reader's own move and other copies of one email don't count.
    const more = few.concat([rec(300, 'spam', [['only-phish', 2]]), rec(301, 'phishing', [], { extra: { autoAnswered: { at: 1, kind: 'near' } } }),
        rec(302, 'phishing', [], { extra: { unclear: true, falseAlarm: null } }), rec(303, 'safe', [], { extra: { markedBy: null, releasedByUser: true } }),
        rec(304, 'phishing', [], { campaign: 'c0' }), rec(305, 'phishing', [], { extra: { action: 'promo' } })]);
    const q = W.proposal(more, { boot: 10 });
    assert.equal(q.enough, false);
    assert.equal(q.phishing, 29);
    assert.deepEqual(q.left, { spam: 1, auto: 1, notSure: 1, readerOnly: 1, promotional: 1, copies: 1 });
    // One more Phishing answer: a proposal. A sign on 9 answered emails gets none of its own.
    const enough = few.concat([rec(400, 'phishing', [['only-phish', 2]])]);
    for (let i = 0; i < 9; i++) enough[i * 15 + 40].signals.push({ kind: 'nine-times', weight: 1, text: 'x' });
    for (let i = 0; i < 10; i++) enough[i * 15 + 41].signals.push({ kind: 'ten-times', weight: 1, text: 'x' });
    const r = W.proposal(enough, { boot: 10 });
    assert.equal(r.enough, true);
    assert.ok(r.signs.some(s => s.key === 'ten-times' && s.n === 10));
    assert.ok(!r.signs.some(s => s.key === 'nine-times'));
    assert.ok(r.few.some(s => s.key === 'nine-times' && s.n === 9));
});

test('cross-validation numbers are sane: counted on every answered email once, and the proposal catches more on data that says so', () => {
    const p = W.proposal(synthetic(500, 11), { boot: 20, folds: 5 });
    const e = p.effect;
    assert.equal(e.folds, 5);
    assert.equal(e.emails, p.phishing + p.safe);
    for (const [o, n] of [[e.phishing, p.phishing], [e.safe, p.safe]]) {
        for (const k of Object.keys(o)) assert.ok(Number.isInteger(o[k]) && o[k] >= 0 && o[k] <= n, `${k} = ${o[k]}`);
        assert.equal(o.movedAfter, o.movedNow + o.newlyMoved - o.noLongerMoved);
        assert.equal(o.flaggedAfter, o.flaggedNow + o.newlyFlagged - o.noLongerFlagged);
        assert.ok(o.movedNow <= o.flaggedNow && o.movedAfter <= o.flaggedAfter, 'moved is also at least suspicious');
    }
    // only-phish (2 points today) never moved an email by itself; with its proposed points it does, held out.
    assert.ok(e.phishing.movedAfter > e.phishing.movedNow, JSON.stringify(e.phishing));
    // even-split (3 points: suspicious today on its own) loses its points: fewer Safe answers left suspicious.
    assert.ok(e.safe.flaggedAfter < e.safe.flaggedNow, JSON.stringify(e.safe));
    // The same answers give the same numbers (seeded resamples and folds).
    assert.deepEqual(W.proposal(synthetic(500, 11), { boot: 20, folds: 5, now: p.at }), p);
});

test('the AI line per sender kind: chosen by cross-validation, the middle of each fold\'s range, measured on held-out answers', () => {
    const rows = [];
    let i = 0;
    // Company senders (DMARC passing): Safe answers all under 70%, Phishing from 75%: a lower line than 90% catches more.
    for (let k = 0; k < 20; k++) rows.push(rec(i++, 'safe', [], { ai: 0.3 + k * 0.02 }));
    for (let k = 0; k < 20; k++) rows.push(rec(i++, 'phishing', [], { ai: 0.75 + k * 0.012 }));
    // Unconfirmed senders: Safe answers up to 92% and Phishing from 80%: lower adds a false alarm, higher misses phishing.
    for (let k = 0; k < 15; k++) rows.push(rec(i++, 'safe', [], { ai: 0.5 + k * 0.03, dmarc: 'fail' }));
    for (let k = 0; k < 15; k++) rows.push(rec(i++, 'phishing', [], { ai: 0.8 + k * 0.013, dmarc: 'fail' }));
    const cfg = { aiThreshold: 0.9, aiSuspicious: 0.65 };
    const lines = W.aiLines(W.answeredRows(rows).rows, cfg);
    const co = lines.find(l => l.kind === 'company'), un = lines.find(l => l.kind === 'unconfirmed');
    assert.equal(co.enough, true);
    assert.equal(co.folds.length, 5);
    for (const f of co.folds) {
        assert.ok(f.range[0] <= f.line && f.line <= f.range[1], 'each fold\'s line is inside its training range');
        assert.ok(Math.abs(f.line - (f.range[0] + f.range[1]) / 2) <= 0.005 + 1e-9, 'the middle of the range, not its edge');
    }
    assert.ok(co.proposed.line > 0.7 && co.proposed.line < 0.9, `company line ${co.proposed.line}`);
    assert.ok(Number.isInteger(Math.round(co.proposed.line * 100)) && Math.abs(co.proposed.line * 100 - Math.round(co.proposed.line * 100)) < 1e-9, 'a whole percent');
    const median = co.folds.map(f => f.line).sort((a, b) => a - b)[2];
    assert.equal(co.proposed.line, Math.round(median * 100) / 100, 'the folds\' median');
    // Held out: every answered email counted once over the folds; more caught, no more false alarms.
    assert.equal(co.folds.reduce((n, f) => n + f.heldOut.caught, 0), co.proposed.caught);
    assert.equal(co.today.caught, rows.filter((r, k) => k >= 20 && k < 40 && r.ai.probability >= 0.9).length);
    assert.ok(co.proposed.caught > co.today.caught && co.proposed.falseAlarms <= co.today.falseAlarms, JSON.stringify([co.today, co.proposed]));
    assert.equal(un.enough, true);
    assert.equal(un.proposed.line, 0.9, 'no other line keeps both: today\'s stays');
    // Held out, each fold's own line is measured (not the median): where the answers overlap, a tuned line can do worse
    // than today's on unseen answers, and the page shows it.
    assert.equal(un.folds.reduce((n, f) => n + f.heldOut.falseAlarms, 0), un.proposed.falseAlarms);
    assert.deepEqual([un.today.caught, un.today.falseAlarms], [7, 1], "today's 90%: 7 caught, 1 false alarm");
    assert.equal(lines.find(l => l.kind === 'personal').enough, false);
    assert.match(lines.find(l => l.kind === 'inside').why, /never moves mail from inside/);
    // The same answers give the same lines (seeded folds).
    assert.deepEqual(W.aiLines(W.answeredRows(rows).rows, cfg), lines);
});

test('sender kinds: inside, a personal account, a company Gmail confirmed, unconfirmed', () => {
    const personal = (d) => d === 'mail.example';
    assert.equal(W.senderKind({ inside: true, auth: { dmarc: 'pass' } }, personal), 'inside');
    assert.equal(W.senderKind({ shareInside: true }, personal), 'inside');
    assert.equal(W.senderKind({ sender: { domain: 'mail.example' }, auth: { dmarc: 'pass' } }, personal), 'personal');
    assert.equal(W.senderKind({ sender: { domain: 'news.vendor.example' }, auth: { dmarc: 'pass', headerFrom: 'vendor.example' } }, personal), 'company');
    assert.equal(W.senderKind({ sender: { domain: 'vendor.example' }, auth: { dmarc: 'pass', headerFrom: 'other.example' } }, personal), 'unconfirmed');
    assert.equal(W.senderKind({ sender: { domain: 'vendor.example' }, auth: { dmarc: 'fail' } }, personal), 'unconfirmed');
    assert.equal(W.senderKind({ sender: { domain: 'vendor.example' } }, () => { throw new Error('x'); }), 'unconfirmed');
});

test('no email text is read: the subject, sender name and address, links, AI quotes and sign words can\'t be reached', () => {
    const recs = synthetic(200, 5).map(r => {
        const out = Object.assign({}, r, { sender: { domain: r.sender.domain }, ai: { probability: r.ai.probability }, signals: r.signals.map(s => ({ kind: s.kind, weight: s.weight })) });
        for (const k of ['subject', 'links', 'campaignLabel', 'why', 'attachments', 'attachmentFindings', 'body', 'text']) Object.defineProperty(out, k, { get() { throw new Error(`read ${k}`); }, enumerable: false });
        for (const k of ['name', 'address']) Object.defineProperty(out.sender, k, { get() { throw new Error(`read sender.${k}`); } });
        Object.defineProperty(out.ai, 'reasons', { get() { throw new Error('read ai.reasons'); } });
        for (const s of out.signals) Object.defineProperty(s, 'text', { get() { throw new Error('read a sign\'s words'); } });
        return out;
    });
    const p = W.proposal(recs, { boot: 5 });
    assert.equal(p.enough, true);
    assert.ok(!JSON.stringify(p).includes('Made-up'), 'nothing of a record\'s words in the answer');
});

test('the dashboard\'s cache keeps an answered email\'s 1-point signs for the proposal, and nothing more for the rest', async () => {
    const store = new MemoryStore();
    await store.saveRecord(rec(1, 'phishing', [['high-risk-request', 1], ['young-sender-domain', 2], ['route-unrelated-server', 0], ['same-owner-reply-to', 0]]));
    await store.saveRecord(Object.assign(rec(2, 'phishing', [['high-risk-request', 1]]), { markedBy: null, falseAlarm: null }));
    await store.saveRecord(Object.assign(rec(3, 'safe', []), { signals: [{ weight: 3, kind: null, text: 'Its DMARC check failed.' }] }));
    const cache = new RecordCache(store);
    const rs = await cache.list(0);
    const one = rs.find(r => r.key.startsWith('staff1@')), two = rs.find(r => r.key.startsWith('staff2@')), three = rs.find(r => r.key.startsWith('staff3@'));
    assert.deepEqual(one.answerSigns.map(s => [s.k, s.w]), [['high-risk-request', 1], ['young-sender-domain', 2], ['route-unrelated-server', 0]]);
    assert.deepEqual(one.signals.map(s => s.kind), ['young-sender-domain', 'route-unrelated-server'], 'the signals kept for the other pages are as before');
    assert.equal(two.answerSigns, undefined, 'not answered: nothing more kept');
    assert.deepEqual(three.answerSigns.map(s => s.k), ['other:Failed sender check']);
});

test('the proposal changes nothing that judges email: the checks are as recorded', () => {
    const want = require('./fixtures/checks-fingerprint.json');
    assert.equal(fingerprint(), want.fingerprint || want.hash || Object.values(want).find(v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)));
});

async function serve(handler) {
    const srv = http.createServer(handler);
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    return { base: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise(r => srv.close(r)) };
}

test('the API: the demo shows a proposal, kept in state for a day, worked out again on demand; moderators and outsiders are refused', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: ORG });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail: { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) } });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    try {
        const first = await (await fetch(`${base}/api/weights`)).json();
        const p = first.proposal;
        assert.equal(p.enough, true, p.why);
        assert.ok(p.phishing >= 30 && p.safe >= 30);
        assert.ok(p.signs.length >= 3);
        // (0.6.275) high-risk-request has two levels (1, or 3 from free mail), so its key names the level, as dangerous-links@5.
        assert.ok(p.signs.some(s => /^high-risk-request(@1)?$/.test(s.key)), 'a 1-point sign, from the cache\'s answered signs');
        assert.ok(p.left.spam >= 1, 'spam answers are counted, not fitted');
        const kept = await store.getState('weightsProposal');
        assert.equal(kept.at, p.at, 'kept in state');
        assert.equal((await (await fetch(`${base}/api/weights`)).json()).proposal.at, p.at, 'the kept one, while fresh');
        assert.equal((await fetch(`${base}/api/weights`, { method: 'POST', body: '{}' })).status, 403, 'a POST needs the dashboard header');
        await new Promise(r => setTimeout(r, 5));
        const again = await (await fetch(`${base}/api/weights`, { method: 'POST', body: '{}', headers: { 'x-requested-with': 'spruce-dashboard', 'content-type': 'application/json' } })).json();
        assert.ok(again.proposal.at > p.at, 'worked out again');
        // A day later (or other AI lines), the kept one is worked out again when the page asks.
        await store.setState('weightsProposal', Object.assign({}, again.proposal, { at: Date.now() - 2 * DAY }));
        assert.ok((await (await fetch(`${base}/api/weights`)).json()).proposal.at > Date.now() - DAY);
    } finally { await close(); }
    // A moderator never gets it.
    const mcfg = loadConfig({ DEMO: '1', DEMO_ROLE: 'moderator', ORG_DOMAINS: ORG });
    const m = await serve(createApp({ cfg: mcfg, store, service: new Service({ cfg: mcfg, store, gmail: {} }) }));
    try {
        assert.equal((await fetch(`${m.base}/api/weights`)).status, 403);
        assert.equal((await fetch(`${m.base}/api/weights`, { method: 'POST', body: '{}', headers: { 'x-requested-with': 'spruce-dashboard' } })).status, 403);
    } finally { await m.close(); }
    // Outside demo mode, without Identity-Aware Proxy's signed header: refused.
    const ocfg = loadConfig({ ORG_DOMAINS: ORG, ADMIN_EMAILS: ADMIN, STORE: 'memory', IAP_AUDIENCE: '/projects/1/global/backendServices/2' });
    const o = await serve(createApp({ cfg: ocfg, store: new MemoryStore(), service: new Service({ cfg: ocfg, store: new MemoryStore(), gmail: {} }) }));
    try {
        const res = await fetch(`${o.base}/api/weights`);
        assert.ok(res.status === 401 || res.status === 403, `status ${res.status}`);
    } finally { await o.close(); }
});

// 0.6.167: Health → Proposed weights → Download JSON.
test('the export: the proposal without who worked it out, and one row per answered email with nothing but signs, score, AI, kind and checks level', () => {
    const records = synthetic(300, 11);
    const p = Object.assign(W.proposal(records, { boot: 20, days: 90 }), { by: ADMIN, version: '0.6.167' });
    const { rows } = W.answeredRows(records);
    const file = W.exportFile(p, rows, { app: '0.6.167', checksLevel: 111, model: 'phish-tiny 0.32.0', mode: 'monitor', at: Date.UTC(2026, 11, 6) });
    assert.equal(file.format, W.EXPORT_FORMAT);
    assert.equal(file.exported, '2026-12-06T00:00:00.000Z');
    assert.equal(file.proposal.by, undefined, 'who worked it out is left out');
    assert.equal(p.by, ADMIN, 'the proposal itself is unchanged');
    assert.deepEqual(file.proposal.signs, p.signs);
    assert.equal(file.answers.length, rows.length);
    assert.equal(file.answers.filter(a => a.y === 1).length, p.phishing);
    for (const a of file.answers) {
        assert.deepEqual(Object.keys(a).sort(), ['ai', 'checks', 'kind', 'model', 'score', 'signs', 'status', 'y'], '(0.6.234) and the checks level; (0.6.256) the status and the model');
        assert.equal(typeof a.checks, 'number');
        assert.ok(['flagged', 'caution', 'clean'].includes(a.status), a.status);
        assert.equal(a.model, 'phish-tiny');
        assert.ok(a.y === 0 || a.y === 1);
        for (const [k, w] of Object.entries(a.signs)) { assert.match(k, /^[a-z0-9:-]+( [A-Za-z ]+)?$/); assert.equal(typeof w, 'number'); }
    }
    // Nothing from the email or the people: no subject, address, domain, sign words, campaign or who answered.
    const text = JSON.stringify(file);
    for (const bad of ['Made-up subject', 'northfield-supply', ORG, 'Made-up sign', 'notices@', 'staff1', 'campaign']) assert.ok(!text.includes(bad), bad);
    // The rows don't follow the answers' order.
    assert.deepEqual(W.exportRows(rows), W.exportRows(rows.slice().reverse()));
});

test('the export\'s API: admins download it (a file with the demo\'s answers), moderators are refused', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: ORG });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail: { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) } });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    try {
        const res = await fetch(`${base}/api/weights.json`);
        assert.equal(res.status, 200);
        assert.match(res.headers.get('content-type'), /application\/json/);
        assert.match(res.headers.get('content-disposition'), /attachment; filename="spruce-weights-\d{4}-\d{2}-\d{2}\.json"/);
        const file = await res.json();
        assert.equal(file.kind, 'spruce-proposed-weights');
        assert.equal(file.proposal.enough, true);
        assert.equal(file.answers.length, file.proposal.answers);
        assert.ok(file.model && /^phish-tiny /.test(file.model));
        assert.equal(file.lines.aiThreshold, cfg.aiThreshold);
        assert.ok(!JSON.stringify(file).includes(ORG), 'no domain of the organization');
    } finally { await close(); }
    const mcfg = loadConfig({ DEMO: '1', DEMO_ROLE: 'moderator', ORG_DOMAINS: ORG });
    const m = await serve(createApp({ cfg: mcfg, store, service: new Service({ cfg: mcfg, store, gmail: {} }) }));
    try { assert.equal((await fetch(`${m.base}/api/weights.json`)).status, 403); } finally { await m.close(); }
});

// 0.6.168: a sign on every outside email (outside-org) isn't given points: it stood in for the intercept and was proposed at
// many points, which would move nearly all outside mail. Made-up answers where every Phishing and most Safe are from outside.
test('outside-org is left out of the fit and listed apart; the verdict follows the held-out effect', () => {
    const r = rng(23), records = [];
    for (let i = 0; i < 600; i++) {
        const phish = i < 60, inside = !phish && r() < 0.1;
        const signs = inside ? [] : [['outside-org', 1]];
        if (r() < (phish ? 0.5 : 0.05)) signs.push(['lure-word', 2]);
        if (r() < (phish ? 0.05 : 0.15)) signs.push(['noisy-sign', 3]);
        records.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: phish ? 0.3 + r() * 0.7 : r() * 0.98, extra: inside ? { inside: true } : {} }));
    }
    const p = W.proposal(records, { boot: 30, aiThreshold: 0.95, aiSuspicious: 0.7 });
    assert.equal(p.enough, true, p.why);
    assert.ok(!p.signs.some(s => s.key === 'outside-org'), 'not among the proposed signs');
    assert.ok(!p.few.some(s => s.key === 'outside-org'));
    const ex = p.excluded.find(s => s.key === 'outside-org');
    assert.ok(ex && ex.current === 1 && ex.phishing === 60 - p.aiDecided.phishing, JSON.stringify(p.excluded));
    // The verdict follows the held-out effect: more Safe moved or flagged is "worse", whatever else it catches.
    const more = p.effect.safe.movedAfter > p.effect.safe.movedNow || p.effect.safe.flaggedAfter > p.effect.safe.flaggedNow;
    assert.equal(p.verdict.kind === 'worse', more || p.effect.phishing.flaggedAfter < p.effect.phishing.flaggedNow || p.effect.phishing.movedAfter < p.effect.phishing.movedNow);
    assert.equal(p.verdict.moreFalse, more);
    assert.equal(p.signs.find(s => s.key === 'noisy-sign').change, 'lower');
});

test('the verdict: worse when more Safe would be judged unwanted or fewer Phishing caught', () => {
    const e = (sm, sm2, sf, sf2, pm, pm2, pf, pf2) => ({ safe: { movedNow: sm, movedAfter: sm2, flaggedNow: sf, flaggedAfter: sf2 }, phishing: { movedNow: pm, movedAfter: pm2, flaggedNow: pf, flaggedAfter: pf2 } });
    assert.equal(W.verdictOf(e(10, 20, 30, 30, 5, 9, 9, 9)).kind, 'worse');
    assert.equal(W.verdictOf(e(10, 8, 30, 25, 5, 5, 9, 8)).kind, 'worse');
    assert.equal(W.verdictOf(e(10, 8, 30, 25, 5, 6, 9, 9)).kind, 'better');
    assert.equal(W.verdictOf(e(10, 10, 30, 30, 5, 5, 9, 9)).kind, 'same');
});

test('0.6.196: today\'s points: a sign whose points changed between checks levels is read at the newest; one that varies keeps its own', () => {
    const recs = [];
    for (let i = 0; i < 80; i++) {
        const phish = i % 2 === 0, old = i < 40;
        const signs = [['dup-made-up', old ? 2 : 4]];
        if (i % 4 === 0) signs.push(['levels-made-up', i % 8 === 0 ? 2 : 5]);
        recs.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: 0.2, extra: { ver: { app: 'x', checks: old ? 100 : 131, model: '' } } }));
    }
    const p = W.proposal(recs, { boot: 5 });
    assert.equal(p.todayPoints.level, 131);
    assert.equal(p.signs.concat(p.few).find(s => s.key === 'dup-made-up').current, 4, 'not the old 2');
    assert.equal(p.todayPoints.remapped, 40);
    assert.ok(p.todayPoints.varies.includes('levels-made-up'));
});

test('0.6.196: the points are learned where they decide: the emails the AI moves alone are left out of the fit, not of the effect', () => {
    const recs = [];
    for (let i = 0; i < 200; i++) recs.push(rec(i, i < 80 ? 'phishing' : 'safe', i < 80 && i % 2 ? [['lure-made-up', 2]] : [], { ai: i < 40 ? 0.99 : 0.2 }));
    const p = W.proposal(recs, { boot: 5, aiThreshold: 0.9 });
    assert.deepEqual(p.aiDecided, { phishing: 40, safe: 0 });
    assert.equal(p.phishing, 80, 'every answered Phishing still counted');
    assert.equal(p.effect.emails, 200);
});

test('0.6.196: on the mail today\'s checks leave alone: how often each sign is there, and what the proposal would add', () => {
    const sample = [{ day: '2026-12-01', rows: [
        ...Array.from({ length: 98 }, () => ({ s: 1, k: 'company', a: 0.1, sg: { 'outside-org': 1 } })),
        { s: 1, k: 'company', a: 0.1, sg: { 'outside-org': 1, 'lure-made-up': 2 } }, { s: 1, k: 'unconfirmed', a: 0.1, sg: { 'lure-made-up': 2 } },
        { s: 0, k: 'company', a: 0.1, sg: { 'lure-made-up': 2 } }] }];
    const o = W.ordinaryOf(sample, new Map([['lure-made-up', 6]]), new Map(), { aiThreshold: 0.9, aiSuspicious: 0.65 });
    assert.equal(o.sampled, 100, 'only the rows drawn at random');
    assert.equal(o.perSign['lure-made-up'], 20);
    assert.equal(o.flaggedNow, 0); assert.equal(o.movedAfter, 20); assert.equal(o.newlyMoved, 20);
    assert.equal(W.ordinaryOf([], new Map(), new Map(), { aiThreshold: 0.9, aiSuspicious: 0.65 }), null);
    assert.equal(W.verdictOf({ safe: { movedNow: 1, movedAfter: 1, flaggedNow: 1, flaggedAfter: 1 }, phishing: { movedNow: 1, movedAfter: 1, flaggedNow: 1, flaggedAfter: 1 } }, o).kind, 'worse');
});

test('0.6.198: a sign with several levels is fitted per level, each with its own points today and proposal', () => {
    const recs = [];
    for (let i = 0; i < 240; i++) {
        const phish = i % 2 === 0;
        // Level 5: mostly on phishing; level 2: mostly on genuine mail.
        const signs = [];
        if (phish && i % 4 === 0) signs.push(['links-made-up', 5]);
        if (!phish && i % 3 === 0) signs.push(['links-made-up', 2]);
        if (phish && i % 12 === 2) signs.push(['links-made-up', 2]);
        recs.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: 0.2, extra: { ver: { app: 'x', checks: 131, model: '' } } }));
    }
    const p = W.proposal(recs, { boot: 5 });
    assert.ok(p.todayPoints.split.includes('links-made-up'));
    const all = p.signs.concat(p.few), hi = all.find(s => s.key === 'links-made-up@5'), lo = all.find(s => s.key === 'links-made-up@2');
    assert.ok(hi && lo, all.map(s => s.key).join(','));
    assert.equal(hi.current, 5); assert.equal(lo.current, 2);
    assert.ok(!all.some(s => s.key === 'links-made-up'), 'no single weight for every level');
    assert.ok(hi.proposed > lo.proposed, `${hi.proposed} > ${lo.proposed}`);
});

// 0.6.256: level 0 holds every version before levels were kept; today's points come from the levels above it, and an answer
// whose sign has points no longer given (or not known) is left out of the fit and the effect.
const at = (checks) => ({ ver: { app: 'x', checks, model: 'phish-tiny 0.33.0' } });
test('0.6.256: level 0 is no level: a sign seen only there has no points known today, and its answers are left out', () => {
    const recs = [];
    for (let i = 0; i < 160; i++) {
        const phish = i % 2 === 0, old = i < 60;
        const signs = [['lure-made-up', phish ? 3 : 1]];
        if (old && i % 3 === 0) signs.push(['gone-made-up', 2]);       // only before levels were kept
        if (i % 5 === 0) signs.push(['changed-made-up', old ? 2 : 4]);  // 2 before levels, 4 at level 131
        recs.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: 0.2, extra: old ? {} : at(131) }));
    }
    const p = W.proposal(recs, { boot: 5 });
    assert.deepEqual(p.todayPoints.unknown, ['gone-made-up']);
    const gone = recs.filter((r, i) => i < 60 && i % 3 === 0).length;
    assert.equal(p.stale.phishing + p.stale.safe, gone);
    assert.deepEqual(p.stale.signs, [{ key: 'gone-made-up', n: gone, unknown: true }]);
    assert.ok(!p.signs.concat(p.few).some(s => s.key === 'gone-made-up'), 'no proposal for it');
    assert.equal(p.signs.concat(p.few).find(s => s.key === 'changed-made-up').current, 4, 'read at level 131, not level 0');
    assert.equal(p.effect.emails, 160 - gone, 'left out of the effect too');
    assert.equal(p.phishing + p.safe, 160, 'still counted as answered');
    assert.deepEqual(p.byLevel.unknown, { phishing: 30, safe: 30 });
    assert.deepEqual(p.byLevel.recent, { phishing: 50, safe: 50 });
    assert.equal(p.byLevel.recentFrom, 131 - W.RECENT_LEVELS);
});

test('0.6.256: a sign the engine gives several points is never re-read at one of them; points no longer given leave the answer out', () => {
    const recs = [];
    for (let i = 0; i < 200; i++) {
        const phish = i % 2 === 0;
        const signs = [['lure-made-up', phish ? 3 : 1]];
        // dangerous-links: 3 and 5 before levels were kept, only 5 seen at level 150 (3 is still given today).
        if (i < 40 && i % 4 === 1) signs.push(['dangerous-links', 3]);
        if (i % 4 === 0) signs.push(['dangerous-links', 5]);
        // A made-up sign whose 5 points stopped at level 100: only 2 from level 140 on.
        if (i >= 40 && i < 80 && i % 4 === 2) signs.push(['retired-made-up', 5]);
        if (i >= 80 && i % 4 === 2) signs.push(['retired-made-up', 2]);
        const level = i < 40 ? {} : i < 80 ? at(100) : i < 140 ? at(140) : at(150);
        if (i >= 80 && i < 90) signs.push(['retired-made-up', 1]);   // two points at one level: it varies
        recs.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: 0.2, extra: level }));
    }
    const p = W.proposal(recs, { boot: 5 });
    assert.ok(W.ENGINE_LEVELS.has('dangerous-links'));
    assert.ok(p.todayPoints.varies.includes('dangerous-links'), 'several levels, though the answers show one');
    assert.equal(p.todayPoints.remapped, 0, 'no 3 read as 5');
    const keys = p.signs.concat(p.few).map(s => s.key);
    assert.ok(keys.includes('dangerous-links@5'));
    const st = Object.fromEntries(p.stale.signs.map(s => [s.key, s.n]));
    assert.equal(st['dangerous-links'], 10, 'its 3 isn\'t seen within the recent levels: those answers are left out');
    assert.equal(st['retired-made-up'], 10, 'its 5 stopped at level 100');
    assert.ok(!keys.includes('retired-made-up@5'));
});

test('0.6.256: the AI\'s move line is worked out on every answered email, those the AI moves included', () => {
    const recs = [];
    let i = 0;
    for (let k = 0; k < 40; k++) recs.push(rec(i++, 'safe', k % 4 ? [] : [['lure-made-up', 3]], { ai: 0.2 + k * 0.015 }));
    for (let k = 0; k < 40; k++) recs.push(rec(i++, 'phishing', k % 2 ? [['lure-made-up', 3]] : [], { ai: 0.6 + k * 0.01 }));
    const p = W.proposal(recs, { boot: 5, aiThreshold: 0.9, aiSuspicious: 0.65 });
    const co = p.aiLines.find(l => l.kind === 'company');
    assert.equal(co.enough, true);
    assert.equal(co.today.caught, recs.filter(r => !r.falseAlarm && r.ai.probability >= 0.9 - 1e-9).length, 'the ones at the line are counted');
    assert.ok(co.today.caught > 0);
});

test('0.6.256: an email moved on its points is no longer counted as moved by something else when its points are lower today', () => {
    const cfg = { aiThreshold: 0.95, aiSuspicious: 0.7 };
    const row = { y: 0, ai: 0.1, kind: 'company', status: 'flagged', judged: 6, score: 4, signs: new Map([['changed-made-up', 4]]) };
    assert.equal(W.judgeRow(row, row.score, cfg).moved, false, 'flagged on 6 points then, 4 today: not moved');
    const listed = Object.assign({}, row, { judged: 2, score: 2 });
    assert.equal(W.judgeRow(listed, 2, cfg).moved, true, 'flagged with 2 points: something else moved it');
});

test('0.6.256: the verdict: worse when it misses phishing or moves more genuine mail; mixed when it flags more somewhere and fewer elsewhere', () => {
    const e = (sm, sm2, sf, sf2, pm = 5, pm2 = 5, pf = 9, pf2 = 9) => ({ safe: { movedNow: sm, movedAfter: sm2, flaggedNow: sf, flaggedAfter: sf2 }, phishing: { movedNow: pm, movedAfter: pm2, flaggedNow: pf, flaggedAfter: pf2 } });
    assert.equal(W.verdictOf(e(10, 11, 30, 20)).kind, 'worse', 'more moved, however many fewer flagged');
    assert.equal(W.verdictOf(e(10, 10, 30, 31)).kind, 'worse', 'more flagged, nothing fewer');
    const o = (nf, nm, fn, fa) => ({ sampled: 100, newlyFlagged: nf, newlyMoved: nm, flaggedNow: fn, flaggedAfter: fa, movedNow: 0, movedAfter: nm });
    const m = W.verdictOf(e(10, 9, 30, 25), o(2, 0, 10, 12));
    assert.equal(m.kind, 'mixed');
    assert.deepEqual([m.moreFlagged, m.fewerFalse, m.moreMoved, m.fewerCaught], [true, true, false, false]);
    assert.equal(W.verdictOf(e(10, 9, 30, 25), o(0, 1, 10, 9)).kind, 'worse', 'newly moves mail nobody answered');
    assert.equal(W.verdictOf(e(10, 9, 30, 25), o(0, 0, 10, 9)).kind, 'better');
});

// The engine's signs with several points must be in ENGINE_LEVELS: read from the engine's code, every sign whose points
// there are two numbers, or worked out (not a constant), with the few constants named here.
test('0.6.256: every sign the engine gives several points is in ENGINE_LEVELS', () => {
    const fs = require('fs'), path = require('path');
    const CONSTANTS = new Set(['outside-org', 'first-time', 'google-form-asks', 'lumu-header']);
    const files = [];
    const walk = (d) => { for (const f of fs.readdirSync(d)) { const p = path.join(d, f); if (fs.statSync(p).isDirectory()) { if (!/models|node_modules/.test(f)) walk(p); } else if (p.endsWith('.js')) files.push(p); } };
    for (const d of ['vendor/spruce', 'src/engine']) walk(path.join(__dirname, '..', d));
    const by = new Map();
    for (const f of files) {
        const src = fs.readFileSync(f, 'utf8'), re = /kind: '([a-z0-9-]+)'/g;
        let m;
        while ((m = re.exec(src))) {
            let i = m.index, j = m.index, depth = 0;
            for (; i > 0; i--) { const c = src[i]; if (c === '}') depth++; else if (c === '{') { if (!depth) break; depth--; } }
            for (depth = 0; j < src.length; j++) { const c = src[j]; if (c === '{') depth++; else if (c === '}') { if (!depth) break; depth--; } }
            const obj = src.slice(i, j + 1), w = obj.length < 2000 && /(?:^|[{,\s])weight(?:\s*:\s*([^,}]+))?\s*[,}]/.exec(obj);
            if (!w) continue;
            const e = by.get(m[1]) || { lits: new Set(), expr: false }, v = (w[1] || 'weight').trim();
            if (/^-?\d+(\.\d+)?$/.test(v)) e.lits.add(Number(v)); else e.expr = true;
            by.set(m[1], e);
        }
    }
    const several = [...by].filter(([k, e]) => (e.expr || e.lits.size > 1) && !CONSTANTS.has(k)).map(([k]) => k);
    assert.ok(several.includes('dangerous-links') && several.includes('hidden-decoy-link'), several.join(','));
    assert.deepEqual(several.filter(k => !W.ENGINE_LEVELS.has(k)), [], 'add these to ENGINE_LEVELS (src/dashboard/weights.js)');
});

test('0.6.256: the answers log keeps the AI model for the proposal', () => {
    const AL = require('../src/answers-log');
    const r = AL.asRecord({ id: 'x1', a: 'safe', at: 1, s: [], ai: 0.2, sc: 2, st: 'caution', kd: 'company', c: 'h', v: { app: '0.6.256', checks: 158, model: 'phish-tiny 0.33.0' } });
    assert.deepEqual(r.ver, { checks: 158, model: 'phish-tiny 0.33.0' });
    const row = W.answeredRows([r]).rows[0];
    assert.equal(row.model, 'phish-tiny 0.33.0');
    assert.equal(row.status, 'caution');
});

// 0.6.257: the method.
test('0.6.257: the penalty pulls a sign towards today\'s points, not towards 0', () => {
    // A feature never present: no answer says anything about it, so it stays exactly where the penalty pulls it.
    const X = [[[0, 1], [1, 1]], [[0, 1]], [[0, 1], [1, 1]], [[0, 1]]], y = [1, 0, 0, 1], w = [1, 1, 1, 1];
    const b0 = W.fitLogistic(X, y, w, 3), b1 = W.fitLogistic(X, y, w, 3, { center: [0, 0, 0.8] });
    assert.ok(Math.abs(b0[2]) < 1e-9);
    assert.ok(Math.abs(b1[2] - 0.8) < 1e-9, String(b1[2]));
    const c = W.centerOf(['a-made-up', 'b-made-up'], new Map([['a-made-up', 4], ['b-made-up', 0]]), 2);
    assert.deepEqual(c, [0, 0, 0, 0, 0, 0, 0.5, 2, 0]);
});

test('0.6.257: copies of one email are one group: the intervals don\'t narrow when every answer comes four times', () => {
    const base = synthetic(240, 31), copies = [];
    base.forEach((r, i) => { for (let c = 0; c < 4; c++) copies.push(Object.assign({}, r, { key: `${r.key}-copy${c}`, campaign: `c${i}-copy${c}` })); });
    const rows = W.answeredRows(copies).rows;
    assert.equal(rows.length, 960, 'each copy counted (they kept no common campaign code)');
    assert.equal(W.groupsOf(rows).length, W.groupsOf(W.answeredRows(base).rows).length, 'but one group each');
    const width = (p) => { const s = p.signs.find(x => x.key === 'only-phish'); return s.interval[1] - s.interval[0]; };
    const one = W.proposal(base, { boot: 60 }), four = W.proposal(copies, { boot: 60 });
    assert.ok(width(four) >= 0.7 * width(one), `${width(four)} against ${width(one)}`);
});

test('0.6.257: the AI\'s line uses only the answers today\'s model scored', () => {
    const recs = [];
    let i = 0;
    const m = (model) => ({ extra: { ver: { app: 'x', checks: 158, model } } });
    for (let k = 0; k < 20; k++) recs.push(rec(i++, 'safe', [], Object.assign({ ai: 0.3 + k * 0.02 }, m('phish-tiny 0.33.0'))));
    for (let k = 0; k < 20; k++) recs.push(rec(i++, 'phishing', [], Object.assign({ ai: 0.75 + k * 0.012 }, m('phish-tiny 0.33.0'))));
    for (let k = 0; k < 30; k++) recs.push(rec(i++, k % 2 ? 'safe' : 'phishing', [], Object.assign({ ai: 0.97 }, m('phish-tiny 0.32.0'))));
    const rows = W.answeredRows(recs).rows, cfg = { aiThreshold: 0.9, aiSuspicious: 0.65 };
    const co = W.aiLines(rows, cfg, { model: 'phish-tiny 0.33.0' }).find(l => l.kind === 'company');
    assert.equal(co.phishing + co.safe, 40, 'the older model\'s answers left out');
    assert.equal(W.aiLines(rows, cfg).find(l => l.kind === 'company').phishing + W.aiLines(rows, cfg).find(l => l.kind === 'company').safe, 70, 'all, without a model');
    assert.deepEqual(W.modelsOf(rows).map(x => [x.model, x.phishing, x.safe]), [['phish-tiny 0.33.0', 20, 20], ['phish-tiny 0.32.0', 15, 15]]);
});

test('0.6.257: with the mail left alone as Safe, a sign common on ordinary mail gets fewer points', () => {
    const r = rng(41), recs = [];
    for (let i = 0; i < 200; i++) {
        const phish = i < 80, signs = [];
        if (r() < (phish ? 0.6 : 0.2)) signs.push(['common-made-up', 2]);
        if (r() < (phish ? 0.5 : 0.1)) signs.push(['rare-made-up', 2]);
        recs.push(rec(i, phish ? 'phishing' : 'safe', signs, { ai: 0.2 }));
    }
    // The mail left alone: the common sign on 80% of it (more than on phishing), the rare one on none.
    const sample = [{ day: '2026-12-01', rows: Array.from({ length: 500 }, (_, k) => ({ s: 1, k: 'company', a: 0.05, sg: k % 5 < 4 ? { 'common-made-up': 2 } : {} })) }];
    const p = W.proposal(recs, { boot: 10, sample });
    const wo = p.withOrdinary;
    assert.ok(wo, 'the second fit is there');
    assert.equal(wo.sampled, 500);
    assert.equal(wo.weightEach, Math.round(p.safe / 500 * 1000) / 1000, 'together as much as the answered Safe');
    const common = p.signs.find(s => s.key === 'common-made-up');
    assert.ok(wo.proposed['common-made-up'] < common.proposed, `${wo.proposed['common-made-up']} < ${common.proposed}`);
    assert.equal(common.withOrdinary, wo.proposed['common-made-up']);
    assert.ok(wo.effect && wo.effect.emails === p.effect.emails, 'judged on the same answered emails');
    assert.ok(['worse', 'mixed', 'better', 'same'].includes(wo.verdict.kind));
    assert.equal(W.proposal(recs, { boot: 5 }).withOrdinary, null, 'none without a sample');
});
