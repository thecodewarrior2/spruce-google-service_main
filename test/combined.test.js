'use strict';
// (0.6.195) The combined score in preview (src/combined.js): rules, the sender's usual mail and the AI weighed together.
const test = require('node:test');
const assert = require('node:assert');
const C = require('../src/combined');
const { MemoryStore } = require('../src/store/memory');
const view = require('../src/dashboard/combined-view');

const known = (breaks = [], extra = {}) => Object.assign({ history: { days: 200, emails: 80, activeDays: 60, safe: false, phish: false, breaks }, recipients: 1, thread: { reply: false } }, extra);

test('a known school\'s account taken over: every sender check passes, but its mail changed and the AI reads a lure', () => {
    const j = C.judge({ signals: [{ kind: 'outside-org', weight: 1 }], ai: 0.99, kind: 'company', ctx: known(['links'], { recipients: 40 }) });
    assert.equal(j.verdict, 'move', JSON.stringify(j));
    assert.deepEqual(j.changes, ['links', 'fanoutWide']);
    // The same school's usual newsletter, which the AI also scores high: left alone.
    const usual = C.judge({ signals: [{ kind: 'outside-org', weight: 1 }], ai: 0.99, kind: 'company', ctx: known([], { unsubscribe: 'listed', recipients: 40 }) });
    assert.equal(usual.verdict, 'none', JSON.stringify(usual));
});

test('the AI reads senders Gmail couldn\'t confirm well: it moves them; a low score proves little', () => {
    assert.equal(C.judge({ ai: 0.999, kind: 'unconfirmed' }).verdict, 'move');
    const j = C.judge({ signals: [{ kind: 'dangerous-links', weight: 3 }], ai: 0.001, kind: 'unconfirmed' });
    assert.equal(j.parts.ai, -0.5);
    assert.equal(j.verdict, 'suspicious');
});

test('proof decides alone; related clues count once; outside and first email are context, not points', () => {
    assert.equal(C.judge({ signals: [{ kind: 'sender-domain-listed', weight: 5 }], kind: 'company' }).verdict, 'move');
    const twice = C.judge({ signals: [{ kind: 'sender-domain-reported', weight: 2 }, { kind: 'reported-link', weight: 2 }], kind: 'company' });
    assert.equal(twice.parts.clues, 2, 'one listed fact, not two');
    const ctx = C.judge({ signals: [{ kind: 'outside-org', weight: 1 }, { kind: 'first-time', weight: 1.5 }], kind: 'company' });
    assert.equal(ctx.parts.clues, 0); assert.equal(ctx.verdict, 'none');
    assert.equal(C.groupOf({ text: 'It fails DMARC.' }), 'signature');
});

test('inside the organization: never moved on the AI or a change alone', () => {
    const j = C.judge({ ai: 0.999, kind: 'company', inside: true, ctx: known(['links', 'reply']) });
    assert.notEqual(j.verdict, 'move');
    assert.equal(C.judge({ signals: [{ kind: 'sender-domain-blocked', weight: 5 }], inside: true }).verdict, 'move');
});

test('a reply in a conversation the reader wrote in counts against', () => {
    const j = C.judge({ ai: 0.9, kind: 'personal', ctx: { thread: { reply: true, readerWrote: true } } });
    assert.equal(j.parts.thread, -1);
});

test('the sample: one in SAMPLE_EVERY of the unrecorded, every one it would flag with where to find it; written to the day', async () => {
    C.take();
    const none = C.judge({ kind: 'company' }), flag = C.judge({ ai: 0.999, kind: 'unconfirmed' });
    assert.equal(C.noteUnrecorded(none, { action: 'none', random: () => 0.5 }), false);
    assert.equal(C.noteUnrecorded(none, { action: 'none', random: () => 0 }), true);
    assert.equal(C.noteUnrecorded(flag, { action: 'none', user: 'pat@maple-schools.example', messageId: 'm1', senderDomain: 'oakvale-schools.example', random: () => 0.9 }), true);
    const store = new MemoryStore();
    const now = Date.UTC(2026, 11, 9, 12);
    assert.equal((await C.flush(store, now)).written, 2);
    const days = await store.shadowRows(1, now);
    const rows = days[0].rows;
    assert.equal(rows.find(r => r.v === 'none').u, undefined, 'a sampled ordinary email keeps no mailbox or sender');
    assert.deepEqual([rows.find(r => r.v === 'move').u, rows.find(r => r.v === 'move').s], ['pat@maple-schools.example', 0]);
});

test('the page: answered emails today and combined, the disagreements, and the sample per 1,000', () => {
    const now = Date.UTC(2026, 11, 9, 12);
    const rec = (i, action, answer, shadow) => Object.assign({ key: `k${i}`, processedAt: now - 3600e3, receivedAt: now - 3600e3, action, sender: { domain: 'oakvale-schools.example' }, shadow },
        answer === 'safe' ? { markedBy: 'admin', falseAlarm: true } : answer === 'phishing' ? { markedBy: 'admin', falseAlarm: false } : {});
    const v = view.view([rec(1, 'would-move', 'safe', { verdict: 'none', L: 0, parts: {}, changes: [] }), rec(2, 'flag', 'phishing', { verdict: 'move', L: 4, parts: {}, changes: ['links'] }),
        rec(3, 'flag', null, { verdict: 'suspicious', L: 1.2, parts: {}, changes: [] }), rec(4, 'flag', null, null)],
        [{ day: '2026-12-09', rows: [{ id: 'a', v: 'none', s: 1 }, { id: 'b', v: 'suspicious', s: 1, u: 'x', d: 'y' }, { id: 'c', v: 'move', s: 0, u: 'x', d: 'z' }] }], { now, days: 7 });
    assert.equal(v.withShadow, 3);
    assert.deepEqual([v.answered.safe.movedToday, v.answered.safe.movedCombined, v.answered.phishing.newlyMoved], [1, 0, 1]);
    assert.equal(v.differCount, 2);
    assert.equal(v.differ[0].answer !== null, true, 'answered first');
    assert.deepEqual([v.unrecorded.sampled, v.unrecorded.flagsPer1000, v.unrecorded.extra.length], [2, 500, 2]);
    assert.deepEqual(v.changes.links, { all: 1, phishing: 1, safe: 0, takeover: 0 });
});

test('0.6.196: spam evidence leads to Spam, not phishing points; nothing at phishing comes first; never inside', () => {
    const j = C.judge({ signals: [{ kind: 'sender-domain-spam', weight: 2 }, { kind: 'spamhaus-spam-link', weight: 2 }, { kind: 'spam-flag', weight: 3 }], kind: 'unconfirmed' });
    assert.equal(j.parts.clues, 0, 'no phishing points');
    assert.equal(j.parts.spam, 5, 'the list counts once, the bulk mark once');
    assert.equal(j.verdict, 'spam');
    assert.equal(C.judge({ spamRule: true, kind: 'company' }).verdict, 'spam', 'the padded-filler rule');
    assert.equal(C.judge({ aiSpam: 0.95, kind: 'unconfirmed' }).verdict, 'spam', 'the AI\'s spam answer, unconfirmed sender');
    assert.equal(C.judge({ aiSpam: 0.95, kind: 'company' }).verdict, 'none', 'not for a sender Gmail confirmed');
    const phish = C.judge({ signals: [{ kind: 'spam-flag', weight: 3 }, { kind: 'sender-domain-listed', weight: 5 }], kind: 'company' });
    assert.equal(phish.verdict, 'move', 'proof of phishing comes first');
    assert.equal(C.judge({ signals: [{ kind: 'spam-flag', weight: 3 }], inside: true }).verdict, 'none');
    assert.equal(C.todayOf('move', 'spam'), 'spam'); assert.equal(C.todayOf('would-move', 'rules'), 'move');
});

test('0.6.196: one clue never moves alone; with a second unrelated kind of evidence it can', () => {
    const one = C.judge({ signals: [{ kind: 'dangerous-links', weight: 5 }], kind: 'unconfirmed' });
    assert.equal(one.verdict, 'suspicious'); assert.equal(one.single, true);
    const sameGroup = C.judge({ signals: [{ kind: 'dangerous-links', weight: 5 }, { kind: 'hidden-decoy-link', weight: 5 }], kind: 'unconfirmed' });
    assert.equal(sameGroup.verdict, 'suspicious', 'two signs of one fact are still one');
    const two = C.judge({ signals: [{ kind: 'dangerous-links', weight: 3 }, { kind: 'high-risk-request', weight: 2 }], kind: 'unconfirmed' });
    assert.equal(two.verdict, 'move');
    const withAi = C.judge({ signals: [{ kind: 'dangerous-links', weight: 3 }], ai: 0.9, kind: 'unconfirmed' });
    assert.equal(withAi.verdict, 'move', 'a clue and the AI');
    assert.equal(C.judge({ signals: [{ kind: 'duplicate-headers', weight: 4 }], kind: 'company' }).verdict, 'move', 'forged headers are proof');
    assert.equal(C.judge({ ai: 0.999, kind: 'unconfirmed' }).verdict, 'move', 'the AI alone where it reads well');
});

test('0.6.196: the sample keeps the signs\' kinds and points (no text)', () => {
    C.take();
    const flag = C.judge({ ai: 0.999, kind: 'unconfirmed' });
    C.noteUnrecorded(flag, { action: 'none', signals: [{ kind: 'qr-code', weight: 1, text: 'secret words' }, { kind: 'outside-org', weight: 1 }, { kind: 'route-x', weight: 0 }], random: () => 0 });
    const [row] = C.take();
    assert.deepEqual(row.sg, { 'qr-code': 1, 'outside-org': 1 });
    assert.ok(!JSON.stringify(row).includes('secret'));
});

test('0.6.198: the view counts the emails answered as taken-over accounts apart, with what each judgment made of them', () => {
    const V = require('../src/dashboard/combined-view');
    const now = Date.now();
    const shadow = (verdict, changes = []) => ({ verdict, L: 3, kind: 'company', ai: 0.1, parts: {}, changes, proof: [] });
    const recs = [
        { key: 'a', processedAt: now, action: 'flag', markedBy: 'it@maple-schools.example', falseAlarm: false, takeover: true, sender: { domain: 'oakvale-schools.example' }, shadow: shadow('move', ['links']) },
        { key: 'b', processedAt: now, action: 'move', markedBy: 'it@maple-schools.example', falseAlarm: false, shadow: shadow('move') },
        { key: 'c', processedAt: now, action: 'none', markedBy: 'it@maple-schools.example', falseAlarm: true, shadow: shadow('none') }];
    const v = V.view(recs, [], { now });
    assert.equal(v.answered.phishing.n, 2);
    assert.equal(v.answered.takeover.n, 1); assert.equal(v.answered.takeover.movedCombined, 1); assert.equal(v.answered.takeover.movedToday, 0);
    assert.equal(v.takeoverCount, 1); assert.equal(v.takeovers[0].combined, 'move');
    assert.equal(v.changes.links.takeover, 1);
});

test('0.6.232: Download CSV holds every email counted, one row each, the sender\'s domain only, and no formula', () => {
    const now = Date.UTC(2026, 11, 9, 12);
    const shadow = (verdict, extra = {}) => Object.assign({ verdict, L: 3, kind: 'unconfirmed', ai: 0.91234, parts: { prior: 1, clues: 1.5, ai: 0.5, change: 0 }, changes: ['links'], proof: [] }, extra);
    const recs = Array.from({ length: 90 }, (_, i) => ({ key: `k${i}`, processedAt: now - 1000 * i, action: 'flag', sender: { domain: 'oakvale-schools.example', address: 'pat@oakvale-schools.example' }, subject: 'Your invoice', shadow: shadow('move') }));
    recs.push({ key: 'old', processedAt: now - 40 * 864e5, action: 'flag', shadow: shadow('move') });
    recs.push({ key: 't', processedAt: now, action: 'none', markedBy: 'it@maple-schools.example', falseAlarm: false, takeover: true, sender: { domain: '=cmd.example' }, shadow: shadow('move') });
    const rows = [{ day: '2026-12-09', rows: [{ v: 'none', s: 1 }, { v: 'suspicious', s: 1, u: 'jo@maple-schools.example', d: 'pine.example', m: 'm1', L: 1.2, k: 'company', a: 0.5, ch: ['reply'] }] }];
    const out = view.csv(recs, rows, { now, days: 14 });
    const lines = out.trim().split('\r\n');
    assert.equal(lines[0].split(',')[0], 'source');
    assert.equal(lines.length, 1 + 91 + 1, 'every recorded one (no 80-row limit), none older than the period, and the flagged sample');
    assert.ok(!out.includes('pat@') && !out.includes('invoice'), 'no sender address or subject');
    assert.ok(out.includes(',\'=cmd.example,'), 'a cell never starts a formula');
    assert.ok(lines.some(l => l.startsWith('recorded,') && l.includes(',phishing,yes,')), 'taken over');
    assert.ok(lines[lines.length - 1].startsWith('sample,2026-12-09,jo@maple-schools.example,pine.example,company,none,suspicious,'));
});

test('0.6.233: the sample is written as mail is handled, per instance and part; rows that can\'t be kept are counted and said', async () => {
    const now = Date.UTC(2026, 11, 9, 12);
    C._reset(now);
    const store = new MemoryStore();
    const docs = [];
    const add = store.addShadowRows.bind(store);
    store.addShadowRows = async (day, rows, o) => { docs.push(o.doc); return add(day, rows, o); };
    const none = C.judge({ kind: 'company' });
    for (let i = 0; i < 10; i++) C.noteUnrecorded(none, { action: 'none', random: () => 0 });
    assert.equal(await C.maybeFlush(store, now), null, 'too soon and too few: waits');
    assert.equal((await C.maybeFlush(store, now + C.FLUSH_MS)).written, 10, 'written once FLUSH_MS has passed, from the pipeline');
    assert.match(docs[0], /^2026-12-09-[0-9a-f]{6}-0$/, 'this instance\'s own document');
    // The buffer full (the store down): counted as dropped, written beside the rows, said once a day.
    for (let i = 0; i < C.MAX_BUFFER + 5; i++) C.noteUnrecorded(none, { action: 'none', random: () => 0, now });
    const out = await C.flush(store, now + C.FLUSH_MS * 2);
    assert.equal(out.dropped, 5);
    const day = (await store.shadowRows(1, now))[0];
    assert.equal(day.dropped, 5);
    assert.match(C.dropNote(now), /5 rows of its sample of ordinary mail couldn't be kept today/);
    assert.equal(C.dropNote(now), null, 'once a day');
    assert.ok(new Set(docs).size >= 2, 'a new part every PER_DOC rows');
    assert.equal(view.view([], await store.shadowRows(1, now), { now, days: 1 }).unrecorded.dropped, 5, 'shown on the page');
    // A write refused as too large: a new part, those rows counted as dropped.
    C._reset();
    const big = new MemoryStore();
    let refused = 0;
    const add2 = big.addShadowRows.bind(big);
    big.addShadowRows = async (d, rows, o) => { if (!refused++) throw new Error('Document exceeds the maximum allowed size'); return add2(d, rows, o); };
    C.noteUnrecorded(none, { action: 'none', random: () => 0 });
    await C.flush(big, now);
    C.noteUnrecorded(none, { action: 'none', random: () => 0 });
    assert.equal((await C.flush(big, now)).written, 1);
    assert.equal((await big.shadowRows(1, now))[0].dropped, 1);
    C._reset();
});

test('0.6.233: mail your lists or answers decided is counted apart; promotional mail is compared as left alone', () => {
    const now = Date.UTC(2026, 11, 9, 12);
    const sh = (verdict, by) => Object.assign({ verdict, L: 0, parts: {}, changes: [] }, by ? { by } : {});
    const base = { processedAt: now - 1000, sender: { domain: 'oakvale-schools.example' } };
    const recs = [
        Object.assign({ key: 'a', action: 'would-move', trigger: 'spam', shadow: sh('none', 'spam-senders') }, base),
        Object.assign({ key: 'b', action: 'would-move', trigger: 'spam', why: 'spam learning (Settings → Sender lists → Spam learning, until 2026-12-20): promotional', shadow: sh('none') }, base),
        Object.assign({ key: 'c', action: 'would-move', trigger: 'spam', why: 'spam: deals.madeup-store.example is on Settings → Sender lists → Spam senders (added by it@maple-schools.example)', shadow: sh('none') }, base),
        Object.assign({ key: 'd', action: 'would-move', trigger: 'spam', why: 'spam: promotional mail (a sale) from Madeup Store, which an admin answered Spam', shadow: sh('none') }, base),
        Object.assign({ key: 'e', action: 'flag', autoAnswered: { kind: 'near' }, shadow: sh('none') }, base),
        Object.assign({ key: 'f', action: 'would-move', trigger: 'spam', shadow: sh('spam') }, base),
        Object.assign({ key: 'g', action: 'promo', shadow: sh('suspicious') }, base)];
    const v = view.view(recs, [], { now, days: 7 });
    assert.deepEqual(v.decided, { 'spam-senders': 2, learned: 1, promotional: 1, answer: 1 });
    assert.equal(v.withShadow, 2, 'the policy\'s own spam and the promotional email are compared');
    assert.equal(v.matrix.spam.spam, 1);
    assert.equal(v.matrix.none.suspicious, 1, 'promotional: today left alone');
    assert.equal(v.differCount, 1);
    const csv = view.csv(recs, [], { now, days: 7 });
    assert.ok(csv.split('\r\n')[0].includes(',decided_by,'));
    assert.equal(csv.trim().split('\r\n').length, 8, 'every one in the file, with what decided it');
});

test('0.6.234: a new mail setup counts once; a taken-over account\'s new links and Reply-To still count in full', () => {
    const ctx = (breaks) => ({ history: { emails: 40, days: 60, breaks } });
    const setup = C.changesOf(ctx(['dkim', 'via', 'reply', 'links']));
    assert.equal(setup.evidence, 1.2, 'the largest of the four, once');
    assert.equal(setup.newSetup, true);
    const takeover = C.changesOf(ctx(['reply', 'links']));
    assert.equal(takeover.evidence, 2.2, 'no new setup: as before');
    assert.equal(C.changesOf(ctx(['dkim', 'attach'])).evidence, 0.8 + 0.6, 'what isn\'t the setup adds as before');
    // The neighboring district's newsletter: suspicious at most, no longer moved on the four changes.
    const j = C.judge({ signals: [{ kind: 'dangerous-links', weight: 2 }], ai: 0.2, kind: 'unconfirmed', ctx: ctx(['dkim', 'via', 'reply', 'links']) });
    assert.notEqual(j.verdict, 'move');
});

test('0.6.234: the retraining export\'s kinds take turns (phishing, a false alarm, spam), each newest first', () => {
    const training = require('../src/training');
    const rec = (i, kind) => ({ key: `k${i}`, campaign: `c${i}`, messageId: `m${i}`, user: 'pat@maple-schools.example', markedBy: 'it@maple-schools.example', processedAt: 1000 - i,
        falseAlarm: kind === 'genuine', spam: kind === 'spam' });
    const recs = [...Array.from({ length: 8 }, (_, i) => rec(i, 'spam')), rec(20, 'phishing'), rec(21, 'genuine'), rec(22, 'genuine')];
    const order = training.pickRecords(recs, { falseAlarms: true }).groups.map(g => g[0].key);
    assert.deepEqual(order.slice(0, 6), ['k20', 'k21', 'k0', 'k22', 'k1', 'k2']);
    assert.equal(order.length, 11, 'none left out');
});

test('0.6.236: within each kind, the retraining export puts first what the AI got wrong, then what it was unsure of or the rules disagreed with', () => {
    const training = require('../src/training');
    const rec = (i, kind, ai, score = 0, spamAi) => ({ key: `k${i}`, campaign: `c${i}`, messageId: `m${i}`, user: 'pat@maple-schools.example', markedBy: 'it@maple-schools.example', processedAt: 1000 - i,
        falseAlarm: kind === 'genuine', spam: kind === 'spam', score, ai: ai === null ? null : Object.assign({ probability: ai }, spamAi === undefined ? {} : { spam: spamAi }) });
    assert.deepEqual(training.lessonOf(rec(1, 'phishing', 0.1)), { rank: 3, why: 'ai-wrong' }, 'missed phishing');
    assert.equal(training.lessonOf(rec(1, 'genuine', 0.7)).why, 'ai-wrong', 'a false alarm by the AI');
    assert.equal(training.lessonOf(rec(1, 'spam', 0.05, 0, 0.1)).why, 'ai-wrong', 'spam the AI let through (phishing and spam added up)');
    assert.equal(training.lessonOf(rec(1, 'spam', 0.05, 0, 0.9)).why, '', 'spam the AI was sure of');
    assert.equal(training.lessonOf(rec(1, 'phishing', 0.6)).why, 'ai-unsure');
    assert.equal(training.lessonOf(rec(1, 'phishing', 0.95, 0)).why, 'rules-differ', 'the AI flagged it, the rules didn\'t');
    assert.equal(training.lessonOf(rec(1, 'genuine', 0.1, 5)).why, 'rules-differ', 'the rules flagged it, the AI didn\'t');
    assert.equal(training.lessonOf(rec(1, 'phishing', 0.95, 5)).why, '', 'both sure and right');
    assert.equal(training.lessonOf(rec(1, 'phishing', null)).why, '', 'no AI score');
    // Order: the kinds still take turns; within phishing the AI's miss first, then the unsure one, then the newest.
    const recs = [rec(0, 'phishing', 0.99, 5), rec(1, 'phishing', 0.6, 5), rec(2, 'phishing', 0.1, 5), rec(3, 'genuine', 0.05, 0), rec(4, 'genuine', 0.9, 0)];
    const order = training.pickRecords(recs, { falseAlarms: true }).groups.map(g => g[0].key);
    assert.deepEqual(order, ['k2', 'k4', 'k1', 'k3', 'k0']);
    assert.match(training.noteFor(recs[2], 1), /The AI got this one wrong on arrival/);
});
