'use strict';
// 0.6.164: the answers log (src/answers-log.js) behind Health → Proposed weights: a compact entry per admin answer, kept
// ANSWERS_LOG_DAYS (90 by default), with no text, address or domain. Every sender, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const AL = require('../src/answers-log');
const W = require('../src/dashboard/weights');
const { loadConfig, configProblems } = require('../src/config');
const { Service, policyValue } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');

const ORG = 'maple-schools.example';
const [PAT, SAM] = ['pat.fakewell', 'sam.testwood'].map(u => `${u}@${ORG}`);
const ADMIN = `it.madeup@${ORG}`;
const DAY = 24 * 60 * 60 * 1000;
let n = 0;
// A brand's name from another domain: recorded as would-move (monitor mode).
const raw = (to, subject = 'Your rewards statement') => Buffer.from([
    `From: "PayPal Rewards" <rewards@mail.points-club.example>`, `To: ${to}`, `Subject: ${subject}`, `Message-ID: <al${++n}@mail.points-club.example>`,
    'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=mail.points-club.example', 'Content-Type: text/plain', '', 'Your points statement is ready.'].join('\r\n'));
function make(env = {}, { now = () => Date.now() } = {}) {
    const gmail = { labelId: async (u, nm) => `L_${nm}`, labels: async () => ['INBOX'], modify: async () => ({}) };
    const store = new MemoryStore();
    const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: [PAT, SAM].join(','), MODE: 'monitor' }, env)), store, gmail, now, log: { error() {}, warn() {} } });
    return { svc, store };
}
const judge = async (svc, user, subject) => svc.judge(user, { id: `m${n + 1}-${user}`, threadId: `t${n + 1}`, internalDate: Date.now() }, await readMessage(raw(user, subject)));
const entryFor = async (store, key) => (await store.listAnswers(0)).find(e => e.id === AL.idOf(key)) || null;

// A made-up answered record, as the store holds it. signs: [[kind, points], …].
function rec(i, answer, signs, { ai = 0.5, campaign = null, at = Date.now(), extra = {} } = {}) {
    const signals = signs.map(([kind, weight]) => ({ kind, weight, text: `Made-up sign ${kind}.` }));
    const score = signals.reduce((a, s) => a + s.weight, 0);
    return Object.assign({ key: `staff${i}@${ORG}|m${i}`, user: `staff${i}@${ORG}`, processedAt: at, updatedAt: at, campaign: campaign || `c${i}`,
        sender: { name: 'Notices Madeup', address: `notices@northfield-supply.example`, domain: 'northfield-supply.example' }, subject: 'Made-up subject', campaignLabel: 'notices@northfield-supply.example · Made-up subject',
        status: score >= 5 ? 'flagged' : score >= 3 ? 'caution' : 'clean', score, signals, ai: { probability: ai, model: 'phish-tiny', reasons: ['Made-up quote'] },
        auth: { dmarc: 'pass', headerFrom: 'northfield-supply.example' }, action: 'flag', markedBy: ADMIN, falseAlarm: answer === 'safe', spam: answer === 'spam',
        ver: { app: '0.6.163', checks: 109, model: 'phish-tiny 0.31.0' } }, extra);
}
// A log entry made up directly (as the demo's older answers).
const entry = (i, a, signs, { at, ai = 0.5, kd = 'unconfirmed', c = null } = {}) => ({ id: AL.idOf(`old${i}`), a, at, s: signs.map(([k, w]) => ({ k, w })), sc: signs.reduce((x, [, w]) => x + w, 0),
    st: 'clean', ai, kd, c: c || AL.campaignHashOf({ campaign: `old-c${i}` }), v: null });

test('an entry keeps only what the proposal reads: no subject, address, domain, name, link, sign words or AI quote', () => {
    const r = rec(1, 'phishing', [['high-risk-request', 1], ['young-sender-domain', 2], ['route-unrelated-server', 0], ['plain-word', 0]]);
    const out = Object.assign({}, r, { sender: { domain: r.sender.domain }, ai: { probability: 0.8123456, model: 'phish-tiny' }, signals: r.signals.map(s => ({ kind: s.kind, weight: s.weight })) });
    for (const k of ['subject', 'links', 'campaignLabel', 'why', 'attachments', 'attachmentFindings', 'body', 'text', 'user', 'messageId', 'threadId', 'rfc822MessageId']) Object.defineProperty(out, k, { get() { throw new Error(`read ${k}`); }, enumerable: false });
    for (const k of ['name', 'address']) Object.defineProperty(out.sender, k, { get() { throw new Error(`read sender.${k}`); } });
    Object.defineProperty(out.ai, 'reasons', { get() { throw new Error('read ai.reasons'); } });
    for (const s of out.signals) Object.defineProperty(s, 'text', { get() { throw new Error('read a sign\'s words'); } });
    const e = AL.entryOf(out, { isPersonal: () => false });
    assert.deepEqual(Object.keys(e).sort(), ['a', 'ai', 'at', 'c', 'kd', 's', 'sc', 'st', 'v']);
    assert.equal(e.a, 'phishing');
    assert.deepEqual(e.s, [{ k: 'high-risk-request', w: 1 }, { k: 'young-sender-domain', w: 2 }, { k: 'route-unrelated-server', w: 0 }], 'the signs that count and the measured ones, as kind and points');
    assert.equal(e.sc, 3); assert.equal(e.st, 'caution'); assert.equal(e.ai, 0.8123); assert.equal(e.kd, 'company');
    assert.deepEqual(e.v, { app: '0.6.163', checks: 109, model: 'phish-tiny 0.31.0' });
    assert.match(e.c, /^[0-9a-f]{32}$/);
    const json = JSON.stringify(e);
    for (const bad of ['northfield', ORG, '@', 'Made-up', 'Madeup', 'c1', 'staff1', 'm1']) assert.ok(!json.includes(bad), `no ${bad} in ${json}`);
    // What isn't an admin's answer has no entry.
    assert.equal(AL.entryOf(Object.assign({}, r, { markedBy: null })), null, 'not answered');
    assert.equal(AL.entryOf(Object.assign({}, r, { unclear: true, falseAlarm: null })), null, 'Not sure');
    assert.equal(AL.entryOf(Object.assign({}, r, { autoAnswered: { kind: 'near', at: 1 } })), null, 'answered by itself');
    assert.equal(AL.entryOf(Object.assign({}, r, { action: 'promo' })), null, 'promotional');
    assert.equal(AL.entryOf(Object.assign({}, r, { falseAlarm: true })).a, 'safe');
    assert.equal(AL.entryOf(Object.assign({}, r, { spam: true })).a, 'spam');
});

test('the store keeps the entry in step: an answer adds it, a change updates it, Not sure and Undo remove it', async () => {
    const { svc, store } = make();
    const r = await judge(svc, PAT);
    assert.equal(r.action, 'would-move');
    assert.equal(await entryFor(store, r.key), null, 'judged, not answered: nothing');
    await svc.mark(r.key, false, ADMIN);
    const first = await entryFor(store, r.key);
    assert.equal(first.a, 'phishing');
    assert.ok(first.s.length && first.s.every(s => typeof s.k === 'string' && typeof s.w === 'number'));
    assert.ok(!JSON.stringify(first).includes('points-club'), 'no domain');
    // Changed to Spam, then Mark safe: the same entry, its answer changed.
    await svc.mark(r.key, false, ADMIN, { spam: true });
    assert.equal((await entryFor(store, r.key)).a, 'spam');
    await svc.mark(r.key, true, ADMIN);
    assert.equal((await entryFor(store, r.key)).a, 'safe');
    assert.equal((await store.listAnswers(0)).length, 1, 'one entry per answered email');
    // Undo puts the answer before back (Spam), and its entry with it.
    await svc.undoAnswer(r.key, ADMIN);
    assert.equal((await entryFor(store, r.key)).a, 'spam');
    // Not sure: no entry.
    await svc.setAside(r.key, ADMIN);
    assert.equal(await entryFor(store, r.key), null);
    // Undo of Not sure: the answer, and its entry, are back.
    await svc.undoAnswer(r.key, ADMIN);
    assert.equal((await entryFor(store, r.key)).a, 'spam');
    // Undone to no answer at all: gone.
    const r2 = await judge(svc, SAM, 'Your rewards statement, again');
    await svc.mark(r2.key, false, ADMIN);
    assert.ok(await entryFor(store, r2.key));
    await svc.undoAnswer(r2.key, ADMIN);
    assert.equal(await entryFor(store, r2.key), null);
});

test('pruning: entries older than ANSWERS_LOG_DAYS go with the hourly cleanup, the rest stay', async () => {
    let clock = Date.now();
    const { svc, store } = make({ ANSWERS_LOG_DAYS: '40' }, { now: () => clock });
    for (const [i, age] of [[1, 10], [2, 39], [3, 41], [4, 200]].entries()) await store.putAnswer(`e${i}`, { a: 'phishing', at: clock - age[1] * DAY, s: [], sc: 0, st: 'clean', ai: null, kd: 'company', c: 'x', v: null });
    await svc.purge();
    assert.deepEqual((await store.listAnswers(0)).map(e => e.id).sort(), ['e0', 'e1']);
    // Records are pruned by RETENTION_DAYS, the log by its own window: a 36-day-old entry outlives the records' 35 days.
    clock += 30 * DAY;
    await svc.purge();
    assert.deepEqual((await store.listAnswers(0)).map(e => e.id), ['e0'], '40 days after the answer: gone');
});

test('the setting: 90 days by default, 35 to 365, on Settings → Policy and in the environment', async () => {
    assert.equal(loadConfig({}).answersLogDays, 90);
    assert.equal(loadConfig({ ANSWERS_LOG_DAYS: '180' }).answersLogDays, 180);
    assert.ok(configProblems(loadConfig({ ANSWERS_LOG_DAYS: '20' })).some(p => /ANSWERS_LOG_DAYS/.test(p)));
    assert.ok(configProblems(loadConfig({ ANSWERS_LOG_DAYS: '400' })).some(p => /ANSWERS_LOG_DAYS/.test(p)));
    assert.ok(!configProblems(loadConfig({ ANSWERS_LOG_DAYS: '35' })).some(p => /ANSWERS_LOG_DAYS/.test(p)));
    for (const bad of [34, 366, 90.5, 'ninety', '']) assert.throws(() => policyValue('answersLogDays', bad), /from 35 to 365/);
    assert.equal(policyValue('answersLogDays', '35'), 35);
    assert.equal(policyValue('answersLogDays', 365), 365);
    const { svc, store } = make();
    assert.ok(svc.policyKeys().includes('answersLogDays'), 'a policy setting (in Settings → Backup\'s Policy section too)');
    await assert.rejects(svc.setPolicy('answersLogDays', 30, ADMIN), /from 35 to 365/);
    const out = await svc.setPolicy('answersLogDays', 120, ADMIN);
    assert.equal(out.value, 120);
    assert.equal(svc.cfg.answersLogDays, 120);
    const ev = (await store.listEvents(0)).find(e => /how long answers are kept for Proposed weights/.test(e.text));
    assert.ok(ev && /from 90 days to 120 days/.test(ev.text), ev && ev.text);
});

test('the proposal reads the log beyond the records\' 35 days, one entry per answered email, one per campaign', () => {
    const now = Date.now();
    // Records of the last 35 days: too few for a proposal by themselves (20 Phishing, 20 Safe).
    const records = [];
    for (let i = 0; i < 40; i++) records.push(rec(i, i < 20 ? 'phishing' : 'safe', i < 20 ? [['only-phish', 2]] : [], { at: now - (i % 30) * DAY }));
    assert.equal(W.proposal(records, { now, boot: 5 }).enough, false);
    // The log: the same 40 (the cache's records win: not counted twice) and 40 older answers, 40 to 85 days ago.
    const log = records.map(r => Object.assign({ id: AL.idOf(r.key) }, AL.entryOf(r, { isPersonal: () => false })));
    for (let i = 0; i < 40; i++) log.push(entry(i, i < 20 ? 'phishing' : 'safe', i < 20 ? [['only-phish', 2]] : [], { at: now - (40 + i) * DAY, ai: i < 20 ? 0.8 : 0.2 }));
    // Two more copies of an old campaign answered Phishing (counted once) and one older than the window (left out).
    const camp = AL.campaignHashOf({ campaign: 'old-campaign' });
    log.push(entry(100, 'phishing', [['only-phish', 2]], { at: now - 50 * DAY, c: camp }), entry(101, 'phishing', [['only-phish', 2]], { at: now - 51 * DAY, c: camp }));
    log.push(entry(102, 'phishing', [['only-phish', 2]], { at: now - 95 * DAY }));
    // And an old entry from a campaign whose other copy is still in the records, with the same answer: once.
    log.push(entry(103, 'phishing', [['only-phish', 2]], { at: now - 60 * DAY, c: AL.campaignHashOf(records[0]) }));
    const p = W.proposal(records, { now, days: 90, recordDays: 35, log, boot: 5 });
    assert.equal(p.enough, true, p.why);
    assert.equal(p.phishing, 20 + 20 + 1);
    assert.equal(p.safe, 20 + 20);
    assert.equal(p.answers, 81);
    assert.equal(p.fromLog, 41, 'the older answers only');
    assert.equal(p.days, 90); assert.equal(p.recordDays, 35);
    assert.ok(p.oldestFromLog <= now - 59 * DAY && p.oldestFromLog >= now - 90 * DAY);
    assert.equal(p.left.copies, 2, 'a second copy of a campaign, and a copy whose campaign is in the records');
    const only = p.signs.find(s => s.key === 'only-phish');
    assert.deepEqual([only.n, only.phishing, only.safe], [41, 41, 0], 'the sign counted on the records\' and the log\'s answers alike');
    // A record undone since (no longer answered) with its entry still there: the record wins, its entry isn't counted.
    const undone = records.map((r, i) => (i === 0 ? Object.assign({}, r, { markedBy: null, falseAlarm: null }) : r));
    // (Its campaign's older copy in the log, answered Phishing, now counts in its place: 41 still.)
    const pu = W.proposal(undone, { now, days: 90, log, boot: 5 });
    assert.equal(pu.phishing, 41); assert.equal(pu.left.copies, 1); assert.equal(pu.fromLog, 42);
    // The log's spam answers are counted, not fitted.
    assert.equal(W.proposal([], { now, days: 90, log: [entry(200, 'spam', [], { at: now - 70 * DAY })], boot: 0 }).left.spam, 1);
});

test('the seeding: records answered before 0.6.164 that are still kept get their entry, once, page by page; a newer entry stays', async () => {
    const now = Date.now();
    const { svc, store } = make({}, { now: () => now });
    // Records as an older version left them (straight into the store, no log): 5 answered, 1 not, 1 answered by itself.
    for (let i = 0; i < 5; i++) store.records.set(`staff${i}@${ORG}|m${i}`, rec(i, i % 2 ? 'safe' : 'phishing', [['young-sender-domain', 2]], { at: now - (i + 1) * DAY, extra: { undo: { at: now - i * DAY } } }));
    store.records.set(`staff8@${ORG}|m8`, rec(8, 'phishing', [], { at: now - DAY, extra: { markedBy: null, falseAlarm: null } }));
    store.records.set(`staff9@${ORG}|m9`, rec(9, 'phishing', [], { at: now - DAY, extra: { autoAnswered: { kind: 'remembered', at: now } } }));
    // One answered again since 0.6.164 (its entry newer): left as it is.
    await store.putAnswer(AL.idOf(`staff0@${ORG}|m0`), { a: 'safe', at: now, s: [], sc: 0, st: 'clean', ai: null, kd: 'company', c: 'x', v: null });
    const first = await svc.seedAnswersLog({ page: 2 });
    assert.deepEqual(first, { added: 4, done: true });
    const all = await store.listAnswers(0);
    assert.equal(all.length, 5);
    assert.equal(all.find(e => e.id === AL.idOf(`staff0@${ORG}|m0`)).a, 'safe', 'the newer entry stays');
    assert.equal(all.find(e => e.id === AL.idOf(`staff1@${ORG}|m1`)).at, now - DAY, 'the answer\'s own date');
    assert.equal((await store.getState('answersLogSeeded')).done, true);
    assert.equal(await svc.seedAnswersLog(), null, 'once');
    // Out of time: where it stopped is kept, and the next hour goes on.
    const t = make({}, { now: () => now });
    for (let i = 0; i < 6; i++) t.store.records.set(`staff${i}@${ORG}|m${i}`, rec(i, 'phishing', [], { at: now - (i + 1) * DAY }));
    const part = await t.svc.seedAnswersLog({ page: 2, budgetMs: -1 });
    assert.deepEqual(part, { added: 0, done: false });
    assert.deepEqual(await t.svc.seedAnswersLog({ page: 2 }), { added: 6, done: true });
});

test('the hourly job seeds the log and prunes it; the backup leaves the log out', async () => {
    const now = Date.now();
    const { svc, store } = make({}, { now: () => now });
    store.records.set(`staff1@${ORG}|m1`, rec(1, 'phishing', [], { at: now - DAY }));
    await store.putAnswer('stale', { a: 'safe', at: now - 120 * DAY, s: [], sc: 0, st: 'clean', ai: null, kd: 'company', c: 'x', v: null });
    const out = await svc.syncFeeds();
    assert.deepEqual(out.answersLogSeeded, { added: 1, done: true });
    assert.deepEqual((await store.listAnswers(0)).map(e => e.id), [AL.idOf(`staff1@${ORG}|m1`)]);
    const B = require('../src/settings-backup');
    const exported = await B.exportSettings({ service: svc, store, cfg: svc.cfg, by: ADMIN });
    const file = JSON.stringify(exported);
    assert.equal(exported.sections.policy.answersLogDays, 90, 'the setting is in it');
    assert.ok(!/"answers"|"a":"phishing"/.test(file), 'no log entries in a backup');
});
