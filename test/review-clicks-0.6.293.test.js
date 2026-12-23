'use strict';
// 0.6.293: Link clicks reads every copy. The hourly job finds the copies however much mail came after them (it follows the
// records changed since its last run, not the newest 5,000), runs alongside the re-checks with time of its own, reads copies
// at once and doesn't look again for an open already found; Check now reads 50 copies a request and says how many it took.
// Made-up people and mail only (maple-schools.example).
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../src/config');
const { MemoryStore } = require('../src/store/memory');
const { Service } = require('../src/pipeline');

const ORG = 'maple-schools.example';
const HOUR = 3600e3;
const silent = { error() {}, warn() {}, info() {} };
const ev = (type, at, mid) => ({ id: { time: new Date(at).toISOString() }, events: [{ name: 'delivery', parameters: [
    { name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: String(type) }] } },
    { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: `<${mid}>` }] } }] }] });

function setup({ delayMs = 0 } = {}) {
    let now = Date.UTC(2026, 11, 10, 15);
    const store = new MemoryStore();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', DIRECTORY_ADMIN: `spruce-directory@${ORG}` });
    const gmail = {
        reads: [], logs: {}, inFlight: 0, most: 0,
        labelId: async (u, n) => `L_${n}`, modify: async () => ({}),
        gmailEvents: async (a, mailbox, q) => {
            gmail.reads.push({ mailbox, filters: q.filters });
            gmail.inFlight++; gmail.most = Math.max(gmail.most, gmail.inFlight);
            if (delayMs) await new Promise(r => setTimeout(r, delayMs));
            gmail.inFlight--;
            return (gmail.logs[mailbox] || []).filter(e => q.filters === `event_info.mail_event_type==${e.type}`).map(e => ev(e.type, e.at, e.mid));
        }
    };
    const svc = new Service({ cfg, store, gmail, now: () => now, log: silent });
    const rec = (user, n, extra = {}) => Object.assign({ key: `${user}|m${n}`, user, messageId: `m${n}`, rfc822MessageId: `notice${n}@payroll-desk.example`, campaign: 'c1', campaignLabel: 'Payroll notice',
        processedAt: now - HOUR, receivedAt: now - HOUR, action: 'move', state: 'moved', score: 7, sender: { address: 'desk@payroll-desk.example', domain: 'payroll-desk.example' } }, extra);
    return { store, cfg, gmail, svc, rec, clock: { get: () => now, add: (ms) => { now += ms; } } };
}

test('0.6.293: a copy waiting in Review is found however much mail came after it (not only the newest 5,000 records)', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const u = `reader.madeup@${ORG}`;
    await t.store.saveRecord(t.rec(u, 1, { processedAt: t.clock.get() - 30 * HOUR, receivedAt: t.clock.get() - 30 * HOUR }));
    // 6,000 clean emails after it: before 0.6.293 the hourly job read only the newest 5,000 records of the last 3 days
    for (let i = 0; i < 6000; i++) {
        await t.store.saveRecord({ key: `staff${i % 40}.samplefield@${ORG}|c${i}`, user: `staff${i % 40}.samplefield@${ORG}`, messageId: `c${i}`, rfc822MessageId: `c${i}@news.example`,
            processedAt: t.clock.get() - 20 * HOUR + i * 1000, action: 'none', state: 'inbox', score: 0, sender: { address: 'news@news.example', domain: 'news.example' } });
    }
    t.gmail.logs[u] = [{ type: 15, at: t.clock.get() - 29 * HOUR, mid: 'notice1@payroll-desk.example' }];
    const out = await t.svc.followReviewClicks();
    assert.deepEqual(out, { checked: 1, clicked: 1, error: null });
    assert.equal((await t.store.getRecord(`${u}|m1`)).clicks.clicked, true);
    const st = await t.store.getState('clickWatchReview');
    assert.ok(st.cursor > 0 && st.caughtUp, 'where it got to is kept');
    assert.deepEqual(Object.keys(st.items), [`${u}|m1`], 'only the copies it follows are kept');
});

test('0.6.293: each run reads only what changed since the last; an answer since ends the following; a new copy joins', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const u1 = `reader.madeup@${ORG}`, u2 = `clerk.samplefield@${ORG}`, u3 = `coach.testwood@${ORG}`;
    await t.store.saveRecord(t.rec(u1, 1));
    await t.store.saveRecord(t.rec(u2, 2));
    await t.svc.followReviewClicks();
    const since = [];
    const list = t.store.listRecordsChangedSince.bind(t.store);
    t.store.listRecordsChangedSince = async (ms, limit, after) => { since.push(ms); return list(ms, limit, after); };
    const cursor = (await t.store.getState('clickWatchReview')).cursor;
    await t.store.updateRecord(`${u2}|m2`, { markedBy: `it@${ORG}`, falseAlarm: true, state: 'released' });   // answered: safe
    await t.store.saveRecord(t.rec(u3, 3));
    t.clock.add(3 * HOUR);
    t.gmail.reads.length = 0;
    const out = await t.svc.followReviewClicks();
    assert.ok(since.length && since.every(ms => ms >= cursor - 2 * 60e3), 'from the last run\'s cursor (less two minutes)');
    assert.equal(out.checked, 2);
    assert.deepEqual([...new Set(t.gmail.reads.map(r => r.mailbox))].sort(), [u1, u3].sort(), 'not the copy answered safe');
    assert.deepEqual(Object.keys((await t.store.getState('clickWatchReview')).items).sort(), [`${u1}|m1`, `${u3}|m3`].sort());
});

test('0.6.293: a copy\'s reads go at once, copies are read side by side, and an open already found isn\'t looked for again', async () => {
    const t = setup({ delayMs: 20 });
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const users = Array.from({ length: 8 }, (_, i) => `staff${i}.madeup@${ORG}`);
    for (const [i, u] of users.entries()) await t.store.saveRecord(t.rec(u, i));
    t.gmail.logs[users[0]] = [{ type: 7, at: t.clock.get() - 50 * 60e3, mid: 'notice0@payroll-desk.example' }];
    const t0 = Date.now();
    const out = await t.svc.followReviewClicks();
    assert.equal(out.checked, 8);
    assert.ok(t.gmail.most >= 6, `reads at once: ${t.gmail.most}`);
    assert.ok(Date.now() - t0 < 8 * 3 * 20, 'faster than one read after another');
    const r0 = await t.store.getRecord(`${users[0]}|m0`);
    assert.equal(r0.clicks.opened, true);
    // 3 hours later: the open is known, so only the click types are read for it; its time stays
    t.clock.add(3 * HOUR); t.gmail.reads.length = 0;
    await t.svc.followReviewClicks();
    assert.deepEqual(t.gmail.reads.filter(r => r.mailbox === users[0]).map(r => r.filters).sort(), ['event_info.mail_event_type==15', 'event_info.mail_event_type==16']);
    assert.equal(t.gmail.reads.filter(r => r.mailbox === users[1]).length, 3, 'not opened yet: all three');
    const again = await t.store.getRecord(`${users[0]}|m0`);
    assert.equal(again.clicks.opened, true); assert.equal(again.clicks.openedAt, r0.clicks.openedAt); assert.equal(again.clicks.checks, 2);
});

test('0.6.293: re-checked mail is followed the same way (found behind newer mail), and a click is still an alert', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const u = `reader.madeup@${ORG}`;
    await t.store.saveRecord(t.rec(u, 1, { processedAt: t.clock.get() - 40 * HOUR, receivedAt: t.clock.get() - 40 * HOUR, action: 'none', state: 'inbox', recheck: { at: t.clock.get() - 2 * HOUR, outcome: 'moved' } }));
    for (let i = 0; i < 5200; i++) await t.store.saveRecord({ key: `x${i}`, user: `staff.samplefield@${ORG}`, messageId: `c${i}`, processedAt: t.clock.get() - 10 * HOUR + i, action: 'none', state: 'inbox', score: 0, sender: { address: 'n@news.example' } });
    t.gmail.logs[u] = [{ type: 15, at: t.clock.get() - 90 * 60e3, mid: 'notice1@payroll-desk.example' }];
    const out = await t.svc.followClicks();
    assert.deepEqual(out, { checked: 1, clicked: 1, error: null });
    assert.equal((await t.store.getRecord(`${u}|m1`)).recheck.clicks.clicked, true);
    assert.equal((await t.store.getRecord(`${u}|m1`)).recheck.outcome, 'moved', 'the re-check kept');
    assert.ok((await t.store.listEvents(0)).some(e => e.kind === 'recheck-click'));
});

test('0.6.293: Check now reads 50 copies a request and says how many it took; the dashboard sends the rest', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const keys = [];
    for (let i = 0; i < 120; i++) { const r = t.rec(`staff${i}.madeup@${ORG}`, i); await t.store.saveRecord(r); keys.push(r.key); }
    t.gmail.logs[`staff70.madeup@${ORG}`] = [{ type: 15, at: t.clock.get() - 30 * 60e3, mid: 'notice70@payroll-desk.example' }];
    let rest = keys.slice(), requests = 0;
    const copies = [];
    while (rest.length) {
        const o = await t.svc.reviewClicks(rest, `it@${ORG}`);
        requests++; copies.push(...o.copies);
        assert.equal(o.read, Math.min(50, rest.length)); assert.equal(o.more, rest.length - o.read);
        rest = rest.slice(o.read);
    }
    assert.equal(requests, 3); assert.equal(copies.length, 120);
    assert.deepEqual(copies.map(c => c.key), keys, 'in the order asked');
    assert.deepEqual(copies.filter(c => c.clicked).map(c => c.user), [`staff70.madeup@${ORG}`]);
});

test('0.6.293: the hourly job reads Review\'s logs alongside the re-checks, not after them with what is left', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    await t.store.saveRecord(t.rec(`reader.madeup@${ORG}`, 1));
    let started;
    const reviewStarted = new Promise(r => { started = r; });
    const follow = t.svc.followReviewClicks.bind(t.svc);
    let budget = null;
    t.svc.followReviewClicks = (o) => { budget = o.budgetMs; started(); return follow(o); };
    // re-checks that take their whole time: they end only once Review's logs are being read
    let rechecked = false;
    t.svc.runRechecks = async () => { rechecked = true; await Promise.race([reviewStarted, new Promise((_, no) => setTimeout(() => no(new Error('Review\'s logs waited for the re-checks')), 3000))]); return { checked: 0 }; };
    const out = await t.svc.syncFeeds({ force: true });
    assert.ok(rechecked, 'the re-checks ran'); assert.ok(budget >= 30 * 1000, `time of its own: ${budget}`);
    assert.deepEqual(out.reviewClicks, { checked: 1, clicked: 0, error: null });
    assert.equal(out.rechecked && out.rechecked.error, undefined);
});
