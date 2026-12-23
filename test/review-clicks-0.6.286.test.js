'use strict';
// 0.6.286: Review shows who opened an email waiting there and clicked a link in it (Gmail's logs, Settings → Link clicks).
// Made-up people and mail only (maple-schools.example).
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { loadConfig } = require('../src/config');
const { MemoryStore } = require('../src/store/memory');
const { Service } = require('../src/pipeline');
const { createApp, MODERATOR_ROUTES } = require('../src/server');
const A = require('../src/dashboard/aggregate');

const ORG = 'maple-schools.example';
const HOUR = 3600e3;
const H = { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' };
const silent = { error() {}, warn() {}, info() {} };

// A Gmail log event naming an email (as the Reports API gives it).
const ev = (type, at, mid) => ({ id: { time: new Date(at).toISOString() }, events: [{ name: 'delivery', parameters: [
    { name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: String(type) }] } },
    { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: `<${mid}>` }] } }] }] });

function setup({ clicksOn = true, admin = `it@${ORG}`, env = {} } = {}) {
    let now = Date.UTC(2026, 11, 10, 15);
    const store = new MemoryStore();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', ...(admin ? { DIRECTORY_ADMIN: admin } : {}), ...env });
    const gmail = {
        reads: [], logs: {},   // mailbox → [{ type, at, mid }]
        labelId: async (u, n) => `L_${n}`, modify: async () => ({}),
        gmailEvents: async (a, mailbox, q) => { gmail.reads.push(mailbox); return (gmail.logs[mailbox] || []).filter(e => q.filters === `event_info.mail_event_type==${e.type}`).map(e => ev(e.type, e.at, e.mid)); }
    };
    const svc = new Service({ cfg, store, gmail, now: () => now, log: silent });
    const rec = (user, n, extra = {}) => Object.assign({ key: `${user}|m${n}`, user, messageId: `m${n}`, rfc822MessageId: `lure${n}@billing-desk.example`, campaign: 'c1', campaignLabel: 'Invoice overdue',
        processedAt: now - HOUR, receivedAt: now - HOUR, action: 'move', state: 'moved', score: 7, sender: { address: 'desk@billing-desk.example', domain: 'billing-desk.example' } }, extra);
    return { store, cfg, gmail, svc, rec, clock: { get: () => now, add: (ms) => { now += ms; } }, clicksOn };
}

test('0.6.286: the hourly job reads Gmail\'s logs for the emails waiting in Review (Moved, Suspicious, Reported), keeps what it found, and stops after a click or 4 checks', async () => {
    const t = setup();
    const u1 = `reader.madeup@${ORG}`, u2 = `clerk.samplefield@${ORG}`, u3 = `coach.testwood@${ORG}`, u4 = `nurse.madeup@${ORG}`;
    await t.store.saveRecord(t.rec(u1, 1));
    await t.store.saveRecord(t.rec(u2, 2, { action: 'flag', state: 'inbox' }));                         // Suspicious
    await t.store.saveRecord(t.rec(u3, 3, { markedBy: `it@${ORG}`, mark: 'phishing' }));               // answered: not waiting
    await t.store.saveRecord(t.rec(u4, 4, { userReported: { at: t.clock.get() } }));                 // Reported
    await t.store.saveRecord(t.rec(`old.madeup@${ORG}`, 5, { processedAt: t.clock.get() - 5 * 24 * HOUR, receivedAt: t.clock.get() - 5 * 24 * HOUR }));   // older than 3 days
    await t.store.saveRecord(t.rec(`nolog.madeup@${ORG}`, 6, { rfc822MessageId: null }));          // nothing to look for
    // off: nothing read
    assert.equal(await t.svc.followReviewClicks(), null);
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const opened = t.clock.get() - 50 * 60e3, clicked = t.clock.get() - 45 * 60e3;
    t.gmail.logs[u1] = [{ type: 7, at: opened, mid: 'lure1@billing-desk.example' }, { type: 15, at: clicked, mid: 'lure1@billing-desk.example' }];
    t.gmail.logs[u2] = [{ type: 7, at: opened, mid: 'lure2@billing-desk.example' }, { type: 15, at: clicked, mid: 'another@billing-desk.example' }];
    const out = await t.svc.followReviewClicks();
    assert.deepEqual(out, { checked: 3, clicked: 1, error: null });
    assert.deepEqual([...new Set(t.gmail.reads)].sort(), [u1, u2, u4].sort(), 'only the waiting copies of the last days');
    const r1 = await t.store.getRecord(`${u1}|m1`), r2 = await t.store.getRecord(`${u2}|m2`);
    assert.equal(r1.clicks.clicked, true); assert.equal(r1.clicks.clickedAt, clicked); assert.equal(r1.clicks.openedAt, opened); assert.equal(r1.clicks.checks, 1);
    assert.equal(r2.clicks.clicked, false, 'a click on another email is not this one\'s'); assert.equal(r2.clicks.opened, true);
    assert.equal((await t.store.getRecord(`${u3}|m3`)).clicks, undefined);
    // Within 3 hours: nothing read again. After: only the copies without a click, counted, up to 4 checks.
    t.gmail.reads.length = 0;
    await t.svc.followReviewClicks();
    assert.equal(t.gmail.reads.length, 0);
    for (let i = 2; i <= 5; i++) { t.clock.add(3 * HOUR); await t.svc.followReviewClicks(); }
    assert.equal((await t.store.getRecord(`${u2}|m2`)).clicks.checks, 4, 'four checks at most');
    assert.ok(!t.gmail.reads.includes(u1), 'a click found is not looked for again');
    assert.equal((await t.store.getRecord(`${u2}|m2`)).clicks.opened, true, 'what was found stays found');
});

test('0.6.286: logs that can\'t be read are a daily alert, and stop the run', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    await t.store.saveRecord(t.rec(`reader.madeup@${ORG}`, 1));
    t.gmail.gmailEvents = async () => { throw new (require('../src/gmail/client').GoogleApiError)(401, 'Access denied. You are not authorized to read activity records.', 'GET /x'); };
    const out = await t.svc.followReviewClicks();
    assert.equal(out.checked, 0); assert.match(out.error, /activity reports/);
    assert.ok((await t.store.listEvents(0)).some(e => e.kind === 'click-logs' && /emails in Review/.test(e.text)));
});

test('0.6.286: Review\'s groups say who clicked (earliest first), how many opened, and how many copies were checked; the slim records keep it', async () => {
    const t = setup();
    const at = t.clock.get();
    const recs = [
        t.rec(`a.madeup@${ORG}`, 1, { clicks: { checkedAt: at, checks: 1, opened: true, openedAt: at - 9e5, clicked: true, clickedAt: at - 6e5 } }),
        t.rec(`b.samplefield@${ORG}`, 2, { clicks: { checkedAt: at - 1e5, checks: 1, opened: true, openedAt: at - 9e5, clicked: true, clickedAt: at - 8e5 } }),
        t.rec(`c.testwood@${ORG}`, 3, { clicks: { checkedAt: at - 2e5, checks: 1, opened: true, openedAt: at - 9e5, clicked: false, clickedAt: null } }),
        t.rec(`d.madeup@${ORG}`, 4)
    ];
    const [g] = A.reviewGroups(recs);
    assert.deepEqual(g.clicked.map(c => c.user), [`b.samplefield@${ORG}`, `a.madeup@${ORG}`]);
    assert.equal(g.opened, 3); assert.equal(g.clicksChecked, 3); assert.equal(g.clicksAt, at);
    const [none] = A.reviewGroups([t.rec(`d.madeup@${ORG}`, 4)]);
    assert.deepEqual([none.clicked, none.opened, none.clicksChecked, none.clicksAt], [[], 0, 0, null]);
    // the dashboard's slim copy keeps the clicks (what Review reads)
    const slim = require('../src/dashboard/cache').slimmer()(recs[0]);
    assert.deepEqual(Object.assign({}, slim.clicks), { checkedAt: at, clicked: true, clickedAt: at - 6e5, opened: true, openedAt: at - 9e5 });
    assert.equal(require('../src/dashboard/cache').slimmer()(recs[3]).clicks, undefined);
});

test('0.6.286: POST /api/review-clicks reads every copy\'s log now (admins only); off, it says how to turn it on', async () => {
    assert.ok(!MODERATOR_ROUTES.has('POST /api/review-clicks'), 'it reads people\'s own mail logs: admins only');
    assert.equal(require('../src/server').moderatorMay('POST /api/review-clicks'), false);
    const t = setup({ env: { DEMO: '1' } });   // (demo mode: the dashboard's admin without Identity-Aware Proxy)
    const u1 = `reader.madeup@${ORG}`, u2 = `clerk.samplefield@${ORG}`;
    await t.store.saveRecord(t.rec(u1, 1));
    await t.store.saveRecord(t.rec(u2, 2));
    t.gmail.logs[u2] = [{ type: 16, at: t.clock.get() - 6e5, mid: 'lure2@billing-desk.example' }];
    const srv = http.createServer(createApp({ cfg: t.cfg, store: t.store, service: t.svc }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const post = (body) => fetch(`${base}/api/review-clicks`, { method: 'POST', headers: H, body: JSON.stringify(body) });
    try {
        const off = await post({ keys: [`${u1}|m1`] });
        assert.equal(off.status, 400); assert.match((await off.json()).error, /Link clicks is off/);
        assert.equal((await (await fetch(`${base}/api/review?queue=moved`)).json()).clicksOn, false);
        await t.svc.setClickLogs(true, `it@${ORG}`);
        assert.equal((await (await fetch(`${base}/api/review?queue=moved`)).json()).clicksOn, true);
        assert.equal((await post({ keys: [] })).status, 400);
        const res = await post({ keys: [`${u1}|m1`, `${u2}|m2`, 'nobody|m9'] });
        assert.equal(res.status, 200);
        const o = await res.json();
        // (0.6.293) more: the keys left after this request (all three were taken; before, it counted the one with nothing to read)
        assert.equal(o.more, 0); assert.equal(o.read, 3);
        assert.deepEqual(o.copies.map(c => [c.user, c.clicked]), [[u1, false], [u2, true]]);
        assert.equal((await t.store.getRecord(`${u2}|m2`)).clicks.clicked, true);
        assert.ok((await t.store.listEvents(0)).some(e => e.kind === 'check' && /1 of 2 copies with a link clicked/.test(e.text)));
        // Review shows it at once
        const g = (await (await fetch(`${base}/api/review?queue=moved`)).json()).groups[0];
        assert.deepEqual(g.clicked.map(c => c.user), [u2]);
        assert.equal(g.clicksChecked, 2);
    } finally { srv.close(); }
});

test('0.6.286: Check now needs DIRECTORY_ADMIN', async () => {
    const t = setup({ admin: null });
    await t.store.setState('clickLogs', { on: true });
    const out = await t.svc.reviewClicks([`x@${ORG}|m1`], `it@${ORG}`);
    assert.match(out.error, /DIRECTORY_ADMIN/);
});
