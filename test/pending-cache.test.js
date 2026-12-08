'use strict';
// 0.6.152: Review's count (GET /api/pending) is worked out once and shared by every open dashboard and its refresh. (0.6.153)
// Again after a change made on the dashboard, or after 30 seconds: not on every new record. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { createApp } = require('../src/server');
const { RecordCache } = require('../src/dashboard/cache');

const ORG = 'maple-schools.example';
let n = 0;
const rec = (over) => Object.assign({ key: `pk${++n}`, user: `pat.madeup@${ORG}`, messageId: `pm${n}`, processedAt: Date.now() - 60000,
    sender: { address: `offers${n}@unlisted-${n}.example`, domain: `unlisted-${n}.example` }, subject: `Your parcel ${n}`,
    auth: { dmarc: 'fail' }, status: 'flagged', score: 7, ai: { probability: 0.9 }, action: 'would-move', state: 'inbox', campaign: `pc${n}` }, over);

test('the record cache\'s version rises when its records change, and only then', async () => {
    const store = new MemoryStore();
    let t = Date.now();
    const cache = new RecordCache(store, { refreshMs: 15000, now: () => t });
    await cache.refresh();
    const v0 = cache.version;
    await cache.refresh(true);
    assert.equal(cache.version, v0, 'read again, nothing new: the same version');
    await store.saveRecord(rec({}));
    t += 16000;
    await cache.refresh();
    assert.ok(cache.version > v0, 'a new record');
    const v1 = cache.version;
    cache.stale();
    assert.ok(cache.version > v1, 'a change made on the dashboard');
});

test('Review\'s count: shared between looks, worked out again after a dashboard change or 30 seconds', async () => {
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: ORG });
    const store = new MemoryStore();
    const service = new Service({ cfg, store, gmail: { labelId: async () => 'L', modify: async () => ({}) }, log: { error() {}, warn() {} } });
    const first = rec({});
    await store.saveRecord(first);
    const app = createApp({ cfg, store, service });
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const get = async (p) => (await fetch(base + p)).json();
    const realNow = Date.now;
    try {
        await app.warm();
        assert.equal(app.pendingRuns(), 1, 'worked out at start');
        const a = await get('/api/pending'), b = await get('/api/pending');
        assert.equal(app.pendingRuns(), 1, 'the next looks share it');
        assert.deepEqual(a, b);
        assert.equal(a.unreviewed, 1);
        // Another period is its own count.
        await get('/api/pending?days=7');
        assert.equal(app.pendingRuns(), 2);
        // A change made on the dashboard: worked out again, and the answer shows it.
        await fetch(base + '/api/mark', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify({ key: first.key, falseAlarm: true }) });
        const c = await get('/api/pending');
        assert.equal(app.pendingRuns(), 3);
        assert.equal(c.unreviewed, 0);
        // A new record, 16 s on: the same answer until 30 s have passed (a district records emails all the time).
        await store.saveRecord(rec({}));
        Date.now = () => realNow() + 16000;
        assert.equal((await get('/api/pending')).unreviewed, 0);
        assert.equal(app.pendingRuns(), 3);
        Date.now = () => realNow() + 47000;
        const d = await get('/api/pending');
        assert.equal(app.pendingRuns(), 4);
        assert.equal(d.unreviewed, 1, 'then counted');
    } finally { Date.now = realNow; await new Promise(r => srv.close(r)); }
});

test('(0.6.153) the quick counts are the items Review lists; the record cache lists the same records, newest first', async () => {
    const { itemCount, itemCounts } = require('../src/server');
    const RQ = require('../src/review-queues');
    const records = [];
    for (let i = 0; i < 400; i++) records.push(rec({ campaign: i % 7 ? `pc-shared-${i % 11}` : undefined, action: ['would-move', 'flag', 'promo', 'move'][i % 4],
        status: i % 2 ? 'caution' : 'flagged', userReported: i % 37 === 0, promotional: i % 4 === 2 ? { company: `Madeup Shop ${i % 5}` } : undefined, processedAt: Date.now() - i * 3600e3 }));
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG });
    const Q = RQ.queuesOf(records, { cfg, listed: () => null });
    assert.deepEqual(itemCount(Q), itemCounts(Q));
    assert.ok(itemCount(Q).moved > 0 && itemCount(Q).promotional > 0 && itemCount(Q).reported > 0);
    // A base kept between counts (a WeakMap) gives the same queues as a fresh one.
    const base = new WeakMap();
    RQ.queuesOf(records, { cfg, listed: () => null, base });
    assert.deepEqual(itemCount(RQ.queuesOf(records, { cfg, listed: () => null, base })), itemCount(Q));
    // The cache: sorted once per change, the same list as sorting each time.
    const store = new MemoryStore();
    for (const r of records) await store.saveRecord(r);
    let t = Date.now();
    const cache = new RecordCache(store, { now: () => t });
    const a = await cache.list(t - 10 * 86400e3), b = await cache.list(t - 10 * 86400e3);
    assert.notEqual(a, b, 'a copy for each caller');
    assert.deepEqual(a.map(r => r.key), records.filter(r => r.processedAt >= t - 10 * 86400e3).sort((x, y) => y.processedAt - x.processedAt).map(r => r.key));
    assert.equal((await cache.list(t - 10 * 86400e3, 5)).length, 5);
    await store.saveRecord(rec({ processedAt: t - 1000 }));
    t += 31000;   // (0.6.189) the copy looks for changes at most every 30 s (was 15)
    const c = await cache.list(t - 10 * 86400e3);
    assert.equal(c.length, a.length + 1, 'a new record: sorted again');
});

test('(0.6.153) the Sender lists\' test is kept while the lists stay the same, and rebuilt when one changes', async () => {
    let t = Date.now();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'monitor' });
    const svc = new Service({ cfg, store: new MemoryStore(), gmail: { labelId: async () => 'L', modify: async () => ({}) }, now: () => t, log: { error() {}, warn() {} } });
    const a = await svc.senderListTest();
    t += 16000;
    assert.equal(await svc.senderListTest(), a, 'read again, nothing changed: the same test');
    await svc.addSpamSender('offers.unlisted-9.example', `it.madeup@${ORG}`);
    const b = await svc.senderListTest();
    assert.notEqual(b, a);
    assert.equal(b(rec({ sender: { address: 'promo@offers.unlisted-9.example' }, auth: { dmarc: 'pass', headerFrom: 'offers.unlisted-9.example' } })), 'Spam senders');
});
