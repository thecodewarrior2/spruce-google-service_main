'use strict';
// 0.6.152: Review's count (GET /api/pending) is worked out once and shared by every open dashboard and its refresh; again
// when the records change, after a change made on the dashboard, or after 30 seconds. Every address here is made up.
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

test('Review\'s count: shared between looks, worked out again after a new record, a dashboard change or 30 seconds', async () => {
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
        // A new record (seen at the cache's next read, 15 s on): worked out again.
        await store.saveRecord(rec({}));
        Date.now = () => realNow() + 16000;
        const d = await get('/api/pending');
        assert.equal(app.pendingRuns(), 4);
        assert.equal(d.unreviewed, 1);
        // Nothing new, but 30 seconds on (a setting or a sender list changed elsewhere): worked out again.
        await get('/api/pending');
        assert.equal(app.pendingRuns(), 4);
        Date.now = () => realNow() + 47000;
        await get('/api/pending');
        assert.equal(app.pendingRuns(), 5);
    } finally { Date.now = realNow; await new Promise(r => srv.close(r)); }
});
