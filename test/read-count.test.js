'use strict';
// (0.6.194) Health → Resources → Firestore reads (src/read-count.js): reads counted as billed, by request and store method.
const test = require('node:test');
const assert = require('node:assert');
const rc = require('../src/read-count');
const { MemoryStore } = require('../src/store/memory');

test('counted as Firestore bills: a document is one, a query its documents (one when empty), a count one per 1,000', () => {
    rc.take();
    rc.setRole('worker');
    rc.inRequest('POST /pubsub/push', () => {
        rc.counted({ exists: true, data: () => ({}) });
        rc.counted({ size: 0, docs: [] });
        rc.counted({ size: 40, docs: new Array(40) });
        rc.counted({ data: () => ({ count: 2500 }) });
        rc.counted({ data: () => ({ count: 0 }) });
        rc.counted([{}, {}, {}]);
    });
    const got = rc.take().get('worker|POST /pubsub/push|(other)');
    assert.deepEqual(got, { docs: 1 + 1 + 40 + 3 + 1 + 3, calls: 6 });
    rc.counted(null);
    assert.ok(rc.take().has('worker|(no request: start-up or a timer)|(other)'), 'outside a request');
    rc.setRole('all');
});

test('a store method is its own source; the outer method counts; work started by a request counts for it', async () => {
    rc.take();
    class S { async getUser() { rc.counted({ exists: true, data: () => ({}) }); return this.inner(); } async inner() { rc.counted({ size: 2, docs: [1, 2] }); } }
    const s = rc.wrapStore(new S());
    await rc.inRequest('GET /api/overview', async () => { await s.getUser(); setTimeout(() => s.inner(), 0); await new Promise(r => setTimeout(r, 5)); });
    const m = rc.take();
    assert.deepEqual(m.get('all|GET /api/overview|getUser'), { docs: 3, calls: 2 });
    assert.deepEqual(m.get('all|GET /api/overview|inner'), { docs: 2, calls: 1 });
});

test('flushed into the day\'s totals (added, not replaced), and the page\'s view: today, the week, the largest first', async () => {
    rc.take();
    const store = new MemoryStore();
    const now = Date.UTC(2026, 11, 9, 12);
    rc.inRequest('GET /api/resources', () => { rc.counted({ size: 10, docs: [] }); });
    assert.equal(await rc.flush(store, now), 1);
    rc.inRequest('GET /api/resources', () => { rc.counted({ size: 5, docs: [] }); });
    rc.inRequest('POST /pubsub/push', () => { rc.counted({ exists: true, data: () => ({}) }); });
    await rc.flush(store, now);
    assert.equal(await rc.flush(store, now), 0, 'nothing new: no write');
    await store.addReadCounts('2026-12-07', [{ role: 'admin', route: 'GET /api/overview', method: 'listRecords', docs: 100, calls: 2 }]);
    await store.addReadCounts('2026-11-20', [{ role: 'admin', route: 'old', method: 'x', docs: 999, calls: 1 }]);
    const v = rc.readsView(await store.readCounts(7, now), now);
    assert.equal(v.today.total, 16);
    assert.deepEqual(v.today.rows.map(r => [r.route, r.docs]), [['GET /api/resources', 15], ['POST /pubsub/push', 1]]);
    assert.equal(v.week.total, 116, 'older than a week left out');
    assert.equal(v.week.rows[0].route, 'GET /api/overview');
    assert.ok(Math.abs(v.week.rows[0].share - 100 / 116) < 1e-9);
    assert.deepEqual(v.days.map(d => d.day), ['2026-12-07', '2026-12-09']);
});

test('a failed write keeps the counts for the next one', async () => {
    rc.take();
    rc.inRequest('X', () => rc.counted({ exists: true, data: () => ({}) }));
    await assert.rejects(rc.flush({ addReadCounts: async () => { throw new Error('down'); } }));
    const store = new MemoryStore();
    await rc.flush(store);
    assert.equal(rc.readsView(await store.readCounts(1)).today.total, 1);
});

test('the source list can\'t grow without end', () => {
    rc.take();
    for (let i = 0; i < 1000; i++) rc.inRequest(`GET /r${i}`, () => rc.counted(null));
    const m = rc.take();
    assert.ok(m.size <= 401);
    assert.equal([...m.values()].reduce((a, c) => a + c.docs, 0), 1000, 'every read still counted');
});
