'use strict';
// 0.6.253: a new worker readies itself before it takes email (Cloud Run's startup probe asks /healthz); over the startup
// ramp's limit, a notification waits a moment for a place instead of being answered "later" at once; and Health →
// Performance counts the delays, the worker's starts and the held or refused notifications by hour of the day.
// Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { loadConfig } = require('../src/config');
const { createApp } = require('../src/server');
const Perf = require('../src/dashboard/performance');
const { createResources } = require('../src/resources');

const note = { message: { data: Buffer.from(JSON.stringify({ emailAddress: 'pat.madeup@maple-schools.example', historyId: '1' })).toString('base64') } };
async function serve(app) {
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    return { base, push: () => fetch(`${base}/pubsub/push`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(note) }),
        close: async () => { srv.closeAllConnections(); await new Promise(r => srv.close(r)); } };
}
const until = async (f) => { for (let i = 0; i < 500 && !f(); i++) await new Promise(r => setTimeout(r, 10)); };

test('over the ramp\'s limit a notification waits for a place: taken when one is free, "later" only after the wait', async () => {
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example', PUSH_RAMP: '2,32' });
    const going = [];
    let waited = 0, refused = 0, handled = 0;
    const service = { handleNotification: () => new Promise(r => going.push(() => { handled++; r({}); })) };
    const app = createApp({ cfg, store: {}, service, onRampWaited: () => waited++, onRampRefused: () => refused++, rampWaitMs: 400 });
    const s = await serve(app);
    try {
        const a = s.push(), b = s.push();
        await until(() => going.length === 2);
        const c = s.push();
        await until(() => waited === 1);
        assert.equal(going.length, 2, 'the third waits, unread');
        assert.equal(app.pushStats().waiting, 1);
        going.shift()();   // one finishes: the waiting one takes its place
        await until(() => going.length === 2);
        assert.equal(refused, 0);
        // A fourth while both places are taken, and none frees in time: "later", once.
        const d = await s.push();
        assert.equal(d.status, 503);
        assert.equal((await d.json()).ramp, true);
        assert.deepEqual([waited, refused], [2, 1]);
        for (const go of going.splice(0)) go();
        for (const r of await Promise.all([a, b, c])) assert.equal(r.status, 204);
        assert.equal(handled, 3);
        assert.equal(app.pushStats().inFlight, 0);
    } finally { for (const go of going.splice(0)) go(); await s.close(); }
});

test('the limit rising with the instance\'s age lets a waiting notification in, with nothing finishing', async () => {
    let t = Date.now();
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example', PUSH_RAMP: '1,4' });
    const going = [];
    const service = { handleNotification: () => new Promise(r => going.push(() => r({}))) };
    const app = createApp({ cfg, store: {}, service, now: () => t, rampWaitMs: 5000 });
    const s = await serve(app);
    try {
        const a = s.push();
        await until(() => going.length === 1);
        const b = s.push();
        await until(() => app.pushStats().waiting === 1);
        t += 61000;   // a minute on: 4 at once
        await until(() => going.length === 2);
        assert.equal(app.pushStats().waiting, 0);
        for (const go of going.splice(0)) go();
        for (const r of await Promise.all([a, b])) assert.equal(r.status, 204);
    } finally { for (const go of going.splice(0)) go(); await s.close(); }
});

test('a warming worker answers its startup probe 503 until it is ready; its ramp starts then', async () => {
    let t = Date.now();
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example', PUSH_RAMP: '4,8,32' });
    const app = createApp({ cfg, store: {}, service: {}, now: () => t, warming: true });
    const s = await serve(app);
    try {
        const r = await fetch(`${s.base}/healthz`);
        assert.equal(r.status, 503);
        assert.equal((await r.json()).warming, true);
        t += 3 * 60000;   // three minutes warming (more than its first steps)
        assert.equal(app.isReady(), false);
        app.setReady();
        assert.equal((await fetch(`${s.base}/healthz`)).status, 200);
        assert.equal(app.pushStats().limit, 4, 'its first minute counts from ready, not from start');
        app.setReady(); t += 61000;
        assert.equal(app.pushStats().limit, 8);
    } finally { await s.close(); }
    // Not warming (the dashboard, the demo, the tests): ready at once.
    const plain = createApp({ cfg, store: {}, service: {} });
    assert.equal(plain.isReady(), true);
});

test('the hour of the day in the organization\'s time zone', () => {
    const t = Date.UTC(2026, 11, 16, 15, 30);
    assert.equal(Perf.hourIn(t, 'UTC'), '15');
    assert.equal(Perf.hourIn(t, 'America/New_York'), '10');
    assert.equal(Perf.hourIn(Date.UTC(2026, 11, 16, 4, 59), 'America/New_York'), '23');
    assert.equal(Perf.hourIn(Date.UTC(2026, 11, 16, 5, 0), 'America/New_York'), '00');
    assert.equal(Perf.hourIn(t, 'Not/AZone'), '15', 'unknown: UTC');
});

test('Performance by hour: all the days together and each day\'s hours with anything', () => {
    const stats = [
        { day: '2026-12-15', lat_0: 10, lh_09: 10, lh2_09: 1, ws_09: 1, pw_09: 3 },
        { day: '2026-12-16', lat_0: 5, lat_6: 2, lh_09: 5, lh_10: 2, lh2_10: 2, lh5_10: 2, ws_10: 2, pr_10: 4 }
    ];
    const v = Perf.performanceView({ stats, days: ['2026-12-15', '2026-12-16'] });
    assert.equal(v.latency.hours.length, 24);
    assert.deepEqual(v.latency.hours[9], { hour: '09', emails: 15, over2min: 1, over5min: 0, starts: 1, held: 3, refused: 0 });
    assert.deepEqual(v.latency.hours[10], { hour: '10', emails: 2, over2min: 2, over5min: 2, starts: 2, held: 0, refused: 4 });
    assert.deepEqual(v.latency.dayHours.map(d => [d.day, d.hours.map(h => h.hour)]), [['2026-12-15', ['09']], ['2026-12-16', ['09', '10']]]);
});

test('the pipeline counts each email\'s delay by hour: emails, over 2 minutes, over 5', async () => {
    const { Service } = require('../src/pipeline');
    const counted = [];
    const svc = Object.create(Service.prototype);
    svc.cfg = { timeZone: 'UTC' }; svc.now = () => Date.UTC(2026, 11, 16, 14, 5);
    svc.count = async (day, f) => { counted.push(`${day} ${f}`); };
    await svc.countHour('lh_');
    assert.deepEqual(counted, ['2026-12-16 lh_14']);
});

test('the worker readies itself with a made-up email from inside: nothing stored, the time it took', async () => {
    const { Service } = require('../src/pipeline');
    const { MemoryStore } = require('../src/store/memory');
    const cfg = loadConfig({ STORE: 'memory', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: 'pat.madeup@maple-schools.example', FOLLOW_LINKS: 'off', SITE_AGE: 'off' });
    const store = new MemoryStore();
    let ready = 0;
    const intel = { feeds: { ready: async () => { ready++; return null; } }, tranco: { lookupFn: async () => { ready++; return () => null; } } };
    const svc = new Service({ cfg, store, gmail: {}, intel });
    let pasted = null;
    const orig = svc.checkPasted.bind(svc);
    svc.checkPasted = async (raw) => { pasted = raw; return orig(raw); };
    const ms = await svc.warm();
    assert.ok(Number.isFinite(ms) && ms >= 0);
    assert.ok(ready >= 2, 'the threat lists and the Tranco list read');
    assert.match(pasted, /^From: Start-up check <warm-up@maple-schools\.example>/);
    assert.equal((await store.listRecords({ sinceMs: 0 })).length, 0, 'no record');
    // Whatever fails, warm() doesn't.
    const broken = new Service({ cfg, store, gmail: {}, intel: { feeds: { ready: async () => { throw new Error('down'); } } } });
    broken.checkPasted = async () => { throw new Error('down too'); };
    assert.ok(Number.isFinite(await broken.warm()));
});

test('Health → Resources: the notifications held a moment, and how long the worker readied itself', () => {
    let t = Date.UTC(2026, 11, 16, 15, 0, 5);
    const r = createResources({ role: 'worker', now: () => t, limits: { cpus: 1, memory: 1 << 30, heap: 1 << 29 }, cpuUsage: () => ({ user: 0, system: 0 }),
        memory: () => ({ rss: 1, heapUsed: 1, external: 0, arrayBuffers: 0 }), elu: () => ({ idle: 1, active: 0, utilization: 0 }), gcMs: () => 0, threads: () => null });
    r.setWarm(1234.4);
    r.waited(); r.waited(); r.refused();
    r.sample();
    t += 61000; r.sample();
    const snap = r.snapshot();
    assert.equal(snap.warmMs, 1234);
    assert.equal(snap.minutes[0].waited, 2);
    assert.equal(snap.minutes[0].refused, 1);
});
