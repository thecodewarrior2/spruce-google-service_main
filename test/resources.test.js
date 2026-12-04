'use strict';
// (0.6.146) Health → Resources (src/resources.js): each instance's CPU, memory and delays, measured while it serves requests.
const test = require('node:test');
const assert = require('node:assert');
const { EventEmitter } = require('events');
const { createResources, resourcesView, SAMPLE_MS, GONE_MS } = require('../src/resources');
const { MemoryStore } = require('../src/store/memory');

function rig() {
    let t = Date.UTC(2026, 11, 3, 9, 0, 0), cpu = 0, rss = 300 * 1048576;
    const store = new MemoryStore();
    const r = createResources({ role: 'worker', store, now: () => t, cpuUsage: () => ({ user: cpu, system: 0 }), memory: () => ({ rss, heapUsed: 100 * 1048576 }),
        limits: { cpus: 1, memory: 1024 * 1048576, heap: 512 * 1048576 }, elu: () => ({ active: cpu / 1000, idle: 0 }), gcMs: () => 0, threads: () => null });
    return { r, store, tick: (ms, cpuMs) => { t += ms; cpu += cpuMs * 1000; r.sample(); }, setRss: (mb) => { rss = mb * 1048576; }, now: () => t };
}

test('busy samples count CPU and delay; an idle instance\'s stalled timers aren\'t a hang', async () => {
    const x = rig();
    const res = new EventEmitter();
    x.r.request(res);                                  // a request in flight
    for (let i = 0; i < 10; i++) x.tick(SAMPLE_MS, SAMPLE_MS * 0.95);
    x.tick(SAMPLE_MS + 3000, SAMPLE_MS + 3000);        // the event loop blocked 3 s by work (CPU used all along)
    res.emit('finish');
    x.tick(SAMPLE_MS, 0);                              // the last busy window closes
    x.tick(60 * 1000, 0);                              // idle: Cloud Run froze its timers for a minute
    x.tick(SAMPLE_MS, 0);
    x.r.finishMinute();
    await x.r.flushed();
    const snap = x.r.snapshot();
    const busy = snap.minutes[0];
    assert.ok(busy.cpuMax >= 0.9, JSON.stringify(busy));
    assert.equal(busy.lagMaxMs, 3000);
    assert.ok(snap.minutes.every(m => m.lagMaxMs <= 3000), 'the idle minute adds no delay');
    assert.equal(busy.requests, 1);
    const st = await x.store.getState('resources-worker');
    assert.deepEqual(Object.keys(st.instances), [x.r.id]);
});

test('memory is read on every sample, against the container\'s limit', async () => {
    const x = rig();
    x.setRss(900);
    x.tick(SAMPLE_MS, 0);
    x.r.request(new EventEmitter());
    x.tick(SAMPLE_MS, 10);
    x.r.finishMinute();
    await x.r.flushed();
    const m = x.r.snapshot().minutes[0];
    assert.equal(m.rssMb, 900);
    assert.ok(Math.abs(m.mem - 900 / 1024) < 0.001);
});

test('the view: the busiest instance each minute, strain named, stopped instances left out', () => {
    const now = Date.UTC(2026, 11, 3, 10, 0, 0);
    const mins = (cpu, mem, lag) => Array.from({ length: 10 }, (_, k) => ({ t: now - (10 - k) * 60000, cpuAvg: cpu, cpuMax: cpu, mem, heap: 0.3, lagMaxMs: lag, requests: 5, rssMb: 100, inFlightMax: 2, busySec: 30 }));
    const v = resourcesView({
        worker: { instances: {
            a: { id: 'a', at: now - 30000, startedAt: now - 3600e3, cpus: 1, memoryMb: 1024, heapMb: 512, minutes: mins(0.95, 0.5, 20) },
            b: { id: 'b', at: now - 30000, startedAt: now - 600e3, cpus: 1, memoryMb: 1024, heapMb: 512, minutes: mins(0.2, 0.9, 6000) },
            gone: { id: 'gone', at: now - GONE_MS - 1, minutes: mins(1, 1, 99999) } } },
        admin: null }, now);
    const w = v.services.find(s => s.role === 'worker');
    assert.deepEqual(w.instances.map(i => i.id).sort(), ['a', 'b']);
    assert.equal(w.minutes.length, 10);
    assert.equal(w.minutes[0].cpuAvg, 0.95);
    assert.equal(w.minutes[0].mem, 0.9);
    assert.equal(w.minutes[0].requests, 10);
    assert.deepEqual(w.problems.map(p => p.kind).sort(), ['cpu', 'hang', 'memory']);
    assert.deepEqual(v.services.find(s => s.role === 'admin'), { role: 'admin', instances: [], minutes: [], problems: [] });
});

test('(0.6.148) the export\'s extra figures: samples per minute and where the limits came from', async () => {
    const x = rig();
    const res = new EventEmitter();
    x.r.request(res);
    for (let i = 0; i < 4; i++) x.tick(SAMPLE_MS, 100);
    res.emit('finish');
    x.tick(SAMPLE_MS, 0); x.tick(SAMPLE_MS, 0);
    x.r.finishMinute();
    const m = x.r.snapshot().minutes[0];
    assert.equal(m.samples, 6);
    assert.equal(m.busySamples, 5);                    // the window the request ended in counts, the idle one after doesn't
    const { cpuLimitSource, memoryLimitSource } = require('../src/resources');
    assert.ok(cpuLimitSource().cpus > 0 && cpuLimitSource().from);
    assert.ok(memoryLimitSource().bytes > 0 && memoryLimitSource().from);
});

test('(0.6.149) a late timer without CPU use is frozen, not blocked; the CPU limit is read on every sample', async () => {
    let t = Date.UTC(2026, 11, 3, 9, 0, 0), cpu = 0, cpus = 2, active = 0, idle = 0;
    const r = createResources({ role: 'worker', now: () => t, cpuUsage: () => ({ user: cpu, system: 0 }), memory: () => ({ rss: 1, heapUsed: 1, external: 3 * 1048576, arrayBuffers: 1048576 }),
        limits: { cpus: 2, memory: 1024 * 1048576, heap: 512 * 1048576 }, cpusNow: () => cpus, elu: () => ({ active, idle }), gcMs: () => 0, threads: () => null });
    const res = new EventEmitter();
    r.request(res, 'POST /push');
    const tick = (ms, cpuMs, busyMs) => { t += ms; cpu += cpuMs * 1000; active += busyMs; idle += ms - busyMs; r.sample(); };
    tick(SAMPLE_MS, SAMPLE_MS, SAMPLE_MS);              // the startup boost: 2 CPUs, one of them used, the thread full
    cpus = 1;
    tick(SAMPLE_MS, SAMPLE_MS, SAMPLE_MS);              // after it: 1 CPU, all of it used
    t += 500; res.emit('finish');
    cpus = 0.05;                                       // (0.6.151) Cloud Run's quota between requests: not the instance's CPU
    tick(SAMPLE_MS + 4000 - 500, 10, 10);              // the request ended; Cloud Run froze the timers 4 s
    r.finishMinute();
    const m = r.snapshot().minutes[0];
    assert.equal(m.cpuMax, 1, 'against the limit at that moment, not the startup one');
    assert.equal(m.cpus, 1, 'the throttled reading is ignored');
    assert.ok(m.cpuMax <= 1, 'no 150% from dividing by the throttled quota');
    assert.equal(m.threadMax, 1);
    assert.ok(m.lagMaxMs <= 10, JSON.stringify(m));
    assert.ok(m.frozenMaxMs >= 3900, JSON.stringify(m));
    assert.equal(m.extMb, 3, '(0.6.153) external already includes arrayBuffers');
    assert.deepEqual(m.slowest.map(x => x.route), ['POST /push']);
    assert.equal(m.slowest[0].ms, 4500);
    const v = resourcesView({ worker: { instances: { [r.id]: Object.assign(r.snapshot(), { at: t }) } } }, t);
    assert.equal(v.services[0].minutes[0].slowest[0].route, 'POST /push');
});

test('(0.6.153) a delay counts only the JavaScript thread\'s own busy time; garbage collection, the readers\' heaps, native memory', async () => {
    let t = Date.UTC(2026, 11, 3, 9, 0, 0), cpu = 0, active = 0, idle = 0, gc = 0;
    const MB = 1048576;
    const r = createResources({ role: 'admin', now: () => t, cpuUsage: () => ({ user: cpu, system: 0 }),
        memory: () => ({ rss: 900 * MB, heapTotal: 200 * MB, heapUsed: 150 * MB, external: 50 * MB, arrayBuffers: 40 * MB }),
        limits: { cpus: 2, memory: 1024 * MB, heap: 1024 * MB }, elu: () => ({ active, idle }), gcMs: () => gc, threads: () => ({ count: 2, bytes: 100 * MB }) });
    const res = new EventEmitter();
    r.request(res, 'GET /api/pending');
    // Timers 4 s late while the process used 4 s of CPU on its other threads (garbage collection, the readers), the
    // JavaScript thread itself busy 300 ms: frozen, not a 4 s block.
    t += SAMPLE_MS + 4000; cpu += 4000 * 1000; active += 300; idle += SAMPLE_MS + 3700; gc += 120; r.sample();
    // A real block: the thread busy all along.
    t += SAMPLE_MS + 1500; cpu += 3500 * 1000; active += SAMPLE_MS + 1500; gc += 30; r.sample();
    res.emit('finish');
    r.finishMinute();
    const m = r.snapshot().minutes[0];
    assert.equal(m.lagMaxMs, 1500, JSON.stringify(m));
    assert.ok(m.frozenMaxMs >= 3700, JSON.stringify(m));
    assert.equal(m.gcMs, 150);
    assert.equal(m.threads, 2);
    assert.equal(m.threadHeapMb, 100);
    assert.equal(m.nativeMb, 900 - 200 - 50 - 100);
    const v = resourcesView({ admin: { instances: { [r.id]: Object.assign(r.snapshot(), { at: t }) } } }, t);
    assert.deepEqual([v.services[0].minutes[0].gcMs, v.services[0].minutes[0].threadHeapMb, v.services[0].minutes[0].nativeMb], [150, 100, 550]);
});

test('(0.6.153) the attachment readers\' heaps are read from the readers alive', async () => {
    const { threadMemory, readAttachments } = require('../src/engine/attachments');
    threadMemory();
    await new Promise(r => setTimeout(r, 10));
    const m = threadMemory();
    assert.deepEqual([m.count, m.bytes, m.ocr], [0, 0, false], 'none started, the picture reader not running');
    assert.equal(typeof readAttachments, 'function');
});

test('(0.6.154) the notifications the startup ramp answered "later", and whether the picture reader ran, each minute', async () => {
    let t = Date.UTC(2026, 11, 3, 9, 0, 0), ocr = false;
    const r = createResources({ role: 'worker', now: () => t, cpuUsage: () => ({ user: 0, system: 0 }), memory: () => ({ rss: 1, heapUsed: 1 }),
        limits: { cpus: 1, memory: 1024 * 1048576, heap: 512 * 1048576 }, elu: () => null, gcMs: () => 0, threads: () => ({ count: 0, bytes: 0, ocr }) });
    const res = new EventEmitter();
    r.request(res, 'POST /pubsub/push');
    r.refused(); r.refused();
    t += SAMPLE_MS; r.sample();
    ocr = true; t += SAMPLE_MS; r.sample();
    res.emit('finish');
    r.finishMinute();
    const m = r.snapshot().minutes[0];
    assert.deepEqual([m.refused, m.ocr], [2, true]);
    const v = resourcesView({ worker: { instances: { [r.id]: Object.assign(r.snapshot(), { at: t }) } } }, t);
    assert.equal(v.services[0].minutes[0].refused, 2);
});

test('(0.6.155) the memory allocator each instance runs with, shown with its limits', async () => {
    const { allocator, createResources, resourcesView } = require('../src/resources');
    assert.equal(allocator(() => '7f00-7f01 r-xp 0 08:01 12 /usr/lib/x86_64-linux-gnu/libjemalloc.so.2\n'), 'jemalloc');
    assert.equal(allocator(() => '7f00-7f01 r-xp 0 08:01 12 /usr/lib/x86_64-linux-gnu/libc.so.6\n'), 'glibc');
    assert.equal(allocator(() => { throw new Error('no /proc'); }), '');
    let t = 1796342400000;
    const r = createResources({ role: 'worker', now: () => t, cpuUsage: () => ({ user: 0, system: 0 }), memory: () => ({ rss: 300 * 1048576, heapUsed: 0, heapTotal: 0, external: 0, arrayBuffers: 0 }),
        limits: { cpus: 1, memory: 1536 * 1048576, heap: 768 * 1048576, allocator: 'jemalloc' }, elu: () => ({ active: 0, idle: 0 }), gcMs: () => 0, threads: () => null });
    const snap = r.snapshot();
    assert.equal(snap.allocator, 'jemalloc');
    assert.equal(snap.memoryMb, 1536);
    const view = resourcesView({ worker: { instances: { [snap.id]: snap } } }, t);
    assert.equal(view.services[0].instances[0].allocator, 'jemalloc');
});
