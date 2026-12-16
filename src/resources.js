'use strict';
// (0.6.146) Health → Resources: how hard each instance of the worker and the dashboard works, so a service that is maxing out
// its CPU or memory, or hanging, shows it.
//
// Each instance samples itself every SAMPLE_MS: CPU (its process's CPU time over the time passed, as a share of the CPU
// Cloud Run gives it: the container's cgroup limit, else the machine's cores), memory (its resident memory against the
// container's limit, and the JavaScript heap against its own limit), how late its timers ran (event-loop delay: a busy or
// hanging instance answers late), and the requests in flight. Cloud Run gives an instance CPU only while it serves a
// request (the default), so a sample counts only when a request was in flight through it: an idle instance's stalled
// timers aren't a hang. Memory is read on every sample.
//
// Each minute an instance has samples, its minute's summary is added to the store (state/resources-<role>: every instance
// of that service, each with its last HOUR_MINUTES minutes; one write a minute per busy instance). Two instances writing in
// the same moment can lose one minute of one of them: this is a monitor, not a ledger. Nothing about any email is kept.
const fs = require('fs');
const os = require('os');
const v8 = require('v8');
const crypto = require('crypto');
const { performance } = require('perf_hooks');

const SAMPLE_MS = 2000;
const HOUR_MINUTES = 60;
const GONE_MS = 15 * 60 * 1000;   // an instance not heard from for this long is left out (Cloud Run stopped it)

// The container's limits (cgroup v2, as Cloud Run's second generation gives; v1 as a fallback), else the machine's.
function readNum(file) { try { const t = fs.readFileSync(file, 'utf8').trim(); return /^\d+$/.test(t) ? Number(t) : null; } catch (e) { return null; } }
// (0.6.148) Where each limit was read from, for the export (cpuLimitSource, memoryLimitSource).
function cpuLimitSource() {
    try {
        const [q, p] = fs.readFileSync('/sys/fs/cgroup/cpu.max', 'utf8').trim().split(/\s+/);
        if (q !== 'max' && Number(q) > 0 && Number(p) > 0) return { cpus: Number(q) / Number(p), from: 'cgroup v2 cpu.max' };
    } catch (e) { /* not cgroup v2 */ }
    const q = readNum('/sys/fs/cgroup/cpu/cpu.cfs_quota_us'), p = readNum('/sys/fs/cgroup/cpu/cpu.cfs_period_us');
    if (q > 0 && p > 0) return { cpus: q / p, from: 'cgroup v1 cfs quota' };
    return { cpus: (os.availableParallelism ? os.availableParallelism() : os.cpus().length) || 1, from: 'the machine\'s cores (no cgroup limit found)' };
}
function memoryLimitSource() {
    const v2 = readNum('/sys/fs/cgroup/memory.max'), v1 = v2 ? null : readNum('/sys/fs/cgroup/memory/memory.limit_in_bytes');
    const v = v2 || v1;
    // (a "no limit" cgroup reads as a huge number: the machine's memory then)
    return v && v < os.totalmem() * 4 ? { bytes: v, from: v2 ? 'cgroup v2 memory.max' : 'cgroup v1 limit' } : { bytes: os.totalmem(), from: 'the machine\'s memory (no cgroup limit found)' };
}
function cpuLimit() { return cpuLimitSource().cpus; }
// (0.6.153) The attachment readers' heaps ({ count, bytes }), registered by src/engine/attachments.js when it starts one.
let threadSource = null;
function setThreadSource(fn) { threadSource = typeof fn === 'function' ? fn : null; }
// (0.6.153) Time spent collecting garbage (ms, since the first call): the collection pauses the JavaScript thread.
let gcTotal = null;
function gcMsSoFar() {
    if (gcTotal === null) {
        gcTotal = 0;
        try {
            const { PerformanceObserver } = require('perf_hooks');
            const obs = new PerformanceObserver((list) => { for (const e of list.getEntries()) gcTotal += e.duration; });
            obs.observe({ entryTypes: ['gc'] });
        } catch (e) { /* (not available: 0) */ }
    }
    return gcTotal;
}
function memoryLimit() { return memoryLimitSource().bytes; }
// (0.6.155) The memory allocator the process runs with: 'jemalloc' when the image's LD_PRELOAD loaded it (its library is
// among the process's mapped files), 'glibc' on Linux otherwise, '' where that can't be read (not Linux).
let allocatorSeen = null;
function allocator(maps = null) {
    if (!maps && allocatorSeen !== null) return allocatorSeen;
    let a;
    try { a = /libjemalloc/.test((maps || (() => require('fs').readFileSync('/proc/self/maps', 'utf8')))()) ? 'jemalloc' : 'glibc'; } catch (e) { a = ''; }
    if (!maps) allocatorSeen = a;
    return a;
}

// One instance's sampler. role: 'worker', 'admin' or 'all'. now: the clock (the tests pass their own).
function createResources({ role = 'all', store = null, now = () => Date.now(), revision = process.env.K_REVISION || '', cpuUsage = () => process.cpuUsage(), memory = () => process.memoryUsage(), limits = null,
    elu = () => performance.eventLoopUtilization(), cpusNow = null, gcMs = gcMsSoFar, threads = () => (threadSource ? threadSource() : null) } = {}) {
    const id = crypto.randomBytes(4).toString('hex');
    const cpuSrc = limits ? null : cpuLimitSource(), memSrc = limits ? null : memoryLimitSource();
    const lim = limits || { cpus: cpuSrc.cpus, memory: memSrc.bytes, heap: v8.getHeapStatistics().heap_size_limit, cpuFrom: cpuSrc.from, memoryFrom: memSrc.from };
    const startedAt = now();
    let inFlight = 0, busy = false, requests = 0, maxInFlight = 0;
    let last = { at: now(), cpu: cpuUsage(), elu: elu(), gc: gcMs() };
    // (0.6.149) The CPU limit is read again on every sample: Cloud Run's startup CPU boost (--cpu-boost) doubles it for the
    // first seconds, and an instance that read it then measured the rest of its life against twice the CPU it has.
    const readCpus = cpusNow || (limits ? () => lim.cpus : () => cpuLimitSource().cpus);
    const THROTTLED = 0.25;
    let lastCpus = lim.cpus >= THROTTLED ? lim.cpus : 1;
    let minute = null;                 // the current minute's figures
    const minutes = [];                // this instance's finished minutes, newest last
    let timer = null, writing = null, warmMs = null;

    const minuteOf = (t) => Math.floor(t / 60000) * 60000;
    function freshMinute(t) { return { t: minuteOf(t), busySec: 0, cpuMax: 0, cpuSum: 0, n: 0, samples: 0, lagMax: 0, lagSum: 0, frozenMax: 0, memMax: 0, heapMax: 0, rssMax: 0, extMax: 0,
        inFlightMax: 0, requests: 0, cpusMin: Infinity, eluMax: 0, eluSum: 0, slow: [],
        gcMs: 0, threadsMax: 0, threadHeapMax: 0, nativeMax: 0, refused: 0, waited: 0, ocr: false }; }
    // One sample (every SAMPLE_MS, and the tests call it).
    function sample() {
        const t = now(), cpu = cpuUsage(), e = elu(), gc = gcMs();
        const wall = Math.max(1, t - last.at);
        const m = memory();
        if (!minute || minute.t !== minuteOf(t)) { finishMinute(); minute = freshMinute(t); }
        minute.samples++;
        minute.rssMax = Math.max(minute.rssMax, m.rss);
        minute.memMax = Math.max(minute.memMax, m.rss / lim.memory);
        minute.heapMax = Math.max(minute.heapMax, m.heapUsed / lim.heap);
        // (0.6.149) Memory outside the JavaScript heap: Buffers and typed arrays (a decoded picture, an email's raw bytes).
        // (0.6.153) external alone: it already includes arrayBuffers (0.6.149 to 0.6.152 counted those twice).
        const ext = m.external || 0;
        minute.extMax = Math.max(minute.extMax, ext);
        // (0.6.153) The attachment readers' heaps, and what is left of the resident memory: native memory (the AI model's
        // runtime, the picture reader's, memory the allocator keeps after it was freed).
        const th = threads() || null, thBytes = th ? th.bytes || 0 : 0;
        if (th && th.ocr) minute.ocr = true;
        if (th) { minute.threadsMax = Math.max(minute.threadsMax, th.count || 0); minute.threadHeapMax = Math.max(minute.threadHeapMax, thBytes); }
        minute.nativeMax = Math.max(minute.nativeMax, m.rss - (m.heapTotal || 0) - ext - thBytes);
        minute.gcMs += Math.max(0, gc - (last.gc || 0));
        if (busy || inFlight > 0) {
            // (0.6.151) Between requests Cloud Run lowers the CPU quota to almost nothing (0.05 read): a reading under
            // THROTTLED is that, not the instance's CPU, and the last real reading stands (0.6.149 divided by it: 150%).
            const read = Number(readCpus());
            if (read >= THROTTLED) lastCpus = read;
            const cpus = lastCpus;
            minute.cpusMin = Math.min(minute.cpusMin, cpus);
            const used = ((cpu.user - last.cpu.user) + (cpu.system - last.cpu.system)) / 1000;   // ms of CPU
            const share = Math.min(1.5, used / (wall * cpus));
            // (0.6.149) A late timer counts as a blocked instance only as far as the instance used CPU meanwhile: when the
            // last request ends, Cloud Run stops giving it CPU, and its timers wait without anything being blocked
            // ("frozen", kept apart).
            // (0.6.149) How busy the JavaScript thread was (event-loop utilization): one thread runs every check, so it
            // can be full while the instance's CPU share looks half used.
            const dA = e && last.elu ? e.active - last.elu.active : 0, dI = e && last.elu ? e.idle - last.elu.idle : 0;
            // (0.6.153) ... as far as the JavaScript thread itself was busy meanwhile (dA, its active ms): the process's CPU
            // also counts the other threads (garbage collection, the readers, the AI model) and showed a 3.9 s delay on a
            // dashboard whose slowest request took 0.6 s.
            const late = Math.max(0, wall - SAMPLE_MS);
            const lag = Math.min(late, e && last.elu ? Math.max(0, dA) : used);
            const busyShare = dA + dI > 0 ? Math.max(0, Math.min(1, dA / (dA + dI))) : 0;
            minute.cpuMax = Math.max(minute.cpuMax, share); minute.cpuSum += share; minute.n++;
            minute.lagMax = Math.max(minute.lagMax, lag); minute.lagSum += lag;
            minute.frozenMax = Math.max(minute.frozenMax, late - lag);
            minute.eluMax = Math.max(minute.eluMax, busyShare); minute.eluSum += busyShare;
            minute.busySec += wall / 1000;
        }
        minute.inFlightMax = Math.max(minute.inFlightMax, maxInFlight);
        minute.requests += requests;
        requests = 0; maxInFlight = inFlight; busy = inFlight > 0;
        last = { at: t, cpu, elu: e, gc };
    }
    function finishMinute() {
        if (!minute) return;
        if (minute.n || minute.requests || minute.refused || minute.waited) {   // (0.6.253: a minute with only held or refused notifications too)
            minutes.push(summary(minute));
            while (minutes.length > HOUR_MINUTES) minutes.shift();
            writing = save().catch(() => {});
        }
        minute = null;
    }
    const r3 = (x) => Math.round(x * 1000) / 1000;
    function summary(x) {
        return { t: x.t, busySec: Math.round(x.busySec), cpuAvg: x.n ? r3(x.cpuSum / x.n) : 0, cpuMax: r3(x.cpuMax), lagAvgMs: x.n ? Math.round(x.lagSum / x.n) : 0, lagMaxMs: Math.round(x.lagMax),
            mem: r3(x.memMax), heap: r3(x.heapMax), rssMb: Math.round(x.rssMax / 1048576), inFlightMax: x.inFlightMax, requests: x.requests,
            samples: x.samples, busySamples: x.n,
            // (0.6.149)
            threadAvg: x.n ? r3(x.eluSum / x.n) : 0, threadMax: r3(x.eluMax), frozenMaxMs: Math.round(x.frozenMax), extMb: Math.round(x.extMax / 1048576),
            cpus: Number.isFinite(x.cpusMin) ? Math.round(x.cpusMin * 100) / 100 : null, slowest: x.slow.slice(),
            // (0.6.153)
            gcMs: Math.round(x.gcMs), threads: x.threadsMax, threadHeapMb: Math.round(x.threadHeapMax / 1048576), nativeMb: Math.max(0, Math.round(x.nativeMax / 1048576)),
            // (0.6.154) Notifications answered "later" by the startup ramp; whether the picture reader (OCR) was running.
            refused: x.refused, ocr: x.ocr,
            // (0.6.253) Notifications the startup ramp held a moment for a place (before any was answered "later").
            waited: x.waited };
    }
    function snapshot() {
        return { id, role, revision, startedAt, at: now(), cpus: Math.round(lim.cpus * 100) / 100, memoryMb: Math.round(lim.memory / 1048576), heapMb: Math.round(lim.heap / 1048576),
            cpuFrom: lim.cpuFrom || '', memoryFrom: lim.memoryFrom || '', node: process.version, allocator: lim.allocator !== undefined ? lim.allocator : allocator(), minutes: minutes.slice(),
            // (0.6.253) How long the worker readied itself before taking email (src/pipeline.js warm), null before or elsewhere.
            warmMs };
    }
    // This instance's last hour into state/resources-<role>, with the other instances heard from in the last GONE_MS.
    async function save() {
        if (!store) return;
        const key = `resources-${role}`;
        const cur = (await store.getState(key).catch(() => null)) || {};
        const instances = Object.assign({}, cur.instances || {});
        for (const [k, v] of Object.entries(instances)) if (!v || now() - (v.at || 0) > GONE_MS) delete instances[k];
        instances[id] = snapshot();
        await store.setState(key, { instances, at: now() });
    }
    // Counts a request in flight through this instance (server.js wraps every request with it). (0.6.149) route: its
    // method and path's shape (no query, no IDs): the minute keeps its SLOWEST slowest requests.
    const SLOWEST = 3;
    function request(res, route = '') {
        inFlight++; requests++; busy = true; maxInFlight = Math.max(maxInFlight, inFlight);
        let done = false;
        const started = now();
        const end = () => {
            if (done) return;
            done = true; inFlight--;
            const ms = now() - started;
            if (!minute) minute = freshMinute(now());
            if (route && (minute.slow.length < SLOWEST || ms > minute.slow[minute.slow.length - 1].ms)) {
                minute.slow.push({ route, ms, status: res.statusCode || 0 });
                minute.slow.sort((a, b) => b.ms - a.ms); minute.slow.length = Math.min(minute.slow.length, SLOWEST);
            }
        };
        res.on('finish', end); res.on('close', end);
    }
    // (0.6.154) A notification the startup ramp answered "later" (server.js).
    function refused() { if (!minute) minute = freshMinute(now()); minute.refused++; }
    // (0.6.253) One it held a moment instead; and how long the worker took to ready itself.
    function waited() { if (!minute) minute = freshMinute(now()); minute.waited++; }
    function setWarm(ms) { warmMs = Math.round(ms); }
    function start() {
        if (timer) return;
        timer = setInterval(sample, SAMPLE_MS);
        if (timer.unref) timer.unref();
    }
    function stop() { if (timer) clearInterval(timer); timer = null; }
    return { id, sample, request, refused, waited, setWarm, start, stop, snapshot, finishMinute, flushed: () => writing, limits: lim };
}

// What Health → Resources shows, from state/resources-worker, -admin and -all: each service's instances now (their last
// minute) and the last hour, minute by minute (the busiest instance's figures), and what looks wrong. nowMs: the clock.
const LINES = { cpu: 0.9, thread: 0.9, mem: 0.85, heap: 0.85, lagMs: 1000, lagBadMs: 5000 };
function resourcesView(states, nowMs = Date.now()) {
    const services = [];
    for (const [role, st] of Object.entries(states)) {
        const insts = Object.values((st && st.instances) || {}).filter(i => i && nowMs - (i.at || 0) <= GONE_MS);
        if (!insts.length) { services.push({ role, instances: [], minutes: [], problems: [] }); continue; }
        const byMinute = new Map();
        for (const i of insts) for (const m of i.minutes || []) {
            if (nowMs - m.t > HOUR_MINUTES * 60000) continue;
            const x = byMinute.get(m.t) || { t: m.t, cpuMax: 0, cpuAvg: 0, mem: 0, heap: 0, lagMaxMs: 0, requests: 0, instances: 0, threadAvg: null, threadMax: null, extMb: 0, frozenMaxMs: 0, slowest: [],
                gcMs: null, threadHeapMb: null, nativeMb: null, refused: 0, waited: 0 };
            x.cpuMax = Math.max(x.cpuMax, m.cpuMax); x.cpuAvg = Math.max(x.cpuAvg, m.cpuAvg); x.mem = Math.max(x.mem, m.mem); x.heap = Math.max(x.heap, m.heap);
            x.lagMaxMs = Math.max(x.lagMaxMs, m.lagMaxMs); x.requests += m.requests; x.instances++;
            // (0.6.149) Figures an instance of 0.6.148 or older doesn't keep stay null for it.
            if (typeof m.threadAvg === 'number') { x.threadAvg = Math.max(x.threadAvg || 0, m.threadAvg); x.threadMax = Math.max(x.threadMax || 0, m.threadMax || 0); }
            // (0.6.153) The same: null for an instance of 0.6.152 or older.
            if (typeof m.gcMs === 'number') { x.gcMs = Math.max(x.gcMs || 0, m.gcMs); x.threadHeapMb = Math.max(x.threadHeapMb || 0, m.threadHeapMb || 0); x.nativeMb = Math.max(x.nativeMb || 0, m.nativeMb || 0); }
            x.refused += m.refused || 0; x.waited += m.waited || 0;
            x.extMb = Math.max(x.extMb, m.extMb || 0); x.frozenMaxMs = Math.max(x.frozenMaxMs, m.frozenMaxMs || 0);
            x.slowest = x.slowest.concat((m.slowest || []).map(r => Object.assign({ instance: i.id }, r))).sort((a, b) => b.ms - a.ms).slice(0, 3);
            byMinute.set(m.t, x);
        }
        const minutes = [...byMinute.values()].sort((a, b) => a.t - b.t);
        // (0.6.149) The revision the newest instance runs; the others are a previous revision's, winding down after an update.
        const current = (insts.slice().sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0))[0] || {}).revision || '';
        const instances = insts.map(i => { const m = (i.minutes || [])[(i.minutes || []).length - 1] || null; return { id: i.id, revision: i.revision || '', old: !!current && !!i.revision && i.revision !== current, startedAt: i.startedAt, at: i.at, cpus: m && typeof m.cpus === 'number' ? m.cpus : i.cpus, memoryMb: i.memoryMb, heapMb: i.heapMb, allocator: i.allocator || '', warmMs: typeof i.warmMs === 'number' ? i.warmMs : null, last: m }; })
            .sort((a, b) => (b.at || 0) - (a.at || 0));
        const problems = [];
        const hot = minutes.filter(m => m.cpuAvg >= LINES.cpu).length;
        if (hot >= 5) problems.push({ kind: 'cpu', text: `CPU at ${Math.round(LINES.cpu * 100)}% or more for ${hot} minutes of the last hour: the instances have no CPU to spare, so emails wait.` });
        const fullThread = minutes.filter(m => typeof m.threadAvg === 'number' && m.threadAvg >= LINES.thread).length;
        if (fullThread >= 5) problems.push({ kind: 'thread', text: `The JavaScript thread, which runs every check, was busy ${Math.round(LINES.thread * 100)}% of the time or more for ${fullThread} minutes of the last hour: emails wait for it, whatever the CPU share shows.` });
        const memPeak = Math.max(0, ...minutes.map(m => m.mem)), heapPeak = Math.max(0, ...minutes.map(m => m.heap));
        if (memPeak >= LINES.mem) problems.push({ kind: 'memory', text: `Memory reached ${Math.round(memPeak * 100)}% of the instance's limit: near 100%, Cloud Run stops the instance ("Memory limit exceeded" in its logs) and its emails are retried.` });
        if (heapPeak >= LINES.heap) problems.push({ kind: 'heap', text: `The JavaScript heap reached ${Math.round(heapPeak * 100)}% of its limit: near 100%, Node stops with "heap out of memory".` });
        const lagPeak = Math.max(0, ...minutes.map(m => m.lagMaxMs));
        if (lagPeak >= LINES.lagMs) problems.push({ kind: lagPeak >= LINES.lagBadMs ? 'hang' : 'lag', text: `An instance answered up to ${(lagPeak / 1000).toFixed(1)} s late (its work queue was blocked)${lagPeak >= LINES.lagBadMs ? ': that is a hang, and requests time out' : ''}.` });
        services.push({ role, instances, minutes, problems });
    }
    return { services, lines: LINES, at: nowMs };
}

module.exports = { allocator, setThreadSource, gcMsSoFar, createResources, resourcesView, cpuLimit, memoryLimit, cpuLimitSource, memoryLimitSource, SAMPLE_MS, HOUR_MINUTES, GONE_MS, LINES };
