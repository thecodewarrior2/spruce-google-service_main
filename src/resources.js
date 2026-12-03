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
function memoryLimit() { return memoryLimitSource().bytes; }

// One instance's sampler. role: 'worker', 'admin' or 'all'. now: the clock (the tests pass their own).
function createResources({ role = 'all', store = null, now = () => Date.now(), revision = process.env.K_REVISION || '', cpuUsage = () => process.cpuUsage(), memory = () => process.memoryUsage(), limits = null } = {}) {
    const id = crypto.randomBytes(4).toString('hex');
    const cpuSrc = limits ? null : cpuLimitSource(), memSrc = limits ? null : memoryLimitSource();
    const lim = limits || { cpus: cpuSrc.cpus, memory: memSrc.bytes, heap: v8.getHeapStatistics().heap_size_limit, cpuFrom: cpuSrc.from, memoryFrom: memSrc.from };
    const startedAt = now();
    let inFlight = 0, busy = false, requests = 0, maxInFlight = 0;
    let last = { at: now(), cpu: cpuUsage() };
    let minute = null;                 // the current minute's figures
    const minutes = [];                // this instance's finished minutes, newest last
    let timer = null, writing = null;

    const minuteOf = (t) => Math.floor(t / 60000) * 60000;
    function freshMinute(t) { return { t: minuteOf(t), busySec: 0, cpuMax: 0, cpuSum: 0, n: 0, samples: 0, lagMax: 0, lagSum: 0, memMax: 0, heapMax: 0, rssMax: 0, inFlightMax: 0, requests: 0 }; }
    // One sample (every SAMPLE_MS, and the tests call it).
    function sample() {
        const t = now(), cpu = cpuUsage();
        const wall = Math.max(1, t - last.at);
        const m = memory();
        if (!minute || minute.t !== minuteOf(t)) { finishMinute(); minute = freshMinute(t); }
        minute.samples++;
        minute.rssMax = Math.max(minute.rssMax, m.rss);
        minute.memMax = Math.max(minute.memMax, m.rss / lim.memory);
        minute.heapMax = Math.max(minute.heapMax, m.heapUsed / lim.heap);
        if (busy || inFlight > 0) {
            const used = ((cpu.user - last.cpu.user) + (cpu.system - last.cpu.system)) / 1000;   // ms of CPU
            const share = Math.min(1.5, used / (wall * lim.cpus));
            const lag = Math.max(0, wall - SAMPLE_MS);
            minute.cpuMax = Math.max(minute.cpuMax, share); minute.cpuSum += share; minute.n++;
            minute.lagMax = Math.max(minute.lagMax, lag); minute.lagSum += lag;
            minute.busySec += wall / 1000;
        }
        minute.inFlightMax = Math.max(minute.inFlightMax, maxInFlight);
        minute.requests += requests;
        requests = 0; maxInFlight = inFlight; busy = inFlight > 0;
        last = { at: t, cpu };
    }
    function finishMinute() {
        if (!minute) return;
        if (minute.n || minute.requests) {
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
            samples: x.samples, busySamples: x.n };
    }
    function snapshot() {
        return { id, role, revision, startedAt, at: now(), cpus: Math.round(lim.cpus * 100) / 100, memoryMb: Math.round(lim.memory / 1048576), heapMb: Math.round(lim.heap / 1048576),
            cpuFrom: lim.cpuFrom || '', memoryFrom: lim.memoryFrom || '', node: process.version, minutes: minutes.slice() };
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
    // Counts a request in flight through this instance (server.js wraps every request with it).
    function request(res) {
        inFlight++; requests++; busy = true; maxInFlight = Math.max(maxInFlight, inFlight);
        let done = false;
        const end = () => { if (!done) { done = true; inFlight--; } };
        res.on('finish', end); res.on('close', end);
    }
    function start() {
        if (timer) return;
        timer = setInterval(sample, SAMPLE_MS);
        if (timer.unref) timer.unref();
    }
    function stop() { if (timer) clearInterval(timer); timer = null; }
    return { id, sample, request, start, stop, snapshot, finishMinute, flushed: () => writing, limits: lim };
}

// What Health → Resources shows, from state/resources-worker, -admin and -all: each service's instances now (their last
// minute) and the last hour, minute by minute (the busiest instance's figures), and what looks wrong. nowMs: the clock.
const LINES = { cpu: 0.9, mem: 0.85, heap: 0.85, lagMs: 1000, lagBadMs: 5000 };
function resourcesView(states, nowMs = Date.now()) {
    const services = [];
    for (const [role, st] of Object.entries(states)) {
        const insts = Object.values((st && st.instances) || {}).filter(i => i && nowMs - (i.at || 0) <= GONE_MS);
        if (!insts.length) { services.push({ role, instances: [], minutes: [], problems: [] }); continue; }
        const byMinute = new Map();
        for (const i of insts) for (const m of i.minutes || []) {
            if (nowMs - m.t > HOUR_MINUTES * 60000) continue;
            const x = byMinute.get(m.t) || { t: m.t, cpuMax: 0, cpuAvg: 0, mem: 0, heap: 0, lagMaxMs: 0, requests: 0, instances: 0 };
            x.cpuMax = Math.max(x.cpuMax, m.cpuMax); x.cpuAvg = Math.max(x.cpuAvg, m.cpuAvg); x.mem = Math.max(x.mem, m.mem); x.heap = Math.max(x.heap, m.heap);
            x.lagMaxMs = Math.max(x.lagMaxMs, m.lagMaxMs); x.requests += m.requests; x.instances++;
            byMinute.set(m.t, x);
        }
        const minutes = [...byMinute.values()].sort((a, b) => a.t - b.t);
        const instances = insts.map(i => { const m = (i.minutes || [])[(i.minutes || []).length - 1] || null; return { id: i.id, revision: i.revision || '', startedAt: i.startedAt, at: i.at, cpus: i.cpus, memoryMb: i.memoryMb, heapMb: i.heapMb, last: m }; })
            .sort((a, b) => (b.at || 0) - (a.at || 0));
        const problems = [];
        const hot = minutes.filter(m => m.cpuAvg >= LINES.cpu).length;
        if (hot >= 5) problems.push({ kind: 'cpu', text: `CPU at ${Math.round(LINES.cpu * 100)}% or more for ${hot} minutes of the last hour: the instances have no CPU to spare, so emails wait.` });
        const memPeak = Math.max(0, ...minutes.map(m => m.mem)), heapPeak = Math.max(0, ...minutes.map(m => m.heap));
        if (memPeak >= LINES.mem) problems.push({ kind: 'memory', text: `Memory reached ${Math.round(memPeak * 100)}% of the instance's limit: near 100%, Cloud Run stops the instance ("Memory limit exceeded" in its logs) and its emails are retried.` });
        if (heapPeak >= LINES.heap) problems.push({ kind: 'heap', text: `The JavaScript heap reached ${Math.round(heapPeak * 100)}% of its limit: near 100%, Node stops with "heap out of memory".` });
        const lagPeak = Math.max(0, ...minutes.map(m => m.lagMaxMs));
        if (lagPeak >= LINES.lagMs) problems.push({ kind: lagPeak >= LINES.lagBadMs ? 'hang' : 'lag', text: `An instance answered up to ${(lagPeak / 1000).toFixed(1)} s late (its work queue was blocked)${lagPeak >= LINES.lagBadMs ? ': that is a hang, and requests time out' : ''}.` });
        services.push({ role, instances, minutes, problems });
    }
    return { services, lines: LINES, at: nowMs };
}

module.exports = { createResources, resourcesView, cpuLimit, memoryLimit, cpuLimitSource, memoryLimitSource, SAMPLE_MS, HOUR_MINUTES, GONE_MS, LINES };
