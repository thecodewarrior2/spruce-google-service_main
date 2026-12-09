'use strict';
// (0.6.194) Health → Resources → Firestore reads: what reads the database, so the biggest cost can be found (Firestore reads
// were half of a district's bill). Each instance counts the documents its reads return, by source: the request it was
// serving (the route's shape, as the slowest requests show it: "POST /pubsub", "GET /api/overview", "POST /tasks/sync-feeds")
// and the store's method that read (getUser, listRecords…). Work a request started that goes on after it (a cache refresh)
// counts for that request.
//
// Billed as Firestore bills them: a document read is one, a query that returns nothing is one, a count is one per 1,000
// documents counted (at least one). Counted in memory, and added to the day's totals (state/reads-<day>, increments) every
// FLUSH_MS and when the instance stops: one write per instance every 10 minutes at most, and no read. Nothing about any email
// or person is kept: only route shapes, method names and numbers.
const { AsyncLocalStorage } = require('async_hooks');

const FLUSH_MS = 10 * 60 * 1000;
const MAX_SOURCES = 400;           // (a route shape that varies can't grow it without end)
const KEEP_DAYS = 7;
const als = new AsyncLocalStorage();
let counts = new Map();            // "role|route|method" → { docs, calls }
let role = 'all';

function setRole(r) { role = String(r || 'all'); }
// The request a piece of work serves (server.js, for each request).
function inRequest(route, fn) { return als.run({ route: String(route || '').slice(0, 120), method: '' }, fn); }
// The store's method a read belongs to (store/firestore.js wraps each method).
function inMethod(method, fn) {
    const cur = als.getStore();
    if (cur && cur.method) return fn();   // the outer method counts (setState reading inside a transaction…)
    return als.run({ route: cur ? cur.route : '', method }, fn);
}
function add(docs) {
    const ctx = als.getStore() || {};
    const key = `${role}|${ctx.route || '(no request: start-up or a timer)'}|${ctx.method || '(other)'}`;
    let c = counts.get(key);
    if (!c) {
        if (counts.size >= MAX_SOURCES) { const k = `${role}|(other sources)|(other)`; c = counts.get(k) || { docs: 0, calls: 0 }; counts.set(k, c); }
        else { c = { docs: 0, calls: 0 }; counts.set(key, c); }
    }
    c.docs += Math.max(1, Math.round(docs)); c.calls++;
}
// What a read returned, counted as billed.
function counted(result) {
    try {
        if (!result) return add(1);
        if (Array.isArray(result)) return add(result.length || 1);                      // getAll
        if (typeof result.size === 'number' && Array.isArray(result.docs)) return add(result.size || 1);   // a query
        if (typeof result.data === 'function' && 'exists' in result) return add(1);      // a document
        if (typeof result.data === 'function') { const d = result.data() || {}; const n = Number(d.count); return add(Number.isFinite(n) ? Math.ceil(n / 1000) || 1 : 1); }   // a count
        return add(1);
    } catch (e) { /* never in the way */ }
}
// Wraps the Firestore client's reads (once): getAll (documents), queries, counts, and reads in transactions.
let patched = false;
function patchFirestore(lib) {
    if (patched || !lib) return;
    patched = true;
    const wrap = (proto, name) => {
        if (!proto || typeof proto[name] !== 'function') return;
        const orig = proto[name];
        proto[name] = function (...a) { const p = orig.apply(this, a); return p && typeof p.then === 'function' ? p.then(r => { counted(r); return r; }) : p; };
    };
    // (A document's get goes through Firestore.getAll: counted there, once.)
    wrap(lib.Query && lib.Query.prototype, 'get');
    // (AggregateQuery isn't exported: its prototype is wrapped the first time a count is made.)
    if (lib.Query && typeof lib.Query.prototype.count === 'function') {
        const origCount = lib.Query.prototype.count; let aggDone = false;
        lib.Query.prototype.count = function (...a) { const agg = origCount.apply(this, a); if (!aggDone && agg) { aggDone = true; wrap(Object.getPrototypeOf(agg), 'get'); } return agg; };
    }
    wrap(lib.Firestore && lib.Firestore.prototype, 'getAll');
    wrap(lib.Transaction && lib.Transaction.prototype, 'get');
    wrap(lib.Transaction && lib.Transaction.prototype, 'getAll');
}
// The store's methods, each run as its own source (its name).
function wrapStore(store) {
    const proto = Object.getPrototypeOf(store);
    for (const name of Object.getOwnPropertyNames(proto)) {
        const desc = Object.getOwnPropertyDescriptor(proto, name);   // (only methods: a getter is left alone, not called)
        if (name === 'constructor' || !desc || typeof desc.value !== 'function') continue;
        const orig = store[name];
        store[name] = function (...a) { return inMethod(name, () => orig.apply(this, a)); };
    }
    return store;
}
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
// The counts so far, taken (the next ones start from nothing).
function take() { const out = counts; counts = new Map(); return out; }
// Adds what this instance counted to the day's totals in the store (store.addReadCounts: increments).
async function flush(store, now = Date.now()) {
    if (!store || typeof store.addReadCounts !== 'function' || !counts.size) return 0;
    const got = take();
    const rows = [...got].map(([k, v]) => { const [r, route, method] = k.split('|'); return { role: r, route, method, docs: v.docs, calls: v.calls }; });
    try { await store.addReadCounts(dayOf(now), rows); }
    catch (e) { for (const [k, v] of got) { const c = counts.get(k) || { docs: 0, calls: 0 }; c.docs += v.docs; c.calls += v.calls; counts.set(k, c); } throw e; }
    return rows.length;
}
let timer = null;
function start(store, { log = console } = {}) {
    if (timer) return;
    timer = setInterval(() => { flush(store).catch(e => log.error('read counts:', e)); }, FLUSH_MS);
    timer.unref();
}
// The page's view: the last KEEP_DAYS days' totals (each { day, rows }), by source, the largest first.
function readsView(days, nowMs = Date.now()) {
    const today = dayOf(nowMs);
    const sum = (list) => {
        const m = new Map();
        for (const r of list) { const k = `${r.role}|${r.route}|${r.method}`; const c = m.get(k) || { role: r.role, route: r.route, method: r.method, docs: 0, calls: 0 }; c.docs += r.docs || 0; c.calls += r.calls || 0; m.set(k, c); }
        const rows = [...m.values()].sort((a, b) => b.docs - a.docs);
        const total = rows.reduce((a, r) => a + r.docs, 0);
        return { total, rows: rows.map(r => Object.assign(r, { share: total ? r.docs / total : 0 })) };
    };
    const all = (days || []).filter(d => d && Array.isArray(d.rows));
    const todayRows = all.filter(d => d.day === today).flatMap(d => d.rows);
    return { today: sum(todayRows), week: sum(all.flatMap(d => d.rows)), days: all.map(d => ({ day: d.day, total: d.rows.reduce((a, r) => a + (r.docs || 0), 0) })).sort((a, b) => (a.day < b.day ? -1 : 1)), flushMinutes: FLUSH_MS / 60000 };
}

module.exports = { setRole, inRequest, inMethod, add, counted, patchFirestore, wrapStore, flush, start, take, readsView, dayOf, FLUSH_MS, KEEP_DAYS };
