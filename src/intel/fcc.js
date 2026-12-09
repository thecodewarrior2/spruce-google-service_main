'use strict';
// (0.6.199) The FCC's unwanted-call complaints (opendata.fcc.gov, "Consumer Complaints Data - Unwanted Calls", no key): the
// business numbers people named in complaints about robocalls, telemarketing and unwanted calls and texts. Once a day the
// hourly job asks the FCC's open-data API for the last DAYS days, already counted per number (one request), and keeps only
// each valid 10-digit number and its count (state fccNumbers), never the complaints' other fields (the caller ID, ZIP code,
// state). Every instance reads it into memory (RELOAD_MS) so the callback rule can ask whether the number an email gives to
// call was named (src/engine/phones.js). What is sent: a date range, nothing from any email.
const { normalize } = require('../engine/phones');

const BASE = 'https://opendata.fcc.gov/resource/vakf-fz8e.json';
const DAYS = 30;
const MAX_NUMBERS = 20000;               // (a state document holds 1 MiB; about 14 bytes a number)
const EVERY_MS = 20 * 60 * 60 * 1000;    // once a day (20 hours: a run a little early doesn't wait another hour)
const RETRY_MS = 3 * 60 * 60 * 1000;     // a failed download is tried again 3 hours later
const RELOAD_MS = 3 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const DOC = 'fccNumbers';
const dayOf = (t) => new Date(t).toISOString().slice(0, 10);

function queryUrl(now) {
    const from = dayOf(now - DAYS * DAY_MS), to = dayOf(now);
    const p = new URLSearchParams({
        $select: 'advertiser_business_phone_number as n, count(*) as c',
        $where: `issue_date >= '${from}T00:00:00' AND issue_date < '${to}T00:00:00' AND length(advertiser_business_phone_number) >= 10`,
        $group: 'advertiser_business_phone_number',
        $order: 'c DESC',
        $limit: String(MAX_NUMBERS)
    });
    return `${BASE}?${p}`;
}
// [{ n, c }] → Map(number → count): valid numbers only (two spellings of one number added up).
function countsOf(rows) {
    const m = new Map();
    for (const r of Array.isArray(rows) ? rows : []) {
        const n = normalize(String((r && r.n) || ''));
        const c = Math.max(0, Math.min(1e6, Math.floor(Number(r && r.c) || 0)));
        if (n && c) m.set(n, (m.get(n) || 0) + c);
    }
    return m;
}
const encode = (m) => [...m].map(([n, c]) => `${n}:${c}`).join(',');
function decode(s) {
    const m = new Map();
    for (const p of String(s || '').split(',')) { const [n, c] = p.split(':'); if (/^\d{10}$/.test(n)) m.set(n, Number(c) || 1); }
    return m;
}

function createFcc({ http, store, now = () => Date.now(), log = console }) {
    let map = new Map(), loadedAt = 0, loading = null;
    async function load() {
        const doc = await store.getState(DOC);
        map = decode(doc && doc.s); loadedAt = now();
    }
    // (number) → { count, days } or null, after the numbers were read (again) if due.
    async function lookupFn() {
        if (!loadedAt || now() - loadedAt >= RELOAD_MS) {
            if (!loading) loading = load().catch(e => { log.error && log.error('FCC numbers:', String(e.message || e).slice(0, 200)); }).finally(() => { loading = null; });
            await loading;
        }
        return lookup;
    }
    function lookup(n) {
        const d = normalize(String(n || ''));
        const c = d ? map.get(d) : 0;
        return c ? { count: c, days: DAYS } : null;
    }
    // The hourly job: the download, if due.
    async function step({ force = false } = {}) {
        const doc = (await store.getState(DOC).catch(() => null)) || {};
        const t = now();
        if (!force && doc.at && t - doc.at < EVERY_MS) return null;
        if (!force && doc.triedAt && doc.error && t - doc.triedAt < RETRY_MS) return null;
        let rows;
        try {
            const res = await http.request(queryUrl(t), { headers: { accept: 'application/json' }, maxBytes: 4 * 1024 * 1024 }, 30000);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            rows = await res.json();
            if (!Array.isArray(rows)) throw new Error('not a list');
        } catch (e) {
            const error = String(e.message || e).slice(0, 200);
            await store.setState(DOC, Object.assign({}, doc, { triedAt: t, error })).catch(() => {});
            return { error };
        }
        const m = countsOf(rows);
        await store.setState(DOC, { s: encode(m), at: t, triedAt: t, error: null, numbers: m.size, days: DAYS });
        loadedAt = 0;   // read again at the next lookup
        return { numbers: m.size };
    }
    async function status() {
        const doc = (await store.getState(DOC).catch(() => null)) || {};
        return { days: DAYS, at: doc.at || null, numbers: doc.numbers || 0, error: doc.error || null, triedAt: doc.triedAt || null };
    }
    return { lookup, lookupFn, step, status, load };
}

module.exports = { createFcc, countsOf, queryUrl, DAYS };
