'use strict';
// (0.6.199) The FTC's Do Not Call complaints: the business numbers people reported as unwanted callers, from the
// FTC's own API (api.ftc.gov, with a free api.data.gov key an admin saves on Settings → FTC reported numbers; kept in
// Secret Manager by src/intel/apikey.js). The hourly job downloads each past day once, page by page within its time
// (the next run continues), and keeps only each valid 10-digit company number and how many times it was reported that
// day (state ftc-YYYY-MM-DD), never the complaint's other fields (the consumer's city and state, the subject). Every
// instance reads the last DAYS days into memory (RELOAD_MS) so the callback rule can ask, without a request, whether
// the number an email gives to call was reported (src/engine/phones.js). What is sent: the key and a date, nothing
// from any email.
const { normalize } = require('../engine/phones');

const BASE = 'https://api.ftc.gov/v0/dnc-complaints';
const PAGE = 50;                 // the API's most per page
const MAX_OFFSET = 9950;         // (the API pages no further; a day with more is kept as far as it goes)
const DAYS = 30;
const RELOAD_MS = 3 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const KEY_RE = /^[A-Za-z0-9]{40}$/;   // api.data.gov keys
const docOf = (day) => `ftc-${day}`;
const dayOf = (t) => new Date(t).toISOString().slice(0, 10);

const pageUrl = (key, day, offset) => `${BASE}?api_key=${encodeURIComponent(key)}&created_date=${day}&items_per_page=${PAGE}&offset=${offset}`;

// The numbers of one page: [digits] (a malformed number is left out).
function pageNumbers(json) {
    const rows = json && Array.isArray(json.data) ? json.data : [];
    const out = [];
    for (const r of rows) {
        const n = normalize(String((r && r.attributes && r.attributes['company-phone-number']) || ''));
        if (n) out.push(n);
    }
    return { numbers: out, rows: rows.length };
}
const encode = (counts) => [...counts].map(([n, c]) => `${n}:${c}`).join(',');
function decode(s) {
    const m = new Map();
    for (const p of String(s || '').split(',')) { const [n, c] = p.split(':'); if (/^\d{10}$/.test(n)) m.set(n, (m.get(n) || 0) + (Number(c) || 1)); }
    return m;
}

async function testFtcKey(http, key) {
    let res;
    try { res = await http.request(pageUrl(key, dayOf(Date.now() - 2 * DAY_MS), 0).replace(`items_per_page=${PAGE}`, 'items_per_page=1'), { headers: { accept: 'application/json' } }, 15000); }
    catch (e) { return { ok: false, why: 'The FTC\'s API couldn\'t be reached.', fix: 'Try again in a minute.' }; }
    if (res.status === 403 || res.status === 401) return { ok: false, why: 'api.data.gov refused this key.', fix: 'Copy the key again from the email api.data.gov sent you (api.data.gov/signup).' };
    if (res.status === 429) return { ok: false, why: 'api.data.gov says this key used its hourly limit.', fix: 'Try again in an hour.' };
    if (!res.ok) return { ok: false, why: `The FTC's API answered HTTP ${res.status}.`, fix: 'Try again later.' };
    return { ok: true };
}

// key: src/intel/apikey.js's ('ftc'); on(): Settings → FTC reported numbers is on.
function createFtc({ http, store, key, on = () => true, now = () => Date.now(), log = console }) {
    let map = new Map(), loadedAt = 0, loading = null;

    async function load() {
        const t = now(), m = new Map();
        const days = [];
        for (let i = 1; i <= DAYS; i++) days.push(dayOf(t - i * DAY_MS));
        const docs = await Promise.all(days.map(d => store.getState(docOf(d)).catch(() => null)));
        for (const doc of docs) for (const [n, c] of decode(doc && doc.s)) m.set(n, (m.get(n) || 0) + c);
        map = m; loadedAt = t;
    }
    // The lookup, after the numbers were read (again) if due: (number) → { count, days } or null.
    async function lookupFn() {
        if (!on()) return null;
        if (!loadedAt || now() - loadedAt >= RELOAD_MS) {
            if (!loading) loading = load().catch(e => { log.error && log.error('FTC numbers:', String(e.message || e).slice(0, 200)); }).finally(() => { loading = null; });
            await loading;
        }
        return lookup;
    }
    function lookup(n) {
        const d = normalize(String(n || ''));
        const c = d ? map.get(d) : 0;
        return c ? { count: c, days: DAYS } : null;
    }

    // The hourly job: the most recent past day not yet complete first, then older ones; at most budgetMs.
    async function step({ budgetMs = 20000 } = {}) {
        if (!on()) return null;
        const k = await key.get();
        if (!k) return { skipped: 'no key saved' };
        const start = Date.now(), t = now();
        const out = { pages: 0, numbers: 0, daysDone: [] };
        for (let i = 1; i <= DAYS && Date.now() - start < budgetMs; i++) {
            const day = dayOf(t - i * DAY_MS);
            const doc = (await store.getState(docOf(day)).catch(() => null)) || {};
            if (doc.done) continue;
            const counts = decode(doc.s);
            let offset = Number(doc.offset) || 0, done = false;
            while (Date.now() - start < budgetMs) {
                let res;
                try { res = await http.request(pageUrl(k, day, offset), { headers: { accept: 'application/json' } }, 15000); }
                catch (e) { out.error = String(e.message || e).slice(0, 200); break; }
                if (res.status === 401 || res.status === 403) { await key.noteResult(false, `HTTP ${res.status}`); out.error = `refused (HTTP ${res.status})`; break; }
                if (!res.ok) { out.error = `HTTP ${res.status}`; break; }
                const p = pageNumbers(await res.json());
                for (const n of p.numbers) counts.set(n, (counts.get(n) || 0) + 1);
                out.pages++; out.numbers += p.numbers.length;
                offset += PAGE;
                if (p.rows < PAGE || offset > MAX_OFFSET) { done = true; break; }
            }
            await store.setState(docOf(day), { s: encode(counts), offset, done, at: now() });
            if (done) out.daysDone.push(day);
            if (out.error) break;
        }
        if (!out.error && out.pages) await key.noteResult(true, null);
        // older than the window: removed
        for (let i = DAYS + 1; i <= DAYS + 7; i++) await store.setState(docOf(dayOf(t - i * DAY_MS)), null).catch(() => {});
        if (out.daysDone.length) loadedAt = 0;   // read again at the next lookup
        return out;
    }
    async function status() {
        const t = now();
        let complete = 0, numbers = 0, at = null;
        for (let i = 1; i <= DAYS; i++) {
            const doc = await store.getState(docOf(dayOf(t - i * DAY_MS))).catch(() => null);
            if (doc && doc.done) complete++;
            if (doc && doc.at && (!at || doc.at > at)) at = doc.at;   // (0.6.211) the last download, for Settings → About
            if (doc && doc.s) numbers += decode(doc.s).size;
        }
        return { days: DAYS, complete, numbers, at };
    }
    return { lookup, lookupFn, step, status, load };
}

module.exports = { createFtc, testFtcKey, pageNumbers, KEY_RE, DAYS, PAGE };
