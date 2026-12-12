'use strict';
// (0.6.237) The Tranco list (tranco-list.eu, no key; research by KU Leuven and others: a ranking of the most visited sites,
// averaged over 30 days from several providers so it is hard to game). Once a day the hourly job asks for the latest list's
// ID, then downloads its top TOP domains (two requests, about 2 MB) and keeps them, in rank order and gzipped, in the store
// (blob tranco). Every instance reads them into memory (RELOAD_MS) so the new-storefront sign (src/engine/commerce.js) can
// ask whether a shop's domain is among the most visited sites: one that is never counts as a new shop. What is sent: nothing
// from any email (two fixed addresses).
const zlib = require('zlib');

const ID_URL = 'https://tranco-list.eu/top-1m-id';
const listUrl = (id) => `https://tranco-list.eu/download/${encodeURIComponent(id)}/${TOP}`;
const TOP = 100000;
const MIN_ENTRIES = 50000;               // fewer: a broken answer, the last good list is kept
const EVERY_MS = 20 * 60 * 60 * 1000;    // once a day
const RETRY_MS = 3 * 60 * 60 * 1000;
const RELOAD_MS = 6 * 60 * 60 * 1000;
const BLOB = 'tranco';
const DOC = 'trancoList';
const DOMAIN_RE = /^(?=.{3,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// "rank,domain" lines → the domains in rank order (valid names only, each once, at most TOP).
function domainsOf(text) {
    const out = [], seen = new Set();
    for (const line of String(text || '').split('\n')) {
        const d = String(line.split(',')[1] || '').trim().toLowerCase().replace(/\.+$/, '');
        if (!DOMAIN_RE.test(d) || seen.has(d)) continue;
        seen.add(d); out.push(d);
        if (out.length >= TOP) break;
    }
    return out;
}

function createTranco({ http, store, now = () => Date.now(), log = console }) {
    let rank = new Map(), loadedAt = 0, loading = null;
    async function load() {
        const b = await store.getBlob(BLOB);
        const m = new Map();
        if (b && b.bytes) zlib.gunzipSync(b.bytes).toString('utf8').split('\n').forEach((d, i) => { if (d) m.set(d, i + 1); });
        rank = m; loadedAt = now();
    }
    // (domain) → its rank (1 = most visited) or null, after the list was read (again) if due.
    async function lookupFn() {
        if (!loadedAt || now() - loadedAt >= RELOAD_MS) {
            if (!loading) loading = load().catch(e => { loadedAt = now(); log.error && log.error('Tranco list:', String(e.message || e).slice(0, 200)); }).finally(() => { loading = null; });
            await loading;
        }
        return lookup;
    }
    function lookup(domain) { return rank.get(String(domain || '').toLowerCase().replace(/\.+$/, '')) || null; }
    // The hourly job: the download, if due.
    async function step({ force = false } = {}) {
        const doc = (await store.getState(DOC).catch(() => null)) || {};
        const t = now();
        if (!force && doc.at && t - doc.at < EVERY_MS) return null;
        if (!force && doc.triedAt && doc.error && t - doc.triedAt < RETRY_MS) return null;
        let id, domains;
        try {
            const r1 = await http.request(ID_URL, { maxBytes: 1024 }, 15000);
            if (!r1.ok) throw new Error(`HTTP ${r1.status}`);
            id = String(await r1.text()).trim();
            if (!/^[A-Z0-9]{3,12}$/i.test(id)) throw new Error('no list ID');
            const r2 = await http.request(listUrl(id), { maxBytes: 4 * 1024 * 1024 }, 45000);
            if (!r2.ok) throw new Error(`HTTP ${r2.status}`);
            domains = domainsOf(await r2.text());
            if (domains.length < MIN_ENTRIES) throw new Error(`only ${domains.length} domains`);
        } catch (e) {
            const error = String(e.message || e).slice(0, 200);
            await store.setState(DOC, Object.assign({}, doc, { triedAt: t, error })).catch(() => {});
            return { error };
        }
        await store.putBlob(BLOB, zlib.gzipSync(domains.join('\n')), { updated: t, count: domains.length, id });
        await store.setState(DOC, { at: t, triedAt: t, error: null, id, domains: domains.length });
        loadedAt = 0;
        return { id, domains: domains.length };
    }
    async function status() {
        const doc = (await store.getState(DOC).catch(() => null)) || {};
        return { top: TOP, at: doc.at || null, id: doc.id || null, domains: doc.domains || 0, error: doc.error || null, triedAt: doc.triedAt || null };
    }
    return { lookup, lookupFn, step, status, load };
}

module.exports = { createTranco, domainsOf, listUrl, ID_URL, TOP };
