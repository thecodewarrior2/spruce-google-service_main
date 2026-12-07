'use strict';
// Lumu (0.6.132; optional, off by default: Settings → Lumu): the domains of the district's own open Lumu Defender incidents
// (malicious infrastructure Lumu saw the district's network contact: phishing, malware, command and control, DGA, mining),
// fetched with the admin's Lumu Defender API key and matched like the phishing lists (src/intel/feeds.js: the `extra`
// lists). A domain Lumu adds is looked for in mail already delivered (pipeline.js recheckFromLists), so an email whose
// link someone clicked, and Lumu caught, is found in every mailbox.
//
// Fetched at most every LUMU_EVERY_MS for the whole district (pipeline.js lumuStep: after Gmail's notifications and with
// the hourly job, so no Cloud Scheduler job of its own). What is sent to Lumu: the key and the page asked for, nothing
// about any email. Lumu's Defender API: POST https://defender.lumu.io/api/secops/incidents/open?key=…&page=…&items=…
// (the key in the address, as Lumu requires: made only when the request starts, never written anywhere; errors say only
// the HTTP status). Its answer: { items: [incident], paginationInfo: { page, items, count, next? } }; an incident:
// { id, status, adversaryTypes: ['Phishing', …], incidentType, incidentGroupingFields: { adversary: '<domain>' },
// offendersSamples: [{ type: 'network-location', value: '<domain>' } | { type: 'network-endpoint', … }] }.
// Spam incidents aren't taken: a spam domain isn't phishing. Muted incidents aren't either (an admin decided it isn't a
// threat). (0.6.170) What an incident named is kept after it closes: src/intel/lumu-history.js, until an admin removes it.
const BASE = 'https://defender.lumu.io/api';
const OPEN = (key, page, items) => `${BASE}/secops/incidents/open?key=${encodeURIComponent(key)}&page=${page}&items=${items}`;
const KEY_RE = /^[A-Za-z0-9_-]{20,128}$/;
const PAGE_ITEMS = 100;
const MAX_PAGES = 30;                      // 3,000 open incidents at most per fetch
const LUMU_EVERY_MS = 10 * 60 * 1000;
// The adversary types taken: Lumu's names for malicious infrastructure (its docs: these all fall under the incident type
// "malicious-infrastructure"). Spam, logins, brute force, scans and anonymizers are about something else.
const TAKEN = new Set(['phishing', 'malware', 'c2c', 'dga', 'mining']);

// (0.6.170) One page's incidents → what they name: [{ value, kind: 'domain' | 'ip', id, types, open }]. The adversary
// (incidentGroupingFields.adversary) and each "network-location" offender: a domain, or a server's address (with or without
// its port). Never a "network-endpoint" offender: that is the district's own device that made the contact (its endpoint_ip),
// not the adversary. Only malicious infrastructure (TAKEN); muted incidents never (an admin decided it isn't a threat);
// closed ones only when asked (the history's look back, lumuBackfill).
function lumuIndicators(json, { closed = false } = {}) {
    const R = require('../engine/route');
    const out = [];
    for (const inc of (json && Array.isArray(json.items) ? json.items : [])) {
        if (!inc) continue;
        const status = inc.status ? String(inc.status).toLowerCase() : 'open';
        if (status !== 'open' && !(closed && status === 'closed')) continue;
        const types = (Array.isArray(inc.adversaryTypes) ? inc.adversaryTypes : []).map(t => String(t).toLowerCase());
        if (!types.some(t => TAKEN.has(t))) continue;
        const kept = types.filter(t => TAKEN.has(t));
        const take = (v) => {
            const x = String(v || '').trim().replace(/^\[|\](:\d+)?$/g, '');
            const bare = R.isIpv4(x.replace(/:\d+$/, '')) ? x.replace(/:\d+$/, '') : x.toLowerCase();
            if (R.isIpv4(bare) || R.isIpv6(bare)) { out.push({ value: bare, kind: 'ip', id: inc.id ? String(inc.id) : '', types: kept, open: status === 'open' }); return; }
            const d = x.toLowerCase().replace(/:\d+$/, '').replace(/\.+$/, '');
            if (d && d.includes('.')) out.push({ value: d, kind: 'domain', id: inc.id ? String(inc.id) : '', types: kept, open: status === 'open' });
        };
        const g = inc.incidentGroupingFields || {};
        if (typeof g.adversary === 'string') take(g.adversary);
        for (const o of Array.isArray(inc.offendersSamples) ? inc.offendersSamples : []) if (o && o.type === 'network-location' && typeof o.value === 'string') take(o.value);
    }
    return out;
}
// One page's open incidents → the domains to list (lower case; feeds.js checks each is a real domain and never a protected
// brand's, cloud storage or a link wrapper).
function lumuDomains(json) { return [...new Set(lumuIndicators(json).filter(x => x.kind === 'domain').map(x => x.value))]; }
// (0.6.145) One page's open incidents → the server addresses to list, for the servers an email passed through (src/engine/
// route.js, src/engine/header-intel.js). feeds.js keeps real, public ones.
function lumuIps(json) { return [...new Set(lumuIndicators(json).filter(x => x.kind === 'ip').map(x => x.value))]; }
const hasNext = (json) => !!(json && json.paginationInfo && (json.paginationInfo.next || (Array.isArray(json.items) && json.items.length >= PAGE_ITEMS)));

// (0.6.170) The history's one look back: the incidents of the last BACKFILL_DAYS (Lumu answers at most 180 days back, and at
// most 31 days per question), open or closed, so what was closed before the history existed is kept too. Asked once; a
// failure is tried again after a day. ALL(key, page, items) with { fromDate, toDate, status: ['open', 'closed'] }.
const ALL = (key, page, items) => `${BASE}/secops/incidents/all?key=${encodeURIComponent(key)}&page=${page}&items=${items}`;
const BACKFILL_DAYS = 175, BACKFILL_WINDOW_DAYS = 30, BACKFILL_PAGES = 10, BACKFILL_RETRY_MS = 24 * 60 * 60 * 1000;
async function lumuBackfill({ http, key: k, history, now = () => Date.now() }) {
    const prev = await history.backfillState();
    if (prev && (prev.done || (prev.at && now() - prev.at < BACKFILL_RETRY_MS))) return null;
    const DAY = 24 * 60 * 60 * 1000;
    const found = [];
    try {
        for (let end = now(), back = 0; back < BACKFILL_DAYS; back += BACKFILL_WINDOW_DAYS, end -= BACKFILL_WINDOW_DAYS * DAY) {
            const start = end - Math.min(BACKFILL_WINDOW_DAYS, BACKFILL_DAYS - back) * DAY;
            const body = JSON.stringify({ fromDate: new Date(start).toISOString(), toDate: new Date(end).toISOString(), status: ['open', 'closed'] });
            for (let page = 1; page <= BACKFILL_PAGES; page++) {
                const res = await http.request(ALL(k, page, PAGE_ITEMS), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body }, 30000);
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const json = await res.json();
                found.push(...lumuIndicators(json, { closed: true }));
                if (!hasNext(json)) break;
            }
        }
    } catch (e) {
        await history.setBackfill({ at: now(), error: String(e.message || e).replace(/https?:\/\/\S+/g, '(its address)').slice(0, 120) });
        return { error: true };
    }
    // (open ones are in the regular fetch too; full: false, so this doesn't mark anything no longer open)
    const r = await history.merge(found, { full: false });
    await history.setBackfill({ at: now(), done: true, found: new Set(found.map(x => x.value)).size });
    return r;
}

// The list, for feeds.js: on only when Lumu is turned on (cfg.lumu, a policy setting) and a key is saved (keys:
// src/intel/apikey.js). Every page of open incidents, as one answer for feeds.js (a fake response: ok, status, text()).
// (0.6.170) With the history (src/intel/lumu-history.js): what the open incidents name is added to it, and the lists are
// everything it holds that an admin hasn't removed; fetchWith({ storedOnly }) answers from the history without asking Lumu
// (after an admin removes or puts back an entry).
function lumuFeeds({ cfg, key, http, history = null, now = () => Date.now() }) {
    const enabled = async () => !!cfg.lumu && !!(await key.get().catch(() => null));
    // (0.6.145) One fetch of every page serves both lists (domains, and server addresses): the second asks within a minute.
    let shared = null;
    const fetchAll = async ({ storedOnly = false } = {}) => {
        if (storedOnly && history) { const l = await history.lists(); return { domains: l.domains, ips: l.ips }; }
        if (shared && Date.now() - shared.at < 60 * 1000) return shared.p;
        const p = (async () => {
            const k = await key.get();
            const found = [];
            for (let page = 1; page <= MAX_PAGES; page++) {
                const res = await http.request(OPEN(k, page, PAGE_ITEMS), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{}' }, 30000);
                if (!res.ok) { await key.noteResult(false, `HTTP ${res.status}${res.status === 401 ? ': the key was refused' : res.status === 403 ? ': the plan doesn\'t include the API' : ''}`).catch(() => {}); return { res }; }
                const json = await res.json();
                found.push(...lumuIndicators(json));
                if (!hasNext(json)) break;
            }
            await key.noteResult(true, null).catch(() => {});
            if (!history) return { domains: [...new Set(found.filter(x => x.kind === 'domain').map(x => x.value))], ips: [...new Set(found.filter(x => x.kind === 'ip').map(x => x.value))] };
            await history.merge(found);
            await lumuBackfill({ http, key: k, history, now }).catch(() => null);
            const l = await history.lists();
            return { domains: l.domains, ips: l.ips };
        })();
        shared = { at: Date.now(), p };
        p.catch(() => { shared = null; });
        return p;
    };
    const answer = (which) => async (o = {}) => { const r = await fetchAll(o); if (r.res) return r.res; const text = r[which].join('\n'); return { ok: true, status: 200, text: async () => text }; };
    const fetchWith = answer('domains');
    // (minEntries 0: a district with no incident has an empty list, and that is good news; recheckFirst: the first fetch's
    // domains are looked for in delivered mail too, as they are the district's own incidents; frequent: fetched every
    // LUMU_EVERY_MS, so a failure is an event once, not every ten minutes; headers (0.6.170): matched against every domain and
    // server address in an email's headers too, src/engine/header-intel.js)
    return [{ id: 'lumu', name: 'Lumu incidents', kind: 'domain', home: 'https://portal.lumu.io/', confidence: 'list', optional: 'lumu', headers: true,
        license: 'your district\'s own Lumu Defender data (no AI training)', minEntries: 0, recheckFirst: true, frequent: true,
        minIntervalMs: LUMU_EVERY_MS - 60 * 1000, enabled, fetchWith },
    // (0.6.145) The same incidents' server addresses, for the servers an email passed through (src/engine/route.js, header-intel.js).
    { id: 'lumuips', name: 'Lumu incidents (server addresses)', kind: 'ip', home: 'https://portal.lumu.io/', confidence: 'list', optional: 'lumu', headers: true,
        license: 'your district\'s own Lumu Defender data (no AI training)', minEntries: 0, recheckFirst: true, frequent: true,
        minIntervalMs: LUMU_EVERY_MS - 60 * 1000, enabled, fetchWith: answer('ips') }];
}

// A key tried with Lumu: the smallest question (one open incident).
async function testLumuKey(http, key) {
    let res;
    try { res = await http.request(OPEN(key, 1, 1), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{}' }, 15000); }
    catch (e) { return { ok: false, why: 'Lumu couldn\'t be reached.', fix: 'Try again in a minute.' }; }
    if (res.status === 401) return { ok: false, why: 'Lumu refused this key.', fix: 'Copy the company key again from the Lumu Portal (Integrations, or the Defender menu).' };
    if (res.status === 403) return { ok: false, why: 'Lumu accepted the key, but your Lumu plan doesn\'t include the Defender API.', fix: 'The API comes with Lumu Defender; ask Lumu.' };
    if (!res.ok) return { ok: false, why: `Lumu answered HTTP ${res.status}.`, fix: 'Try again later.' };
    return { ok: true };
}

module.exports = { lumuFeeds, testLumuKey, lumuDomains, lumuIps, lumuIndicators, lumuBackfill, KEY_RE, OPEN, ALL, LUMU_EVERY_MS, BASE, BACKFILL_DAYS };
