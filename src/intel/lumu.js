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
// Spam incidents aren't taken: a spam domain isn't phishing. Muted and closed incidents aren't either (an admin decided).
const BASE = 'https://defender.lumu.io/api';
const OPEN = (key, page, items) => `${BASE}/secops/incidents/open?key=${encodeURIComponent(key)}&page=${page}&items=${items}`;
const KEY_RE = /^[A-Za-z0-9_-]{20,128}$/;
const PAGE_ITEMS = 100;
const MAX_PAGES = 30;                      // 3,000 open incidents at most per fetch
const LUMU_EVERY_MS = 10 * 60 * 1000;
// The adversary types taken: Lumu's names for malicious infrastructure (its docs: these all fall under the incident type
// "malicious-infrastructure"). Spam, logins, brute force, scans and anonymizers are about something else.
const TAKEN = new Set(['phishing', 'malware', 'c2c', 'dga', 'mining']);

// One page's incidents → the domains to list (lower case; feeds.js checks each is a real domain and never a protected
// brand's, cloud storage or a link wrapper).
function lumuDomains(json) {
    const out = [];
    for (const inc of (json && Array.isArray(json.items) ? json.items : [])) {
        if (!inc || (inc.status && String(inc.status).toLowerCase() !== 'open')) continue;
        const types = (Array.isArray(inc.adversaryTypes) ? inc.adversaryTypes : []).map(t => String(t).toLowerCase());
        if (!types.some(t => TAKEN.has(t))) continue;
        const g = inc.incidentGroupingFields || {};
        if (typeof g.adversary === 'string') out.push(g.adversary);
        for (const o of Array.isArray(inc.offendersSamples) ? inc.offendersSamples : []) if (o && o.type === 'network-location' && typeof o.value === 'string') out.push(o.value);
    }
    return [...new Set(out.map(d => d.trim().toLowerCase().replace(/\.+$/, '')).filter(Boolean))];
}
// (0.6.145) One page's incidents → the server addresses to list: an adversary or an offender that is an IP address (with or
// without its port), for the server that delivered an email to Gmail (src/engine/route.js). feeds.js keeps real, public ones.
function lumuIps(json) {
    const R = require('../engine/route');
    const out = [];
    const take = (v) => { const x = String(v || '').trim().replace(/^\[|\](:\d+)?$/g, ''); const ip = R.isIpv4(x.replace(/:\d+$/, '')) ? x.replace(/:\d+$/, '') : x.toLowerCase(); if (R.isIpv4(ip) || R.isIpv6(ip)) out.push(ip); };
    for (const inc of (json && Array.isArray(json.items) ? json.items : [])) {
        if (!inc || (inc.status && String(inc.status).toLowerCase() !== 'open')) continue;
        const types = (Array.isArray(inc.adversaryTypes) ? inc.adversaryTypes : []).map(t => String(t).toLowerCase());
        if (!types.some(t => TAKEN.has(t))) continue;
        const g = inc.incidentGroupingFields || {};
        take(g.adversary);
        for (const o of Array.isArray(inc.offendersSamples) ? inc.offendersSamples : []) if (o && typeof o.value === 'string') take(o.value);
    }
    return [...new Set(out)];
}
const hasNext = (json) => !!(json && json.paginationInfo && (json.paginationInfo.next || (Array.isArray(json.items) && json.items.length >= PAGE_ITEMS)));

// The list, for feeds.js: on only when Lumu is turned on (cfg.lumu, a policy setting) and a key is saved (keys:
// src/intel/apikey.js). Every page of open incidents, as one answer for feeds.js (a fake response: ok, status, text()).
function lumuFeeds({ cfg, key, http }) {
    const enabled = async () => !!cfg.lumu && !!(await key.get().catch(() => null));
    // (0.6.145) One fetch of every page serves both lists (domains, and server addresses): the second asks within a minute.
    let shared = null;
    const fetchAll = async () => {
        if (shared && Date.now() - shared.at < 60 * 1000) return shared.p;
        const p = (async () => {
            const k = await key.get();
            const domains = new Set(), ips = new Set();
            for (let page = 1; page <= MAX_PAGES; page++) {
                const res = await http.request(OPEN(k, page, PAGE_ITEMS), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{}' }, 30000);
                if (!res.ok) { await key.noteResult(false, `HTTP ${res.status}${res.status === 401 ? ': the key was refused' : res.status === 403 ? ': the plan doesn\'t include the API' : ''}`).catch(() => {}); return { res }; }
                const json = await res.json();
                for (const d of lumuDomains(json)) domains.add(d);
                for (const ip of lumuIps(json)) ips.add(ip);
                if (!hasNext(json)) break;
            }
            await key.noteResult(true, null).catch(() => {});
            return { domains: [...domains], ips: [...ips] };
        })();
        shared = { at: Date.now(), p };
        p.catch(() => { shared = null; });
        return p;
    };
    const answer = (which) => async () => { const r = await fetchAll(); if (r.res) return r.res; const text = r[which].join('\n'); return { ok: true, status: 200, text: async () => text }; };
    const fetchWith = answer('domains');
    // (minEntries 0: a district with no open incident has an empty list, and that is good news; recheckFirst: the
    // first fetch's domains are looked for in delivered mail too, as they are the district's own incidents; frequent:
    // fetched every LUMU_EVERY_MS, so a failure is an event once, not every ten minutes)
    return [{ id: 'lumu', name: 'Lumu incidents', kind: 'domain', home: 'https://portal.lumu.io/', confidence: 'list', optional: 'lumu',
        license: 'your district\'s own Lumu Defender data (no AI training)', minEntries: 0, recheckFirst: true, frequent: true,
        minIntervalMs: LUMU_EVERY_MS - 60 * 1000, enabled, fetchWith },
    // (0.6.145) The same incidents' server addresses, for the server that delivered an email to Gmail (src/engine/route.js).
    { id: 'lumuips', name: 'Lumu incidents (server addresses)', kind: 'ip', home: 'https://portal.lumu.io/', confidence: 'list', optional: 'lumu',
        license: 'your district\'s own Lumu Defender data (no AI training)', minEntries: 0, frequent: true,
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

module.exports = { lumuFeeds, testLumuKey, lumuDomains, lumuIps, KEY_RE, OPEN, LUMU_EVERY_MS, BASE };
