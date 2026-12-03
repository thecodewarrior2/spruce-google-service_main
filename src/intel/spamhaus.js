'use strict';
// Spamhaus's free Data Query Service (0.5.37; optional, off by default: Settings → Spamhaus). For each email,
// its sender's domain and its link sites (full host names: Spamhaus lists some abused sites by host name), at
// most 6 an email, never the organization's own or the big brands', are looked up with the admin's DQS key
// (a 26-character code) in two of Spamhaus's DNS zones (docs.spamhaus.com, "DQS queries"):
//   - DBL, the Domain Blocklist: <name>.<key>.dbl.dq.spamhaus.net answers 127.0.1.x when listed. Spamhaus's
//     advice: block on the codes under 100 (phishing, malware, botnet control; low reputation), only score
//     those from 100 (a legitimate site being abused);
//   - ZRD, Zero Reputation Domains: <name>.<key>.zrd.dq.spamhaus.net answers 127.0.2.2–127.0.2.24, the
//     hours since Spamhaus first saw the domain, in its first 24 hours: a score, never a block.
// Not listed: no such name (NXDOMAIN). 127.255.255.x is an error (the key disabled or misused, a mistyped
// zone). Only the names are sent, with the key, through the service's own DNS resolver (Cloud Run's): Spamhaus
// allows DQS through shared resolvers, but recommends a dedicated one, as shared ones can be rate-limited; a
// lookup that fails is "not checked", never "clean".
//
// Fair use of a free account (non-commercial small organizations): at most 100,000 lookups a day, consistently.
// The service stops at SPAMHAUS_DAILY_MAX (90,000 by default) for the day, counted for every instance together
// (each name costs 2: DBL and ZRD), and asks each name at most once an hour (a campaign's copies share it).
const dns = require('dns');
const { TtlCache } = require('./http');
const timing = require('../timing');
const crypto = require('crypto');

const KEY_RE = /^[a-z0-9]{20,40}$/i;   // (Spamhaus's are 26 characters)
const ZONES = { dbl: 'dbl.dq.spamhaus.net', zrd: 'zrd.dq.spamhaus.net', zen: 'zen.dq.spamhaus.net' };
const TTL_MS = 60 * 60 * 1000;
// (0.6.77) Answers are also kept in the shared store (cache/sh|…, a one-way hash of the domain) for STALE_OK_MS: used for
// TTL_MS like this instance's own, and by a re-check after an update (staleOk) for the whole STALE_OK_MS.
const STALE_OK_MS = 6 * 60 * 60 * 1000;
const shId = (d) => crypto.createHash('sha256').update(`spruce-sh|${d}`).digest('hex').slice(0, 32);
const PER_EMAIL = 6;
const LINK_SHARE = 0.7;   // (0.6.105) the share of the day's lookups link hosts may use
const QUOTA_READ_MS = 5 * 60 * 1000;
const DBL = {
    '127.0.1.2': { list: 'low reputation', severity: 'spam' }, '127.0.1.4': { list: 'phishing', severity: 'danger' }, '127.0.1.5': { list: 'malware', severity: 'danger' },
    '127.0.1.6': { list: 'botnet control', severity: 'danger' }, '127.0.1.102': { list: 'a legitimate site abused', severity: 'abused' },
    '127.0.1.103': { list: 'an abused redirector', severity: 'abused' }, '127.0.1.104': { list: 'a legitimate site abused for phishing', severity: 'abused' },
    '127.0.1.105': { list: 'a legitimate site abused for malware', severity: 'abused' }, '127.0.1.106': { list: 'a legitimate site abused to host botnet control', severity: 'abused' }
};
// Spamhaus's error answers: the query wasn't accepted (no listing can be read from it).
const ERRORS = { '127.255.255.250': 'the DQS key is disabled', '127.255.255.251': 'the DQS key is being used in a way its terms don\'t allow', '127.255.255.252': 'a mistyped zone name',
    '127.0.1.255': 'a query of an IP address', '127.0.2.255': 'a query of an IP address' };
const errorOf = (ip) => ERRORS[ip] || (/^127\.255\.255\.\d+$/.test(ip) ? `an error from Spamhaus (${ip})` : null);
const REFUSED = 'Spamhaus refused the lookups: its servers don\'t know the key (not synced to all of them yet: a new key can take up to an hour; or disabled, replaced or mistyped)';
const REFUSED_TRIES = 3, TEST_TRIES = 6;
const TEST_DOMAIN = 'dbltest.com';   // Spamhaus's own test entry: always listed in the DBL

const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);

// resolver: { resolve4(name) } (dns.promises' by default; the tests and the demo pass their own).
// retryMs: the pause before a refused lookup is asked again (times the try: 250 ms, 500 ms…).
function createSpamhaus({ cfg, store, resolver = undefined, now = () => Date.now(), log = console, retryMs = 250 }) {
    const r = resolver || new dns.promises.Resolver({ timeout: 3000, tries: 2 });
    const cache = new TtlCache(20000);
    let key = null, count = { day: '', n: 0, flushed: 0, total: 0, readAt: 0 };
    // (0.5.41) Spamhaus's servers answer REFUSED for a key they don't know: not active yet (a new key takes a
    // while), disabled, replaced or mistyped. Cloud Run's resolver passes that on (EREFUSED). A resolver Spamhaus
    // doesn't take queries from gets 127.255.255.x instead (errorOf).
    // A refused lookup is asked again (0.5.42): while a new key reaches Spamhaus's servers (up to about an hour),
    // some know it and some refuse it, and the next try often reaches one that knows it. tries: 3 for an email's
    // lookups, more for Test. Each try is counted toward the day's lookups.
    async function ask(name, { tries = REFUSED_TRIES } = {}) {
        let code = '';
        for (let i = 0; i < tries; i++) {
            if (i) await new Promise(res => setTimeout(res, retryMs * i));
            try { const ips = await r.resolve4(name); if (i) await counted(i); return { ips, tries: i + 1 }; }
            catch (e) {
                code = String((e && e.code) || e).slice(0, 60);
                if (code === 'ENOTFOUND' || code === 'ENODATA') { if (i) await counted(i); return { ips: [], tries: i + 1 }; }
                if (code !== 'EREFUSED') break;
            }
        }
        if (code === 'EREFUSED') { if (tries > 1) await counted(tries - 1); return { error: REFUSED, refused: true }; }
        return { error: `Spamhaus couldn't be reached through the service's DNS resolver (${code})` };
    }
    // The day's lookups, for every instance: this one's, added to the store every 100, and the others' read
    // every 5 minutes.
    async function counted(n) {
        const day = dayOf(now());
        if (count.day !== day) count = { day, n: 0, flushed: 0, total: 0, readAt: 0 };
        count.n += n;
        if (count.n - count.flushed >= 100) { const add = count.n - count.flushed; count.flushed = count.n; await store.incStats(`spamhaus-${day}`, { spamhausQueries: add }).catch(() => {}); }
        if (now() - count.readAt >= QUOTA_READ_MS) {
            count.readAt = now();
            try { const s = await store.getStats(`spamhaus-${day}`, `spamhaus-${day}`); count.total = (s[0] && s[0].spamhausQueries) || 0; } catch (e) { /* the last total */ }
        }
    }
    const usedToday = () => Math.max(count.total + (count.n - count.flushed), count.n);
    async function quota() {
        const day = dayOf(now());
        let total = 0;
        try { const s = await store.getStats(`spamhaus-${day}`, `spamhaus-${day}`); total = (s[0] && s[0].spamhausQueries) || 0; } catch (e) { /* none */ }
        const today = Math.max(total, count.day === day ? usedToday() : 0);
        return { today, max: cfg.spamhausDailyMax, stopped: today >= cfg.spamhausDailyMax };
    }
    // One domain: { dbl: { list, severity: 'danger' | 'spam' | 'abused' } | null, zrdHours: n | null } or { error }.
    // Kept TTL_MS when both zones answered.
    async function lookup(domain, k, { staleOk = false } = {}) {
        const t0 = Date.now();
        const hit = cache.get(domain);
        if (hit) { timing.note('Spamhaus', 0, 'memory'); return hit; }
        const stored = store && store.getCached ? await store.getCached('sh', shId(domain)).catch(() => null) : null;
        if (stored && stored.out && (now() - stored.at < TTL_MS || (staleOk && now() - stored.at < STALE_OK_MS))) {
            if (now() - stored.at < TTL_MS) cache.set(domain, stored.out, TTL_MS - (now() - stored.at));
            timing.note('Spamhaus', Date.now() - t0, 'store');
            return stored.out;
        }
        try { return await lookupNow(domain, k); } finally { timing.note('Spamhaus', Date.now() - t0, 'network'); }
    }
    async function lookupNow(domain, k) {
        const [d, z] = await Promise.all([ask(`${domain}.${k}.${ZONES.dbl}`), ask(`${domain}.${k}.${ZONES.zrd}`)]);
        await counted(2);
        const err = [...(d.ips || []), ...(z.ips || [])].map(errorOf).find(Boolean);
        if (err) return { error: err };
        if (d.error && z.error) return { error: d.error };
        // (every answer read: the strongest listing counts)
        const order = { danger: 0, spam: 1, abused: 2 };
        const dbl = (d.ips || []).map(ip => DBL[ip]).filter(Boolean).sort((a, b) => order[a.severity] - order[b.severity])[0] || null;
        const zip = (z.ips || []).find(ip => /^127\.0\.2\.\d+$/.test(ip));
        const out = { dbl, zrdHours: zip ? Number(zip.split('.')[3]) : null };
        if (!d.error && !z.error) {
            cache.set(domain, out, TTL_MS);
            if (store && store.setCached) await store.setCached('sh', shId(domain), { out, at: now() }, STALE_OK_MS).catch(() => {});
        }
        return out;
    }
    // Every domain at once: Map domain → result; nothing when off, without a key, or past the day's limit.
    // (0.6.105) priority: how many of the first domains are the sender's (its domain and organization). Link hosts are
    // anyone's to make up (fresh subdomains miss every cache), so they may use only LINK_SHARE of the day's lookups: an
    // outside sender sending thousands of fresh links can't turn the sender lookups off for the rest of the day.
    async function checkDomains(domains, { staleOk = false, priority = null } = {}) {
        const out = new Map();
        if (!cfg.spamhaus || !key) return out;
        const k = await key.get().catch(() => null);
        if (!k) return out;
        let list = [...new Set(domains.filter(Boolean))].slice(0, PER_EMAIL);
        const used = usedToday(), max = cfg.spamhausDailyMax;
        if (priority !== null) {
            const firsts = list.slice(0, priority), links = list.slice(priority);
            const linkRoom = Math.max(0, Math.floor((LINK_SHARE * max - used) / 2));
            list = firsts.concat(links.slice(0, linkRoom));
        }
        if (!list.length || used + list.length * 2 > max) return out;
        const results = await Promise.all(list.map(d => lookup(d, k, { staleOk })));
        let problem = null;
        list.forEach((d, i) => { if (results[i].error) problem = results[i].error; else out.set(d, results[i]); });
        if (problem && /key|zone name|IP address|error from Spamhaus/.test(problem)) await key.noteResult(false, problem, { alertText: `Spamhaus didn't accept the service's lookups (${problem}): domains aren't looked up with Spamhaus meanwhile (the other checks still run). Settings → Spamhaus says more. More: docs/ALERTS.md, "Spamhaus or abuse.ch refused the key".` });
        else if (list.length && out.size) await key.noteResult(true, null);
        return out;
    }
    // (0.6.145) The server that delivered an email to Gmail (src/engine/route.js): its IP address in ZEN (SBL, CSS, XBL, DROP and
    // PBL together), one lookup, kept TTL_MS in memory (a campaign's copies come from a few servers). { codes: ['127.0.0.x'…] },
    // or null when off, without a key, past the day's limit or not answered. Only the address is sent, with the key.
    const ipCache = new TtlCache(20000);
    async function checkIp(ip) {
        if (!cfg.spamhaus || !key) return null;
        const rev = require('../engine/route').reversedIp(String(ip || ''));
        if (!rev) return null;
        const hit = ipCache.get(rev);
        if (hit) return hit;
        if (usedToday() + 1 > cfg.spamhausDailyMax) return null;
        const k = await key.get().catch(() => null);
        if (!k) return null;
        const a = await ask(`${rev}.${k}.${ZONES.zen}`);
        await counted(1);
        if (a.error || (a.ips || []).some(errorOf)) return null;
        const out = { codes: (a.ips || []).filter(x => /^127\.0\.0\.\d+$/.test(x)) };
        ipCache.set(rev, out, TTL_MS);
        return out;
    }
    // A key tried with Spamhaus: its test entry must be listed in the DBL.
    async function testKey(k) {
        const a = await ask(`${TEST_DOMAIN}.${k}.${ZONES.dbl}`, { tries: TEST_TRIES });
        if (a.refused) return { ok: false, why: 'Spamhaus refused the lookup: its servers don\'t know this key yet.', fix: 'A new key can take up to an hour to sync across Spamhaus\'s servers, and this error is expected until then: wait and try again. If it still refuses after an hour, check in Spamhaus\'s portal (Blocklists via DNS Query → Datasets and access → Query Key) that the key is Enabled, and that it was copied whole (26 characters).' };
        if (a.error) return { ok: false, why: `${a.error}.`, fix: 'Try again in a few minutes.' };
        const ip = (a.ips || [])[0];
        if (ip && errorOf(ip)) return { ok: false, why: `Spamhaus answered with an error: ${errorOf(ip)}.`, fix: 'Check the key in Spamhaus\'s portal (docs/INSTALL.md, "Spamhaus").' };
        if (!ip) return { ok: false, why: 'Spamhaus doesn\'t know this key (its test entry isn\'t found with it).', fix: 'Copy the DQS key again from Spamhaus\'s portal; a new account can take a little while to be activated.' };
        return { ok: true };
    }
    return { checkDomains, checkIp, testKey, quota, setKey(k) { key = k; }, lookup };
}

module.exports = { createSpamhaus, KEY_RE, ZONES, DBL, ERRORS, errorOf, TEST_DOMAIN, REFUSED_TRIES, TEST_TRIES };
