'use strict';
// Threat lookups for link hosts, link addresses and sender domains.
//
// Cloudflare Security DNS (security.cloudflare-dns.com, DNS over HTTPS): only the HOST NAME is sent.
//   Cloudflare answers a malware or phishing name with 0.0.0.0. A name its filter says doesn't exist
//   (NXDOMAIN) is asked again of Cloudflare's unfiltered resolver (cloudflare-dns.com): if that one
//   resolves it, the filter blocked it; if not, the name really doesn't exist.
// Google Safe Browsing (Lookup API v4, threatMatches:find): the LINK ADDRESS is sent, up to 500 per
//   request, with the part after "#" always removed and, for one-time links (password resets, sign-in
//   and unsubscribe links; the extension's isSingleUseToken), the query string removed too, so tokens
//   never leave the district. Needs an API key: saved on Settings → Safe Browsing (Secret Manager,
//   src/intel/sbkey.js), else SAFE_BROWSING_KEY; turned on and off there (0.5.23: cfg.safeBrowsing is a
//   policy setting, read at each lookup). The key goes in a header, never in the address.
// Answers are remembered (TTL) so a campaign's 40 copies cost one lookup: a host blocked a day, clean or
// nonexistent 6 hours, with no address records 10 minutes; a link listed a day, clean 30 minutes. A lookup that
// fails is "unknown", never "safe". (0.6.54) Safe Browsing lookups are also shared while they run: a link address
// already being looked up (copies arriving together, before the first answer is remembered) waits for that answer,
// and the addresses asked within SB_BATCH_MS of each other go to Google in one request (up to 500), so a burst of
// mail costs a few requests rather than one per email. (0.6.54) And they are kept in the shared store too (cache/sb|…,
// for as long as in memory), so an update, a restart or another instance doesn't ask Google again: only a one-way hash
// of the address is kept there, with the answer, never the address.
const crypto = require('crypto');
const { TtlCache } = require('./http');
const timing = require('../timing');

const SINKHOLE_RE = /^(0\.0\.0\.0|127\.|::$|::1$|0:0:0:0:0:0:0:0)/;
const CF_SECURITY = 'https://security.cloudflare-dns.com/dns-query';
const CF_REFERENCE = 'https://cloudflare-dns.com/dns-query';
const SB_URL = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
const SB_TYPES = { MALWARE: 'malware', SOCIAL_ENGINEERING: 'phishing or a deceptive site', UNWANTED_SOFTWARE: 'unwanted software', POTENTIALLY_HARMFUL_APPLICATION: 'a harmful app' };
const CLEAN_TTL = 6 * 60 * 60 * 1000, BAD_TTL = 24 * 60 * 60 * 1000;
// (0.6.139) Google's Lookup API counts requests (10,000 a day by default), not addresses: the addresses asked within
// SB_BATCH_MS go in one request (was 50 ms: nearly every email cost one), and a clean answer is used for SB_CLEAN_TTL (was 30
// minutes). An email is judged at most SB_BATCH_MS later.
const SB_BATCH_MS = 500, SB_BATCH_MAX = 500;
const SB_CLEAN_TTL = 2 * 60 * 60 * 1000;
// (0.6.77) How long a re-check after an update may use a clean answer from the shared store (checkUrls staleOk). (0.6.139) 3
// days, not 6 hours: each update that raises the checks level re-checks the recent mail, and asked Google again for all of it.
const STALE_OK_MS = 3 * 24 * 60 * 60 * 1000;
// (0.6.139) Google answering 429 (its quota used up): no lookup is sent until the quota resets (a daily quota at midnight
// Pacific time; a per-minute one after SB_MINUTE_PAUSE_MS), so the service doesn't keep asking in vain. Shared by the instances.
const SB_MINUTE_PAUSE_MS = 2 * 60 * 1000;
// The next midnight in Pacific time (when Google's daily quotas reset), as a time.
function nextPacificMidnight(t) {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: 'America/Los_Angeles', hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
        .formatToParts(new Date(t)).map(x => [x.type, x.value]));
    const intoDay = ((Number(parts.hour) % 24) * 3600 + Number(parts.minute) * 60 + Number(parts.second)) * 1000;
    return t - intoDay + 24 * 3600 * 1000 + 60 * 1000;   // (a minute to spare; within an hour on the days clocks change)
}
// A lookup service whose every lookup has failed for this long is "down" (0.5.28): the admins are alerted
// (setAlert: the service's, at most once a day). Our own request limits ("service busy") don't count.
const OUTAGE_MS = 30 * 60 * 1000;
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

// sbKey: src/intel/sbkey.js (the key in use, and where each lookup's outcome is noted); without it, the
// environment's cfg.safeBrowsingKey.
// store (0.6.54): the shared store, where Safe Browsing's answers are kept for every instance (optional).
// sbLists (0.6.140): src/intel/sbupdate.js, Google's lists kept here: when they can be used, a link is checked against them
// (nothing sent, but the first bytes of a hash when one matches) and the Lookup API below isn't asked.
function createThreats({ http, cfg, engine, version = '0', sbKey = null, store = null, sbLists = null, now = () => Date.now() }) {
    const hostCache = new TtlCache(), urlCache = new TtlCache();
    // Since when every lookup of each service has failed (null: it works), and who to tell.
    const down = { cloudflare: null, safeBrowsing: null };
    let onOutage = null;
    const NAMES = { cloudflare: 'Cloudflare Security', safeBrowsing: 'Google Safe Browsing' };
    async function outcome(name, ok) {
        if (ok) { down[name] = null; return; }
        if (!down[name]) { down[name] = now(); return; }
        if (now() - down[name] >= OUTAGE_MS && onOutage) {
            try { await onOutage(name, `${NAMES[name]}'s lookups have all failed for ${Math.round((now() - down[name]) / 60000)} minutes: ${name === 'cloudflare' ? 'link sites and sender domains' : 'links'} aren't checked with it meanwhile (they are "not checked", never "safe"; the other checks still run). It usually comes back by itself; Health → Service status shows how it is going.`); }
            catch (e) { /* told next time */ }
        }
    }
    const useCf = cfg.cloudflareThreats !== false;
    // On: the setting (dashboard or SAFE_BROWSING), read at each lookup; and a key (a saved one is read then).
    const sbOn = () => cfg.safeBrowsing !== false && (sbKey ? !!cfg.safeBrowsing : !!cfg.safeBrowsingKey);
    const keyNow = async () => (sbKey ? sbKey.get() : cfg.safeBrowsingKey || null);

    async function doh(base, host) {
        const res = await http.request(`${base}?name=${encodeURIComponent(host)}&type=A`, { headers: { accept: 'application/dns-json' } }, 5000);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
    }
    async function cloudflare(host) {
        const sec = await doh(CF_SECURITY, host);
        const ips = (sec.Answer || []).filter(a => a.type === 1 || a.type === 28).map(a => String(a.data || ''));
        if (sec.Status === 0) {
            if (ips.some(ip => SINKHOLE_RE.test(ip))) return { verdict: 'unsafe', by: 'Cloudflare Security', reason: 'Cloudflare Security blocks it as malware or phishing' };
            // (0.6.224) and the site's addresses (at most 8), for the SSL Blacklist's botnet control servers (network.js)
            return Object.assign({ verdict: ips.length ? 'clean' : 'unknown', by: 'Cloudflare Security' }, ips.length ? { ips: ips.slice(0, 8) } : {});
        }
        if (sec.Status === 3) {
            const ref = await doh(CF_REFERENCE, host);
            if (ref.Status === 0 && (ref.Answer || []).length) return { verdict: 'unsafe', by: 'Cloudflare Security', reason: 'Cloudflare Security blocks it as malware or phishing' };
            if (ref.Status === 3) return { verdict: 'nonexistent', by: 'Cloudflare', reason: 'the site does not exist' };
        }
        return { verdict: 'unknown', by: 'Cloudflare Security' };
    }
    // (0.6.7) One lookup of a host at a time per instance: the copies of a campaign arriving together share it (each
    // asked Cloudflare itself). A host with no address records (verdict unknown) is kept UNKNOWN_TTL.
    const UNKNOWN_TTL = 10 * 60 * 1000;
    const hostLookups = new Map();
    function lookHost(h) {
        let p = hostLookups.get(h);
        if (!p) {
            p = (async () => {
                const r = await cloudflare(h);
                hostCache.set(h, r, r.verdict === 'unsafe' ? BAD_TTL : r.verdict === 'unknown' ? UNKNOWN_TTL : CLEAN_TTL);
                await outcome('cloudflare', true);
                return r;
            })().finally(() => hostLookups.delete(h));
            hostLookups.set(h, p);
        }
        return p;
    }
    // hosts → Map(host → { verdict: 'unsafe'|'clean'|'nonexistent'|'unknown', by, reason }); at most 50 hosts.
    async function checkHosts(hosts) {
        const out = new Map();
        const list = [...new Set(hosts.map(h => String(h || '').toLowerCase().replace(/\.$/, '')).filter(h => HOST_RE.test(h)))].slice(0, 50);
        if (!useCf) { for (const h of list) out.set(h, { verdict: 'unknown', by: 'none', reason: 'DNS threat checks are off' }); return out; }
        await Promise.all(list.map(async (h) => {
            const t0 = Date.now();
            const hit = hostCache.get(h);
            if (hit) { out.set(h, hit); timing.note('Site check (Cloudflare)', 0, 'memory'); return; }
            // (0.6.77) Another instance's answer, kept in the shared store as long as in memory (a one-way hash of the host).
            const stored = store && store.getCached ? await store.getCached('cf', cfId(h)).catch(() => null) : null;
            if (stored && stored.verdict && stored.until > now()) {
                const { until, ...r } = stored;
                hostCache.set(h, r, until - now()); out.set(h, r);
                timing.note('Site check (Cloudflare)', Date.now() - t0, 'store');
                return;
            }
            try {
                const r = await lookHost(h);
                out.set(h, r);
                timing.note('Site check (Cloudflare)', Date.now() - t0, 'network');
                if (store && store.setCached && r.verdict !== 'unknown') {
                    const ttl = r.verdict === 'unsafe' ? BAD_TTL : CLEAN_TTL;
                    await store.setCached('cf', cfId(h), Object.assign({}, r, { until: now() + ttl }), ttl).catch(() => {});
                }
            } catch (e) {
                timing.note('Site check (Cloudflare)', Date.now() - t0, 'network');
                out.set(h, { verdict: 'unknown', by: 'Cloudflare Security', reason: `not checked (${e.name === 'ServiceBusyError' ? 'service busy' : 'lookup failed'})` });
                if (e.name !== 'ServiceBusyError') await outcome('cloudflare', false);
            }
        }));
        return out;
    }

    // What is sent to Safe Browsing for a link: no fragment, and no query for one-time links.
    function forLookup(url, text = '') {
        let u;
        try { u = new URL(url); } catch (e) { return null; }
        if (!/^https?:$/.test(u.protocol)) return null;
        u.hash = '';
        let oneTime = false;
        try { oneTime = engine.isSingleUseToken(url, text); } catch (e) { oneTime = false; }
        if (oneTime) u.search = '';
        return u.href;
    }
    // (0.6.54) An address's key in the shared store: a one-way hash, so no address is kept there.
    const sbId = (s) => crypto.createHash('sha256').update(`spruce-sb|${s}`).digest('hex').slice(0, 32);
    const cfId = (h) => crypto.createHash('sha256').update(`spruce-cf|${h}`).digest('hex').slice(0, 32);
    const sbTtl = (r) => (r.verdict === 'unsafe' ? BAD_TTL : SB_CLEAN_TTL);
    // (0.6.77) A clean answer is kept in the shared store for STALE_OK_MS, but used for an email arriving, or looked at
    // again an hour or a day later, only for sbTtl (2 hours since 0.6.139): those want Google's newest answer. A re-check after an
    // update (staleOk) may use it for longer: it is about the service's new checks, not about lists that changed.
    const sbKeep = (r) => (r.verdict === 'unsafe' ? BAD_TTL : STALE_OK_MS);
    async function sharedAnswers(addresses, { staleOk = false } = {}) {
        if (!store || !store.getCached) return new Map();
        const got = await Promise.all(addresses.map(s => store.getCached('sb', sbId(s)).catch(() => null)));
        const out = new Map();
        addresses.forEach((s, i) => {
            const v = got[i];
            if (!v || !v.verdict) return;
            const fresh = v.until > now(), usable = fresh || (staleOk && (v.keep || 0) > now());
            if (!usable) return;
            const { until, keep, ...r } = v;
            if (fresh) urlCache.set(s, r, until - now());
            out.set(s, r);
        });
        return out;
    }
    // (0.6.54) One Safe Browsing request for the addresses gathered in the last SB_BATCH_MS (or SB_BATCH_MAX of them):
    // each address's answer resolves everyone waiting for it.
    const inflight = new Map();     // address → Promise of its answer
    let batch = null;               // { key, waiting: Map(address → resolve), timer }
    function ask(s, key) {
        if (inflight.has(s)) return inflight.get(s);
        if (batch && batch.key !== key) flush();
        if (!batch) {
            batch = { key, waiting: new Map(), timer: setTimeout(flush, SB_BATCH_MS) };
        }
        const b = batch, p = new Promise(resolve => b.waiting.set(s, resolve));
        inflight.set(s, p);
        if (b.waiting.size >= SB_BATCH_MAX) flush();
        return p;
    }
    function flush() {
        const b = batch;
        batch = null;
        if (!b) return;
        clearTimeout(b.timer);
        send(b).catch(() => {});
    }
    // (0.6.139) The quota pause: in memory, and in the shared store for the other instances (read at most every minute).
    let pausedUntil = 0, pauseReadAt = 0;
    async function paused() {
        if (pausedUntil > now()) return true;
        if (store && store.getCached && now() - pauseReadAt > 60 * 1000) {
            pauseReadAt = now();
            const v = await store.getCached('sbpause', 'all').catch(() => null);
            if (v && v.until > now()) pausedUntil = v.until;
        }
        return pausedUntil > now();
    }
    async function pause(message) {
        const daily = /per day/i.test(message);
        pausedUntil = daily ? nextPacificMidnight(now()) : now() + SB_MINUTE_PAUSE_MS;
        if (store && store.setCached) await store.setCached('sbpause', 'all', { until: pausedUntil, daily }, pausedUntil - now() + 60 * 1000).catch(() => {});
    }
    const pausedAnswer = () => ({ verdict: 'unknown', by: 'Google Safe Browsing', reason: 'not checked (Google\'s lookup quota is used up)' });
    async function send(b) {
        const sent = [...b.waiting.keys()], answers = new Map();
        if (await paused()) {
            for (const s of sent) { inflight.delete(s); b.waiting.get(s)(pausedAnswer()); }
            return;
        }
        const body = { client: { clientId: 'spruce-mail-protection', clientVersion: version },
            threatInfo: { threatTypes: Object.keys(SB_TYPES), platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: sent.map(url => ({ url })) } };
        try {
            const res = await http.request(SB_URL, { method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': b.key }, body: JSON.stringify(body) }, 6000);
            if (!res.ok) {
                let why = '';
                try { why = String((((await res.json()) || {}).error || {}).message || ''); } catch (e) { /* not JSON */ }
                if (res.status === 429) await pause(why);
                throw Object.assign(new Error(`HTTP ${res.status}${why ? `: ${why.slice(0, 120)}` : ''}`), { sbAnswered: true, quota: res.status === 429, daily: /per day/i.test(why) });
            }
            const data = await res.json();
            const bad = new Map();
            for (const m of data.matches || []) if (m.threat && m.threat.url) bad.set(m.threat.url, SB_TYPES[m.threatType] || String(m.threatType || 'a threat').toLowerCase());
            for (const s of sent) {
                const r = bad.has(s) ? { verdict: 'unsafe', by: 'Google Safe Browsing', reason: `Google Safe Browsing lists it as ${bad.get(s)}` } : { verdict: 'clean', by: 'Google Safe Browsing' };
                urlCache.set(s, r, sbTtl(r));
                answers.set(s, r);
            }
            try { if (sbKey) await sbKey.noteResult(true, null); await outcome('safeBrowsing', true); } catch (e) { /* noted next time */ }
        } catch (e) {
            const r = e.quota ? pausedAnswer() : { verdict: 'unknown', by: 'Google Safe Browsing', reason: `not checked (${e.name === 'ServiceBusyError' ? 'service busy' : 'lookup failed'})` };
            for (const s of sent) answers.set(s, r);
            // Google refusing the key (revoked, restricted, quota): the admins are told at once (sbkey.js); a network
            // blip isn't worth it, but every lookup failing for OUTAGE_MS is.
            try {
                if (sbKey && e.sbAnswered) await sbKey.noteResult(false, e.message, { quota: !!e.quota, until: e.quota ? pausedUntil : null });
                else if (e.name !== 'ServiceBusyError') await outcome('safeBrowsing', false);
            } catch (e2) { /* noted next time */ }
        } finally {
            for (const s of sent) { inflight.delete(s); b.waiting.get(s)(answers.get(s) || { verdict: 'unknown', by: 'Google Safe Browsing', reason: 'not checked (lookup failed)' }); }
        }
        // Kept for every instance (a failure is not: it is asked again next time).
        if (store && store.setCached) {
            await Promise.all(sent.filter(s => answers.get(s) && answers.get(s).verdict !== 'unknown').map(s => {
                const r = answers.get(s), ttl = sbTtl(r), keep = sbKeep(r);
                return store.setCached('sb', sbId(s), Object.assign({}, r, { until: now() + ttl, keep: now() + keep }), Math.max(ttl, keep)).catch(() => {});
            }));
        }
    }
    // links: [{ url, text }] → Map(url → { verdict: 'unsafe'|'clean'|'unknown', by, reason })
    // opts.staleOk (0.6.77): a re-check after an update may use a clean answer up to STALE_OK_MS old (sharedAnswers).
    async function checkUrls(links, opts = {}) {
        const t0 = Date.now();
        let from = 'memory';
        try { return await checkUrlsNow(links, opts, (f) => { from = f; }); }
        finally { timing.note('Safe Browsing', Date.now() - t0, from); }
    }
    async function checkUrlsNow(links, { staleOk = false } = {}, source = () => {}) {
        const out = new Map();
        const sent = new Map();                                   // address sent → original urls
        const key = sbOn() ? await keyNow() : null;
        for (const l of links.slice(0, 500)) {
            const s = forLookup(l.url, l.text);
            if (!s) continue;
            if (!sbOn()) { out.set(l.url, { verdict: 'unknown', by: 'none', reason: 'Safe Browsing is off' }); continue; }
            if (!key) { out.set(l.url, { verdict: 'unknown', by: 'Google Safe Browsing', reason: 'not checked (Safe Browsing is on, but no API key is saved)' }); continue; }
            const hit = urlCache.get(s);
            if (hit) { out.set(l.url, hit); continue; }
            if (!sent.has(s)) sent.set(s, []);
            sent.get(s).push(l.url);
        }
        if (!sent.size) return out;
        // (0.6.140) Google's lists, kept here: every link answered from them, when they can be used (null: not downloaded
        // yet, or not updated for hours: the Lookup API, as before).
        if (sbLists) {
            // (0.6.180) Asked by the address as a browser reads it (forLookup: WHATWG URL), as the Lookup API is: the email's own
            // spelling went to the lists, and "https://phish.example\@good.example/" was looked up as good.example.
            const forms = [...sent.keys()];
            let local = null;
            try { local = await sbLists.check(forms); } catch (e) { local = null; }
            if (local) {
                source('list');
                for (const [s, origs] of sent) { const { from, ...r } = local.get(s) || { verdict: 'unknown', by: 'Google Safe Browsing', reason: 'not checked (lookup failed)' }; for (const u of origs) out.set(u, r); }
                return out;
            }
        }
        // Answers another instance (or this one before an update) already got from Google.
        source('store');
        for (const [s, r] of await sharedAnswers([...sent.keys()], { staleOk })) { for (const o of sent.get(s)) out.set(o, r); sent.delete(s); }
        if (!sent.size) return out;
        source('network');
        const addresses = [...sent.keys()];
        const answers = await Promise.all(addresses.map(s => ask(s, key)));
        addresses.forEach((s, k) => { for (const o of sent.get(s)) out.set(o, answers[k]); });
        return out;
    }
    return { checkHosts, checkUrls, forLookup, quotaPausedUntil: () => (pausedUntil > now() ? pausedUntil : null), enabled: { cloudflare: useCf, get safeBrowsing() { return sbOn(); } },
        // fn(service, text): when a service has been down for OUTAGE_MS (the server passes the service's daily alert)
        setAlert(fn) { onOutage = fn; }, down };
}

module.exports = { createThreats, SINKHOLE_RE, OUTAGE_MS, nextPacificMidnight, SB_BATCH_MS, SB_CLEAN_TTL, STALE_OK_MS };
