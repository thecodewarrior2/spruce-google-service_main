'use strict';
// (0.6.111) Settings → Policy → Follow links (off by default): where a link in an outside email really leads, found by the
// service itself following its HTTP redirects (no outside unshortening service, no short-link API), so the checks judge
// the destination and not only the first host. Two modes:
//   'short'  only the known public short-link services (E's publicShorteners) are asked, only for their redirect: a chain
//            is followed while each step is another short-link service, and the page at the end is never requested.
//   'all'    any link (but the ones below) is followed through its redirects to where it ends; each step, the last one
//            included, is asked for its headers only (HEAD, no page downloaded or run). So the sites a link passes
//            through, the sender's own included, see a request from Google Cloud.
//
// The risks, and what limits each:
//   - Visiting addresses a sender chose. → Headers only, never a page's content or scripts (so redirects written in
//     JavaScript or a meta tag aren't followed); in 'short' mode, only the short-link services themselves.
//   - Acting for the reader (a click counted, an unsubscribe, a one-time link used). → Never an unsubscribe, sign-in,
//     password-reset or one-time link (E.isSingleUseToken), never a mailing service's per-reader click tracking, never a
//     verified sender's own links (its own site and click tracking: they lead where it says), never the organization's
//     own or a big brand's sites; a chain stops (unrequested) at the first step that is one of them. Never mail from
//     inside or from Trusted senders. Each answer is kept a day, so a campaign's link is followed once.
//   - Telling a sender the email arrived. → 'all' does (the risk the setting states); 'short' tells only the short-link
//     service. A site can also answer the service differently than a reader (cloaking): a clean answer proves nothing.
//   - Being steered into the service's own network (169.254.169.254, 10.x…). → http(s) on the usual ports only, no address
//     written as numbers, and each host's addresses checked as the connection is made (checkedLookup): a private,
//     loopback, link-local or reserved address is refused, so DNS can't point a link inside.
//   - Load, cost and each site's own limits. → At most PER_EMAIL links an email; PER_HOUR (short) or PER_HOUR_ALL (all)
//     requests an hour per instance; PER_HOST_HOUR to one site; a site answering 429 or 503 isn't asked again for its
//     Retry-After (PAUSE_MIN_MS to PAUSE_MAX_MS); HOP_MS a request; MAX_HOPS steps.
//   - Privacy. → No cookies, no Referer, a generic User-Agent: nothing about the reader or the district is sent; only a
//     link's host is ever logged.
// A failure (a timeout, a refusal, a limit reached) changes nothing: the link is judged as before, by its own host.
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');

const MAX_HOPS = 5, HOP_MS = 3000, PER_EMAIL = 5, PER_HOUR = 300, PER_HOUR_ALL = 1500, CACHE_MS = 24 * 3600 * 1000, MEMORY_MAX = 2000;
const PER_HOST_HOUR = 100, PAUSE_MIN_MS = 10 * 60 * 1000, PAUSE_DEFAULT_MS = 3600 * 1000, PAUSE_MAX_MS = 6 * 3600 * 1000;
const UA = 'Mozilla/5.0 (compatible; link-check)';

// Addresses a request must never reach: private, loopback, link-local (the cloud metadata server), carrier-grade NAT,
// multicast, reserved, documentation, and their IPv6 forms (IPv4-mapped included).
function privateAddress(ip) {
    const a = String(ip || '').toLowerCase();
    if (net.isIPv4(a)) {
        const [p, q] = a.split('.').map(Number);
        return p === 0 || p === 10 || p === 127 || (p === 100 && q >= 64 && q <= 127) || (p === 169 && q === 254) || (p === 172 && q >= 16 && q <= 31)
            || (p === 192 && q === 168) || (p === 192 && q === 0) || (p === 198 && (q === 18 || q === 19)) || p >= 224
            || a.startsWith('192.0.2.') || a.startsWith('198.51.100.') || a.startsWith('203.0.113.');
    }
    if (net.isIPv6(a)) {
        const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
        if (mapped) return privateAddress(mapped[1]);
        return a === '::' || a === '::1' || /^f[cd]/.test(a) || /^fe[89ab]/.test(a) || /^ff/.test(a) || a.startsWith('2001:db8') || a.startsWith('64:ff9b');
    }
    return true;
}

// The checked lookup (for http.request's lookup option): every address of the host must be public, or the connection isn't
// made. The same answer is used to connect, so DNS can't say one thing to the check and another to the connection.
function checkedLookup(dnsLookup) {
    return (host, opts, cb) => dnsLookup(host, Object.assign({}, opts, { all: true }), (err, list) => {
        if (err) return cb(err);
        const addrs = Array.isArray(list) ? list : [{ address: list, family: net.isIPv6(list) ? 6 : 4 }];
        if (!addrs.length || addrs.some(x => privateAddress(x.address))) return cb(Object.assign(new Error(`refused: ${host} resolves to a private address`), { code: 'EPRIVATE' }));
        if (opts && opts.all) return cb(null, addrs);
        return cb(null, addrs[0].address, addrs[0].family);
    });
}

function createFollower({ engine, store = null, log = console, request = null, resolve = null, now = () => Date.now() } = {}) {
    const E = engine;
    const shorteners = new Set(E.publicShorteners || []);
    const under = (host, list) => { const h = String(host || '').toLowerCase().replace(/\.$/, ''); for (const d of list) if (h === d || h.endsWith(`.${String(d).toLowerCase()}`)) return true; return false; };
    const isShortener = (host) => under(host, shorteners);
    // Mailing services' per-reader click tracking (the engine's trackers that aren't public short-link services).
    const trackers = [...(E.builtinTrackers || [])].filter(d => !shorteners.has(d));
    const regOf = (h) => { try { return E.registrableDomain(h) || h; } catch (e) { return h; } };
    const memory = new Map();
    let hour = { start: now(), n: 0 };
    const perHost = new Map(), paused = new Map();   // host → { start, n }; host → paused until
    const stats = { asked: 0, cached: 0, refused: 0, failed: 0, paused: 0 };
    // Whether a service may be asked now (its own hourly share, not paused), counting the request when it may.
    const hostMayAsk = (host) => {
        if ((paused.get(host) || 0) > now()) { stats.paused++; return false; }
        let c = perHost.get(host);
        if (!c || now() - c.start >= 3600 * 1000) { c = { start: now(), n: 0 }; perHost.set(host, c); }
        if (c.n >= PER_HOST_HOUR) { stats.refused++; return false; }
        c.n++;
        if (perHost.size > 200) perHost.delete(perHost.keys().next().value);
        return true;
    };
    // "Too many requests" or "unavailable": not asked again for its Retry-After (seconds or a date), within bounds.
    const pause = (host, retryAfter) => {
        let ms = PAUSE_DEFAULT_MS;
        const n = Number(retryAfter);
        if (Number.isFinite(n) && n > 0) ms = n * 1000;
        else if (retryAfter && Number.isFinite(Date.parse(retryAfter))) ms = Date.parse(retryAfter) - now();
        paused.set(host, now() + Math.min(PAUSE_MAX_MS, Math.max(PAUSE_MIN_MS, ms)));
    };

    const lookup = resolve || checkedLookup(dns.lookup);

    // One request for the Location header: { status, location } or throws.
    const ask = request || ((url, method) => new Promise((resolveP, reject) => {
        const u = new URL(url);
        const lib = u.protocol === 'https:' ? https : http;
        const req = lib.request(u, { method, lookup, timeout: HOP_MS, headers: { 'user-agent': UA, accept: '*/*' }, agent: false }, (res) => {
            const out = { status: res.statusCode, location: res.headers.location || null, retryAfter: res.headers['retry-after'] || null };
            res.destroy();   // the body is never read
            resolveP(out);
        });
        req.on('timeout', () => req.destroy(new Error('no answer in time')));
        req.on('error', reject);
        req.end();
    }));

    // Whether a link (or a step of its chain) may be requested. o: { mode: 'short'|'all', orgDomains, senderDomain, verified }.
    function eligible(url, text = '', o = {}) {
        let u;
        try { u = new URL(url); } catch (e) { return false; }
        if (!/^https?:$/.test(u.protocol) || (u.port && !['80', '443'].includes(u.port)) || u.username || u.password) return false;
        const host = u.hostname.toLowerCase().replace(/\.$/, '');
        if (net.isIP(host.replace(/^\[|\]$/g, ''))) return false;
        try { if (E.isSingleUseToken(url, text)) return false; } catch (e) { return false; }
        if (isShortener(host)) return true;
        if (o.mode !== 'all') return false;
        if (under(host, trackers) || under(host, o.orgDomains || [])) return false;
        const reg = regOf(host);
        if (E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) return false;
        if (o.verified && o.senderDomain && reg === regOf(String(o.senderDomain).toLowerCase())) return false;
        return true;
    }
    const keyOf = (url, mode) => crypto.createHash('sha256').update(`spruce-follow|${mode === 'all' ? 'all' : 'short'}|${url}`).digest('hex').slice(0, 32);

    // Where a short link leads: { final, hops: [host…], from: 'network'|'cache' } or null (not followed, or no answer).
    async function follow(url, text = '', o = {}) {
        if (!eligible(url, text, o)) return null;
        const all = o.mode === 'all';
        const key = keyOf(url, o.mode);
        const mem = memory.get(key);
        if (mem && now() - mem.at < CACHE_MS) { stats.cached++; return mem.value && Object.assign({}, mem.value, { from: 'cache' }); }
        if (store && store.getCached) {
            const c = await store.getCached('follow', key).catch(() => null);
            if (c) { stats.cached++; memory.set(key, { at: now(), value: c.final ? c : null }); return c.final ? Object.assign({}, c, { from: 'cache' }) : null; }
        }
        let cur = url;
        const hops = [];
        for (let i = 0; i < MAX_HOPS; i++) {
            if (now() - hour.start >= 3600 * 1000) hour = { start: now(), n: 0 };
            if (hour.n >= (all ? PER_HOUR_ALL : PER_HOUR)) { stats.refused++; return null; }
            const host = new URL(cur).hostname.toLowerCase();
            if (!hostMayAsk(host)) return null;
            hour.n++;
            let r;
            try {
                stats.asked++;
                r = await ask(cur, 'HEAD');
                if ([400, 403, 405, 501].includes(r.status) && hostMayAsk(host)) r = await ask(cur, 'GET');
                if (r.status === 429 || r.status === 503) { pause(host, r.retryAfter); log.warn && log.warn(`follow ${host}: answered ${r.status}, not asked again for a while`); return null; }
            } catch (e) {
                stats.failed++;
                log.warn && log.warn(`follow ${host}: ${String(e && e.message || e).slice(0, 120)}`);
                return null;
            }
            hops.push(host);
            if (!(r.status >= 300 && r.status < 400) || !r.location) break;
            let next;
            try { next = new URL(r.location, cur).href; } catch (e) { break; }
            if (!/^https?:/i.test(next)) break;
            cur = next;
            // The next step is requested only when it may be (in 'short' mode, another short-link service; in 'all', any but
            // the ones never followed); otherwise it is where the link leads, unrequested.
            if (!eligible(cur, '', o)) break;
        }
        const value = cur !== url ? { final: cur.slice(0, 2000), hops } : null;
        memory.set(key, { at: now(), value });
        if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
        if (store && store.setCached) await store.setCached('follow', key, value || { final: null }, CACHE_MS).catch(() => {});
        return value && Object.assign({}, value, { from: 'network' });
    }
    return { follow, eligible, stats, PER_EMAIL, pausedUntil: (host) => paused.get(String(host || '').toLowerCase()) || 0 };
}

module.exports = { createFollower, privateAddress, checkedLookup, MAX_HOPS, PER_EMAIL, PER_HOUR, PER_HOUR_ALL, PER_HOST_HOUR, CACHE_MS };
