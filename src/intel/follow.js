'use strict';
// (0.6.111) Settings → Policy → Follow short links (off by default): where a short link (bit.ly, tinyurl…) in an outside
// email leads, asked of the short-link service itself, so the checks judge the destination and not only "a short link".
//
// The risks, and what limits each:
//   - The service visits addresses chosen by a sender. → Only the known public short-link services are asked (E's
//     publicShorteners list), and only for where a link goes (the redirect's Location header): the page at the end is
//     never requested, so no attacker's page is ever opened. A chain is followed only while each step is another known
//     short-link service (at most MAX_HOPS).
//   - Asking may count as a click (the sender watching its short link's counter learns the email arrived). → Never a
//     mailing service's per-reader click tracking, never an unsubscribe, sign-in, password-reset or one-time link
//     (E.isSingleUseToken), never mail from inside the organization or from Trusted senders; each answer is kept a day
//     (CACHE_MS) so a campaign's link is asked about once, whoever got it.
//   - A request could be steered into the service's own network (169.254.169.254, 10.x…). → http(s) on the usual ports
//     only, and each host's addresses are checked as the connection is made (lookup below): a private, loopback,
//     link-local or reserved address is refused, so DNS can't point a short link inside.
//   - Load and cost. → At most PER_EMAIL links an email, PER_HOUR requests an hour per instance, HOP_MS per request,
//     HEAD (no body); a GET only when HEAD is refused, closed as soon as its headers arrive.
//   - A short-link service's own limits. → No service's API is used (no key, no API terms): only the request a reader's
//     click makes. At most PER_HOST_HOUR requests an hour to any one service; a service that answers "too many requests"
//     (429) or "unavailable" (503) isn't asked again for its Retry-After, at least PAUSE_MIN_MS and at most PAUSE_MAX_MS
//     (an hour when it doesn't say).
//   - Privacy. → No cookies, no Referer, a generic User-Agent: nothing about the reader or the district is sent; only a
//     link's host is ever logged.
// A failure (a timeout, a refusal, a limit reached) changes nothing: the link is judged as before, by its own host.
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');

const MAX_HOPS = 5, HOP_MS = 3000, PER_EMAIL = 5, PER_HOUR = 300, CACHE_MS = 24 * 3600 * 1000, MEMORY_MAX = 2000;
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
    const isShortener = (host) => { const h = String(host || '').toLowerCase().replace(/\.$/, ''); for (const d of shorteners) if (h === d || h.endsWith(`.${d}`)) return true; return false; };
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

    // Whether a link may be asked about at all.
    function eligible(url, text = '') {
        let u;
        try { u = new URL(url); } catch (e) { return false; }
        if (!/^https?:$/.test(u.protocol) || (u.port && !['80', '443'].includes(u.port)) || u.username || u.password) return false;
        if (net.isIP(u.hostname.replace(/^\[|\]$/g, ''))) return false;
        if (!isShortener(u.hostname)) return false;
        try { if (E.isSingleUseToken(url, text)) return false; } catch (e) { return false; }
        return true;
    }
    const keyOf = (url) => crypto.createHash('sha256').update(`spruce-follow|${url}`).digest('hex').slice(0, 32);

    // Where a short link leads: { final, hops: [host…], from: 'network'|'cache' } or null (not followed, or no answer).
    async function follow(url, text = '') {
        if (!eligible(url, text)) return null;
        const key = keyOf(url);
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
            if (hour.n >= PER_HOUR) { stats.refused++; return null; }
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
            // Only another short-link service is asked again; any other destination is where it leads (never opened).
            if (!isShortener(new URL(cur).hostname) || !eligible(cur)) break;
        }
        const value = cur !== url ? { final: cur.slice(0, 2000), hops } : null;
        memory.set(key, { at: now(), value });
        if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
        if (store && store.setCached) await store.setCached('follow', key, value || { final: null }, CACHE_MS).catch(() => {});
        return value && Object.assign({}, value, { from: 'network' });
    }
    return { follow, eligible, stats, PER_EMAIL, pausedUntil: (host) => paused.get(String(host || '').toLowerCase()) || 0 };
}

module.exports = { createFollower, privateAddress, checkedLookup, MAX_HOPS, PER_EMAIL, PER_HOUR, PER_HOST_HOUR, CACHE_MS };
