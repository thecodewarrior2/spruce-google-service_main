'use strict';
// (0.6.111) Settings → Policy → Follow links (off by default): where a link in an outside email really leads, found by the
// service itself following its HTTP redirects (no outside unshortening service, no short-link API), so the checks judge
// the destination and not only the first host. Two modes:
//   'short'  only the known public short-link services (E's publicShorteners) are asked, only for their redirect: a chain
//            is followed while each step is another short-link service, and the page at the end is never requested.
//   'all'    any link (but the ones below) is followed through its redirects to where it ends; each step, the last one
//            included, is asked for its headers (HEAD; 0.6.135: and a web page's text, read never run, for a redirect
//            written in it: pageRedirect). So the sites a link passes
//            through, the sender's own included, see a request from Google Cloud.
//
// The risks, and what limits each:
//   - Visiting addresses a sender chose. → Headers, and in 'all' (0.6.135) at most PAGE_MAX bytes of a web page's text, in
//     memory only, to find a redirect written in it (a meta refresh, a written-out script address); never a page's scripts
//     run (so a redirect built by code or after a click isn't followed); in 'short' mode, only the short-link services
//     themselves, and no page is read.
//   - Acting for the reader (a click counted, an unsubscribe, a one-time link used). → Never an unsubscribe, sign-in,
//     password-reset or one-time link (E.isSingleUseToken), never a mailing service's per-reader click tracking (0.6.219: but
//     in 'all', a tracker link whose text shows another site, at most two an email: its click is counted), never a
//     verified sender's own links (its own site and click tracking: they lead where it says), never the organization's
//     own or a big brand's sites; a chain stops (unrequested) at the first step that is one of them. Never mail from
//     inside or from Trusted senders. Each answer is kept a day, so a campaign's link is followed once. (0.6.163) A link refused
//     only for its sign-in words (login, signin, verify, auth…) is still never followed here: refusal() names that reason so
//     the landing reader (src/intel/landing.js) alone may read its address once, without its query string, by its own rules.
//   - Telling a sender the email arrived. → 'all' does (the risk the setting states); 'short' tells only the short-link
//     service. A site can also answer the service differently than a reader (cloaking): a clean answer proves nothing.
//   - Being steered into the service's own network (169.254.169.254, 10.x…). → http(s) on the usual ports only, no address
//     written as numbers, and each host's addresses checked as the connection is made (checkedLookup): a private,
//     loopback, link-local or reserved address is refused, so DNS can't point a link inside.
//   - Load, cost and each site's own limits. → At most PER_EMAIL links an email; PER_HOUR (short) or PER_HOUR_ALL (all)
//     requests an hour per instance; PER_HOST_HOUR to one site; a site answering 429 or 503 isn't asked again for its
//     Retry-After (PAUSE_MIN_MS to PAUSE_MAX_MS), on any instance; HOP_MS a request; MAX_HOPS steps. Answers are kept
//     CACHE_MS (in memory and in the shared store, so every instance shares them), a failure FAIL_MS; tracking codes are
//     left out (never sent, and not part of the match), so a campaign's copies share one answer. A re-check follows a
//     link afresh (its destination may have been switched since the email arrived).
//   - Privacy. → No cookies, no Referer, a generic User-Agent: nothing about the reader or the district is sent; only a
//     link's host is ever logged.
// A failure (a timeout, a refusal, a limit reached) changes nothing: the link is judged as before, by its own host.
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');
const timing = require('../timing');   // (0.6.243) answers reused, counted (Health → Performance)

// (0.6.135) 'all' mode: a page's own redirect (a meta refresh, or a plain script line setting the location) is read from at most
// PAGE_MAX bytes of a web page's text (never run), at most PAGE_STEPS times a link.
const PAGE_MAX = 64 * 1024, PAGE_STEPS = 2;
// (0.6.171) HOP_MS is the socket's idle limit; REQUEST_MS a request's whole time (a server sending a byte every 2 s never
// went idle), LINK_MS a link's whole chain (o.until: the email's own deadline, analyze.js FOLLOW_EMAIL_MS, when sooner): past
// it, the chain stops where it got to.
const REQUEST_MS = 5000, LINK_MS = 12000;
const MAX_HOPS = 5, HOP_MS = 3000, PER_EMAIL = 5, PER_HOUR = 300, PER_HOUR_ALL = 1500, CACHE_MS = 24 * 3600 * 1000, MEMORY_MAX = 2000;
const PER_HOST_HOUR = 100, PAUSE_MIN_MS = 10 * 60 * 1000, PAUSE_DEFAULT_MS = 3600 * 1000, PAUSE_MAX_MS = 6 * 3600 * 1000;
// (0.6.111) A link that couldn't be followed (no answer, an error, a site that said it was busy, a private address) isn't
// asked about again for FAIL_MS, by any instance: a slow or dead site was retried by every email that had the link.
const FAIL_MS = 30 * 60 * 1000, PAUSE_READ_MS = 60 * 1000;
// (0.6.111) An answer is kept CACHE_MS in the shared store, but at most MEMORY_MS in an instance's memory: a newer answer (a
// re-check that followed the link afresh) reaches every instance within minutes.
const MEMORY_MS = 10 * 60 * 1000;
// (0.6.111) Tracking codes a link carries for the reader or the campaign (utm_…, fbclid…): never sent (so following a link
// doesn't count as that reader's click), and left out when matching, so every copy of a campaign's link shares one answer.
const TRACKING_PARAM = /^(utm_[a-z0-9_]+|fbclid|gclid|dclid|gbraid|wbraid|msclkid|yclid|twclid|mc_cid|mc_eid|_hsenc|_hsmi|mkt_tok|igshid|oly_anon_id|oly_enc_id|vero_id|vero_conv|_ke|ck_subscriber_id|s_cid)$/i;
function withoutTracking(url) {
    let u;
    try { u = new URL(url); } catch (e) { return url; }
    u.hash = '';
    for (const k of [...u.searchParams.keys()]) if (TRACKING_PARAM.test(k)) u.searchParams.delete(k);
    return u.href;
}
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

// (0.6.135) Where a web page sends its reader on by itself, read from its text (nothing is run): a <meta http-equiv="refresh">
// tag's URL, or a script line that sets the location to a written-out address (window.location = "…", location.href = '…',
// location.replace("…"), location.assign("…")). An address built by code (joined, encoded, computed) isn't found: only one
// written out whole. Relative addresses are read against the page's own. null when there is none.
function pageRedirect(html, base) {
    const text = String(html || '').slice(0, PAGE_MAX);
    const decode = (v) => String(v || '').trim().replace(/&amp;/gi, '&').replace(/&#x2f;/gi, '/').replace(/&#47;/g, '/').replace(/\\\//g, '/');
    const abs = (v) => { try { const u = new URL(decode(v), base); return /^https?:$/.test(u.protocol) ? u.href : null; } catch (e) { return null; } };
    // (0.6.172) Tags found with indexOf, in one pass: the patterns /<meta\b[^>]*>/ and /<script…<\/script>/ searched again
    // from every "<meta" or "<script" that had no end (64 KB of "<meta " took 0.45 s).
    const lower = text.toLowerCase(), wordEnd = (i) => !/[a-z0-9_]/.test(lower[i] || '');
    const metas = [], scriptParts = [];
    for (let i = lower.indexOf('<meta'); i >= 0 && metas.length < 200; i = lower.indexOf('<meta', i + 5)) {
        if (!wordEnd(i + 5)) continue;
        const end = lower.indexOf('>', i);
        if (end < 0) break;
        metas.push(text.slice(i, end + 1));
        i = end - 4;
    }
    for (let i = lower.indexOf('<script'); i >= 0 && scriptParts.length < 200; i = lower.indexOf('<script', i + 7)) {
        if (!wordEnd(i + 7)) continue;
        const open = lower.indexOf('>', i);
        if (open < 0) break;
        const close = lower.indexOf('</script>', open);
        if (close < 0) break;
        scriptParts.push(text.slice(i, close + 9));
        i = close + 2;
    }
    for (const tag of metas) {
        if (!/http-equiv\s*=\s*["']?\s*refresh/i.test(tag)) continue;
        const c = /content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
        const content = c ? (c[1] || c[2] || c[3] || '') : '';
        const m = /^\s*\d*\s*[;,]?\s*url\s*=\s*['"]?([^'"]+?)['"]?\s*$/i.exec(content);
        const to = m && abs(m[1]);
        if (to) return to;
    }
    const scripts = scriptParts.join('\n');
    const js = /(?:\b(?:window|document|top|self|parent)\s*\.\s*)?\blocation(?:\s*\.\s*href)?\s*=\s*(["'`])([^"'`\s]+)\1|\blocation\s*\.\s*(?:replace|assign)\s*\(\s*(["'`])([^"'`\s]+)\3\s*\)/i.exec(scripts);
    if (js) { const to = abs(js[2] || js[4]); if (to) return to; }
    return null;
}

// (0.6.163) The sign-in words of the single-use rule (E.isSingleUseToken): a host or path word such as login, signin, verify,
// auth, and the link text's "log in", "sign in", "verify". Whether a link is refused ONLY for them: one of them is there, and
// its address without the query string and fragment, those words taken out (of the address and of the link text), is no
// longer single-use (no reset, password, one-time, unsubscribe, invite… word, no token parameter left). Follow links still
// never follows such a link; only the landing reader (src/intel/landing.js) may read its address, without its query.
const SIGN_IN_PATH_WORDS = /(\/)(login|log-in|signin|sign-in|verify|verification|validate|auth)(?=[\/_.?#&=-]|$)/gi;
const SIGN_IN_TEXT_WORDS = /\b(log ?in|log-in|sign ?in|sign-in|verify|verification)\b/gi;
function decodedTwice(s) {
    let out = String(s || '');
    for (let i = 0; i < 2; i++) { try { out = decodeURIComponent(out); } catch (e) { break; } }
    return out;
}
function signInWordsOnly(E, url, text = '') {
    let u;
    try { u = new URL(url); } catch (e) { return false; }
    const t = String(text || '');
    const present = new RegExp(SIGN_IN_PATH_WORDS.source, 'i').test(decodedTwice(url)) || new RegExp(SIGN_IN_PATH_WORDS.source, 'i').test(url)
        || new RegExp(SIGN_IN_TEXT_WORDS.source, 'i').test(t);
    if (!present) return false;
    const bare = decodedTwice(`${u.origin}${u.pathname}`).replace(SIGN_IN_PATH_WORDS, '$1-');
    try { return !E.isSingleUseToken(bare, t.replace(SIGN_IN_TEXT_WORDS, ' ')); } catch (e) { return false; }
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
    const perHost = new Map(), paused = new Map(), pauseRead = new Map();   // host → { start, n }; host → paused until; host → last read
    const stats = { asked: 0, cached: 0, refused: 0, failed: 0, paused: 0 };
    // (0.6.111) Whether a site is paused (it said it was busy), here or on another instance (the shared store, read at most
    // every PAUSE_READ_MS a site).
    const hostPaused = async (host) => {
        if ((paused.get(host) || 0) > now()) return true;
        if (!store || !store.getCached || now() - (pauseRead.get(host) || 0) < PAUSE_READ_MS) return false;
        pauseRead.set(host, now());
        if (pauseRead.size > 500) pauseRead.delete(pauseRead.keys().next().value);
        const p = await store.getCached('follow-pause', host).catch(() => null);
        if (p && Number(p.until) > now()) { paused.set(host, Number(p.until)); return true; }
        return false;
    };
    // Whether a service may be asked now (its own hourly share), counting the request when it may.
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
        const until = now() + Math.min(PAUSE_MAX_MS, Math.max(PAUSE_MIN_MS, ms));
        paused.set(host, until);
        if (store && store.setCached) store.setCached('follow-pause', host, { until }, until - now()).catch(() => {});
    };

    const lookup = resolve || checkedLookup(dns.lookup);

    // One request for the Location header: { status, location } or throws.
    // (0.6.135) method 'PAGE': a GET whose answer, when it says it is a web page (text/html), is read as text up to PAGE_MAX
    // bytes (to find the page's own redirect: pageRedirect), in memory only, never kept or logged: { status, location, html }.
    const ask = request || ((url, method) => new Promise((resolveP, reject) => {
        const u = new URL(url);
        const lib = u.protocol === 'https:' ? https : http;
        const page = method === 'PAGE';
        let onLate = () => req.destroy(new Error('no answer in time'));
        const late = setTimeout(() => onLate(), REQUEST_MS);
        if (late.unref) late.unref();
        const req = lib.request(u, { method: page ? 'GET' : method, lookup, timeout: HOP_MS, headers: { 'user-agent': UA, accept: page ? 'text/html' : '*/*' }, agent: false }, (res) => {
            const out = { status: res.statusCode, location: res.headers.location || null, retryAfter: res.headers['retry-after'] || null };
            // (0.6.224) The certificate the server showed (HTTPS): its SHA-1 fingerprint only, for abuse.ch's SSL Blacklist.
            try { const c = res.socket && typeof res.socket.getPeerCertificate === 'function' ? res.socket.getPeerCertificate() : null; if (c && c.fingerprint) out.certSha1 = String(c.fingerprint).replace(/:/g, '').toLowerCase(); } catch (e) { /* none */ }
            if (!page || !/^text\/html\b/i.test(String(res.headers['content-type'] || ''))) { clearTimeout(late); res.destroy(); resolveP(out); return; }   // the body is never read
            const chunks = []; let size = 0, over = false;
            const done = () => { if (over) return; over = true; clearTimeout(late); res.destroy(); out.html = Buffer.concat(chunks).toString('utf8'); resolveP(out); };
            onLate = done;   // (0.6.171) out of time while reading the page: what came so far
            res.on('data', (c) => { chunks.push(c); size += c.length; if (size >= PAGE_MAX) done(); });
            res.on('end', done);
            res.on('error', () => done());
        });
        req.on('timeout', () => req.destroy(new Error('no answer in time')));
        req.on('error', (e) => { clearTimeout(late); reject(e); });
        req.end();
    }));

    // Whether a link (or a step of its chain) may be requested. o: { mode: 'short'|'all', orgDomains, senderDomain, verified }.
    // (0.6.163) Through refusal(): null (it may be), 'sign-in-words' (refused only for sign-in words, signInWordsOnly: never followed
    // here; src/intel/landing.js alone may read such an address, without its query, as a sign-in address) or 'refused'.
    function refusal(url, text = '', o = {}) {
        let u;
        try { u = new URL(url); } catch (e) { return 'refused'; }
        if (!/^https?:$/.test(u.protocol) || (u.port && !['80', '443'].includes(u.port)) || u.username || u.password) return 'refused';
        const host = u.hostname.toLowerCase().replace(/\.$/, '');
        if (net.isIP(host.replace(/^\[|\]$/g, ''))) return 'refused';
        let signIn = false;
        try { if (E.isSingleUseToken(url, text)) { if (!signInWordsOnly(E, url, text)) return 'refused'; signIn = true; } } catch (e) { return 'refused'; }
        const ok = signIn ? 'sign-in-words' : null;
        if (isShortener(host)) return ok;
        if (o.mode !== 'all') return 'refused';
        // (0.6.219) A mailing service's click tracking only with o.tracker: a tracker link whose text shows another site, which
        // the checks would otherwise only soften (src/engine/analyze.js followLinks: at most TRACKER_PER_EMAIL an email).
        if ((under(host, trackers) && !o.tracker) || under(host, o.orgDomains || [])) return 'refused';
        const reg = regOf(host);
        if (E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) return 'refused';
        if (o.verified && o.senderDomain && reg === regOf(String(o.senderDomain).toLowerCase())) return 'refused';
        return ok;
    }
    function eligible(url, text = '', o = {}) { return refusal(url, text, o) === null; }
    const keyOf = (url, mode) => crypto.createHash('sha256').update(`spruce-follow|${mode === 'all' ? 'all' : 'short'}|${url}`).digest('hex').slice(0, 32);

    // A link that couldn't be followed, remembered for FAIL_MS (here and for every instance).
    const failed = async (key) => {
        memory.set(key, { at: now(), value: null, failed: true });
        if (store && store.setCached) await store.setCached('follow', key, { failed: true }, FAIL_MS).catch(() => {});
        return null;
    };

    // Where a link leads: { final, hops: [host…], from: 'network'|'cache' } or null (not followed, no answer, or it doesn't
    // redirect). o: as eligible's, and fresh: follow it again rather than use an answer kept from before (a re-check: a
    // link's destination can be switched after the email arrived); a failure kept for FAIL_MS is still respected.
    async function follow(url, text = '', o = {}) {
        if (!eligible(url, text, o)) return null;
        const all = o.mode === 'all';
        const start = withoutTracking(url);
        const key = keyOf(start, o.mode);
        const mem = memory.get(key);
        if (mem && mem.failed && now() - mem.at < FAIL_MS) { stats.cached++; timing.note('Link following', 0, 'memory'); return null; }
        if (mem && !mem.failed && !o.fresh && now() - mem.at < MEMORY_MS) { stats.cached++; timing.note('Link following', 0, 'memory'); return mem.value && Object.assign({}, mem.value, { from: 'cache' }); }
        if (store && store.getCached) {
            const c = await store.getCached('follow', key).catch(() => null);
            if (c && c.failed) { stats.cached++; timing.note('Link following', 0, 'store'); memory.set(key, { at: now(), value: null, failed: true }); return null; }
            if (c && !o.fresh) { stats.cached++; timing.note('Link following', 0, 'store'); memory.set(key, { at: now(), value: c.final ? c : null }); return c.final ? Object.assign({}, c, { from: 'cache' }) : null; }
        }
        let cur = start, pageSteps = 0;
        const hops = [], certs = [], until = Math.min(Date.now() + LINK_MS, Number.isFinite(o.until) ? o.until : Infinity);
        for (let i = 0; i < MAX_HOPS; i++) {
            if (i > 0 && Date.now() >= until) { stats.late = (stats.late || 0) + 1; break; }   // (0.6.171) where it got to
            if (now() - hour.start >= 3600 * 1000) hour = { start: now(), n: 0 };
            if (hour.n >= (all ? PER_HOUR_ALL : PER_HOUR)) { stats.refused++; return null; }   // (this instance's own limit: not kept)
            const host = new URL(cur).hostname.toLowerCase();
            if (await hostPaused(host)) { stats.paused++; return null; }
            if (!hostMayAsk(host)) return null;
            hour.n++;
            let r;
            try {
                stats.asked++;
                r = await ask(cur, 'HEAD');
                if ([400, 403, 405, 501].includes(r.status) && hostMayAsk(host)) r = await ask(cur, 'GET');
                if (r.status === 429 || r.status === 503) { pause(host, r.retryAfter); log.warn && log.warn(`follow ${host}: answered ${r.status}, not asked again for a while`); return failed(key); }
            } catch (e) {
                stats.failed++;
                log.warn && log.warn(`follow ${host}: ${String(e && e.message || e).slice(0, 120)}`);
                return failed(key);
            }
            hops.push(host);
            if (r.certSha1 && certs.length < MAX_HOPS && !certs.some(c => c.sha1 === r.certSha1)) certs.push({ host, sha1: r.certSha1 });
            let next;
            if (!(r.status >= 300 && r.status < 400) || !r.location) {
                // (0.6.135) 'all' only: a web page that sends its reader on by itself (a meta refresh, a written-out script
                // redirect) is read, never run, and its redirect followed as any step, at most PAGE_STEPS times a link.
                if (!all || pageSteps >= PAGE_STEPS || !(r.status >= 200 && r.status < 300)) break;
                if (hour.n >= PER_HOUR_ALL || !hostMayAsk(host)) break;
                hour.n++;
                let pg;
                try { stats.asked++; pg = r.html !== undefined ? r : await ask(cur, 'PAGE'); }
                catch (e) { break; }
                const to = pg && pg.html ? pageRedirect(pg.html, cur) : null;
                if (!to) break;
                try { next = withoutTracking(to); } catch (e) { break; }
                if (next === cur) break;
                pageSteps++;
                cur = next;
                if (!eligible(cur, '', o)) break;
                continue;
            }
            try { next = withoutTracking(new URL(r.location, cur).href); } catch (e) { break; }
            if (!/^https?:/i.test(next)) break;
            cur = next;
            // The next step is requested only when it may be (in 'short' mode, another short-link service; in 'all', any but
            // the ones never followed); otherwise it is where the link leads, unrequested.
            if (!eligible(cur, '', o)) break;
        }
        // (0.6.224) A link that went nowhere else still has its server's certificate (final: null, certs).
        const value = cur !== start ? Object.assign({ final: cur.slice(0, 2000), hops }, pageSteps ? { pageSteps } : {}, certs.length ? { certs } : {})
            : certs.length ? { final: null, hops, certs } : null;
        memory.set(key, { at: now(), value });
        timing.note('Link following', 0, 'network');
        if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
        if (store && store.setCached) await store.setCached('follow', key, value || { final: null }, CACHE_MS).catch(() => {});
        return value && Object.assign({}, value, { from: 'network' });
    }
    return { follow, eligible, refusal, stats, PER_EMAIL, _ask: ask, pausedUntil: (host) => paused.get(String(host || '').toLowerCase()) || 0 };
}

module.exports = { createFollower, signInWordsOnly, privateAddress, checkedLookup, withoutTracking, pageRedirect, REQUEST_MS, LINK_MS, PAGE_MAX, PAGE_STEPS, MAX_HOPS, PER_EMAIL, PER_HOUR, PER_HOUR_ALL, PER_HOST_HOUR, CACHE_MS, FAIL_MS };
