'use strict';
// (0.6.161) Settings → Policy → Landing page (off by default; needs Follow links on): what the page a link in an outside email
// ends on looks like, read once by the service itself, never run. After src/intel/follow.js has followed a link through its
// redirects, the page where it ends is asked for once (one GET) and its HTML read as text for a few facts:
//   password       a password field (<input type=password>);
//   formElsewhere  a form that sends what is typed to another site than the page's own;
//   brand          the brand the page names (its title, its site name, its first headings, a picture's alt text), read with
//                  the engine's own brand list (vendor/spruce/shared.js displayNameBrand), and brandOwner: whether the page's
//                  site is that brand's ('yes'), carries its name under another ending ('unsure') or isn't ('no'); '' for none;
//   signIn         a sign-in look (an email or user field with a password field, "sign in", "verify your account");
//   redirect       a meta refresh or a script that sends the reader on (a hint: nothing is run or followed from here);
//   parked         a parked or for-sale domain, or an error page (an HTTP error, "not found", "account suspended");
//   captcha        (0.6.235) a CAPTCHA in front of the page (Turnstile, reCAPTCHA, hCaptcha, "verify you are human");
//   pasteCommand   (0.6.235) a "paste this command" page (ClickFix): a script copying a command to the clipboard, or steps to
//                  paste into the Run box or a command line.
// Only these yes/no answers, the brand's name, the host and the HTTP status are kept (a day, per host and path): nothing of
// the page's text, its title or its address beyond the host. The signs made from them weigh 0 (measured, not counted:
// analyze.js), so no email is judged differently for them.
//
// What is never done, whatever the page says:
//   - nothing on it runs (no JavaScript), no form is ever sent, no cookie is kept or sent, no Referer;
//   - nothing else is fetched: no picture, script, style sheet, frame, or a link or redirect on the page;
//   - one GET a page, at most PAGE_MS (5 s) in all and LANDING_MAX (512 KB) read; only a web page's text (text/html or
//     XHTML) is read; anything else is closed at its headers;
//   - only http(s) on ports 80 and 443, no address written as numbers, no user name or password in the address, and each
//     host's addresses checked as the connection is made (follow.js checkedLookup): a private, loopback, link-local or
//     reserved address is refused;
//   - never a link Follow links doesn't follow (unsubscribe, password-reset and one-time links, mailing services' click
//     tracking, a verified sender's own links, the organization's own or a big brand's sites; Trusted senders and mail from
//     inside are never read), and never a page whose address follow.js wouldn't request (the same rules, as for 'all'),
//     with one exception, below;
//   - tracking codes (utm_…) and any part of the address that holds an email address are left out of the request;
//   - a fixed, neutral User-Agent that names no person, district or service.
// (0.6.163) The sign-in exception (the maintainer's decision, "Read only"): an address follow.js refuses ONLY for its sign-in
// words (login, signin, verify, auth…: follow.js refusal() 'sign-in-words'; every other refusal still applies) may be read,
// read-only, as a sign-in address: requested with its query string and fragment removed entirely (where a one-time code
// travels), and refused when its path still looks like it carries one (tokenLikePath: a random-looking segment of 20 or more
// characters, a JWT-like a.b.c, a word such as reset, magic, token, otp, one-time, confirm, unsubscribe, activate, invite,
// approve, an OAuth callback or authorize address with an id). One GET, no redirect followed (a redirect is recorded with its
// target's host only: redirectHost), every limit above. The answer says so: signInWordsException: true. Follow links itself
// never follows such a link. When follow.js refused a link at its first step for this reason (nothing was followed),
// analyze.js readLandings reads the link's own address this way.
// A failure (a timeout, a refusal, a limit reached) changes nothing: the link has no landing facts.
const dns = require('dns');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { Parser } = require('htmlparser2');
const { checkedLookup, withoutTracking, pageRedirect } = require('./follow');

const PAGE_MS = 5000, LANDING_MAX = 512 * 1024, PER_EMAIL = 3, PER_HOUR = 600, PER_HOST_HOUR = 60;
const CACHE_MS = 24 * 3600 * 1000, FAIL_MS = 30 * 60 * 1000, MEMORY_MS = 10 * 60 * 1000, MEMORY_MAX = 2000;
const UA = 'Mozilla/5.0 (compatible; page-check)';
// How much of the page's own words are looked at for the sign-in and parked phrases (in memory only, never kept).
const TEXT_MAX = 40000;
// (0.6.171) A page is parsed 8 KB at a time for at most PARSE_MS (a deeply nested page stops early: what was read is judged).
const PARSE_MS = 300, PARSE_CHUNK = 8 * 1024;

// One GET for a web page: { status, html?, truncated? } or throws (no answer in PAGE_MS, a refused address, a network error).
// Redirects are not followed (follow.js already did). Only a web page's text is read, at most maxBytes.
function fetchPage(url, { lookup = checkedLookup(dns.lookup), timeoutMs = PAGE_MS, maxBytes = LANDING_MAX } = {}) {
    return new Promise((resolveP, reject) => {
        let u;
        try { u = new URL(url); } catch (e) { reject(new Error('not an address')); return; }
        if (!/^https?:$/.test(u.protocol)) { reject(new Error('not a web address')); return; }
        u.hash = '';
        const lib = u.protocol === 'https:' ? https : http;
        let settled = false, req = null, res0 = null;
        const finish = (err, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (res0) res0.destroy();
            if (req) req.destroy();
            if (err) reject(err); else resolveP(value);
        };
        const timer = setTimeout(() => finish(Object.assign(new Error('no answer in time'), { code: 'ETIMEDOUT' })), timeoutMs);
        req = lib.request(u, { method: 'GET', lookup, agent: false, timeout: timeoutMs,
            headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1', 'accept-language': 'en' } }, (res) => {
            res0 = res;
            const out = { status: res.statusCode };
            // (0.6.163) A redirect is never followed: only its target's host is noted.
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) { try { out.redirectHost = new URL(res.headers.location, u).hostname.toLowerCase().replace(/\.$/, '').slice(0, 253); out.redirectTo = new URL(res.headers.location, u).href.slice(0, 2048); } catch (e) { /* none */ } }
            if (!/^(text\/html|application\/xhtml\+xml)\b/i.test(String(res.headers['content-type'] || ''))) { finish(null, out); return; }   // the body is never read
            const chunks = []; let size = 0;
            const done = () => { out.html = Buffer.concat(chunks).toString('utf8'); finish(null, out); };
            res.on('data', (c) => {
                if (settled) return;
                const room = maxBytes - size;
                chunks.push(c.length > room ? c.subarray(0, room) : c);
                size += Math.min(c.length, room);
                if (size >= maxBytes) { out.truncated = true; done(); }
            });
            res.on('end', done);
            res.on('error', done);
        });
        req.on('timeout', () => finish(Object.assign(new Error('no answer in time'), { code: 'ETIMEDOUT' })));
        req.on('error', (e) => finish(e));
        req.end();
    });
}

const SIGN_IN_RE = /\b(sign[\s-]?in|log[\s-]?in|log[\s-]?on|verify your (account|identity|email|mailbox)|confirm your (account|identity|password|email)|enter your password|re-?enter (your )?password|account (verification|suspended|locked|will be (closed|suspended)))\b/i;
const VERIFY_RE = /\b(verify|confirm|validate|unlock|restore) (your )?(account|identity|email|mailbox|password)\b/i;
const PARKED_RE = /\b(this domain (name )?(is|may be) for sale|buy this domain|domain (name )?(is )?parked|parked (free|domain|by)|domain parking|parkingcrew|sedoparking|bodis\.com|hugedomains|afternic|this domain is available|domain for sale|account (has been )?suspended|this account has been suspended|website (is )?(currently )?unavailable|site not found|page not found|404 not found|403 forbidden|500 internal server error|bad gateway|service unavailable|welcome to nginx|apache2? (ubuntu |debian )?default page|it works!|index of \/|coming soon)\b/i;
const CAPTCHA_RE = /challenges\.cloudflare\.com\/turnstile|\bcf-turnstile\b|\bg-recaptcha\b|google\.com\/recaptcha\/|recaptcha\/api\.js|hcaptcha\.com\/1\/api\.js|\bh-captcha\b/i;
const HUMAN_RE = /\b(verify (that )?you are (a )?human|verify you'?re (a )?human|i'?m not a robot|human verification|checking if the site connection is secure|checking your browser)\b/i;
const CLIPBOARD_RE = /navigator\s*\.\s*clipboard\s*\.\s*writeText|execCommand\s*\(\s*["']copy["']/i;
const USER_FIELD_RE = /e-?mail|user(name|id)?\b|login|log-in|account|identifier|\bid\b/i;

// What a page's HTML shows (nothing is run): see the file's head. pageUrl: the address it was fetched from.
function parsePage(html, pageUrl, E) {
    const text = String(html || '').slice(0, LANDING_MAX);
    let page;
    try { page = new URL(pageUrl); } catch (e) { page = null; }
    const host = page ? page.hostname.toLowerCase().replace(/\.$/, '') : '';
    const regOf = (h) => { try { return (E && E.registrableDomain(h)) || h; } catch (e) { return h; } };
    const st = { title: '', siteName: '', heads: [], alts: [], words: '', script: '', password: false, userField: false, formHosts: [], refresh: false };
    // (0.6.171) The open tags, with each name's positions: inTag and a closing tag take constant time (amortized) however
    // deep the page nests (stack.includes on every text node took 65 s on a 512 KB page of nested tags).
    const stack = [], at = new Map();
    const inTag = (t) => { const l = at.get(t); return !!(l && l.length); };
    const push = (n) => { let l = at.get(n); if (!l) { l = []; at.set(n, l); } l.push(stack.length); stack.push(n); };
    const closeTo = (i) => { while (stack.length > i) at.get(stack.pop()).pop(); };
    let headsLen = 0;
    const parser = new Parser({
        onopentag(name, a) {
            const n = String(name || '').toLowerCase();
            if (!['input', 'img', 'meta', 'br', 'hr', 'link', 'source', 'area', 'base', 'col', 'embed', 'param', 'track', 'wbr'].includes(n)) push(n);
            if (n === 'input') {
                const type = String(a.type || 'text').toLowerCase();
                if (type === 'password') st.password = true;
                else if (['text', 'email', 'tel', ''].includes(type) && (type === 'email' || USER_FIELD_RE.test(`${a.name || ''} ${a.id || ''} ${a.autocomplete || ''} ${a.placeholder || ''} ${a['aria-label'] || ''}`))) st.userField = true;
                if (['submit', 'button'].includes(type) && a.value && st.words.length < TEXT_MAX) st.words += ` ${a.value}`;
                if (a.placeholder && st.words.length < TEXT_MAX) st.words += ` ${a.placeholder}`;
            } else if (n === 'form') {
                let to = null;
                try { to = new URL(String(a.action || '').trim() || pageUrl, pageUrl); } catch (e) { to = null; }
                if (to && /^https?:$/.test(to.protocol)) st.formHosts.push(to.hostname.toLowerCase().replace(/\.$/, ''));
            } else if (n === 'meta') {
                if (/^\s*refresh\s*$/i.test(String(a['http-equiv'] || ''))) st.refresh = true;
                if (/^(og:site_name|application-name|og:title)$/i.test(String(a.property || a.name || '')) && a.content && st.siteName.length < 200) st.siteName += ` ${a.content}`;
            } else if (n === 'img' && a.alt && st.alts.length < 10) st.alts.push(String(a.alt).slice(0, 100));
        },
        ontext(t) {
            if (inTag('script')) { if (st.script.length < 64 * 1024) st.script += t; return; }
            if (inTag('style') || inTag('noscript') || inTag('template')) return;
            if (inTag('title')) { if (st.title.length < 300) st.title += t; return; }
            if ((inTag('h1') || inTag('h2')) && headsLen < 300 && st.heads.length < 50) { st.heads.push(t); headsLen += t.length + 1; }
            if (st.words.length < TEXT_MAX) st.words += ` ${t}`;
        },
        onclosetag(name) {
            const n = String(name || '').toLowerCase();
            const l = at.get(n);
            if (l && l.length) closeTo(l[l.length - 1]);
        }
    }, { decodeEntities: true, lowerCaseTags: true, lowerCaseAttributeNames: true });
    // (0.6.171) In parts, within PARSE_MS: htmlparser2 itself slows down on a page nested thousands of tags deep (3 to 5 s on
    // 512 KB), and the parse runs on the service's only thread. Past the budget, what was read so far is judged.
    try {
        const until = Date.now() + PARSE_MS;
        for (let i = 0; i < text.length && Date.now() < until; i += PARSE_CHUNK) parser.write(text.slice(i, i + PARSE_CHUNK));
        if (Date.now() < until) parser.end();
    } catch (e) { /* what was read so far */ }
    const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim();
    const title = clean(st.title).slice(0, 200), words = clean(st.words).slice(0, TEXT_MAX);
    // The brand the page names: its title first, then its site name, its headings, a picture's alt text (a logo).
    let brand = null;
    for (const s of [title, clean(st.siteName), clean(st.heads.join(' ')), ...st.alts.map(clean)]) {
        if (!s) continue;
        try { brand = E && E.displayNameBrand(s.slice(0, 200)); } catch (e) { brand = null; }
        if (brand) break;
    }
    let brandOwner = '';
    if (brand && host) {
        let owned = false;
        try { owned = !!E.senderDomainOwnedBy(brand, host); } catch (e) { owned = false; }
        let sameName = false;
        try { sameName = E.companyNameOf(regOf(host)) === brand.name; } catch (e) { sameName = false; }
        brandOwner = owned ? 'yes' : sameName ? 'unsure' : 'no';
    }
    const reg = host ? regOf(host) : '';
    const formElsewhere = !!reg && st.formHosts.some(h => h && regOf(h) !== reg);
    const look = `${title} ${words}`;
    const signIn = (st.password && (st.userField || SIGN_IN_RE.test(look))) || (st.userField && VERIFY_RE.test(look));
    let redirect = st.refresh;
    if (!redirect) { try { redirect = !!pageRedirect(text, pageUrl); } catch (e) { redirect = false; } }
    if (!redirect) redirect = /\b(?:window|document|top|self)\s*\.\s*location\b|\blocation\s*\.\s*(?:href\s*=|replace\s*\(|assign\s*\()|\blocation\s*=\s*[^=]/.test(st.script);
    const parked = PARKED_RE.test(`${title} ${words.slice(0, 4000)}`);
    // (0.6.235) A CAPTCHA in front of the page (Cloudflare Turnstile, reCAPTCHA, hCaptcha, or "verify you are human"): phishing
    // kits put one there so automatic checks see only the CAPTCHA. And the "paste this command" page (ClickFix): a script
    // that copies a command to the clipboard, or steps telling the reader to paste into the Run box or a command line.
    const captcha = CAPTCHA_RE.test(text) || HUMAN_RE.test(look);
    let pasteCommand = false;
    try {
        const Lu = require('../engine/lures');
        pasteCommand = (CLIPBOARD_RE.test(text) && Lu.COMMAND_RE.test(text)) || (Lu.RUN_STEP_RE.test(look) && Lu.PASTE_STEP_RE.test(look) && (Lu.COMMAND_RE.test(text) || Lu.LURE_RE.test(look)));
    } catch (e) { pasteCommand = false; }
    return { password: st.password, formElsewhere, brand: brand ? String(brand.name).slice(0, 40) : '', brandOwner, signIn: !!signIn, redirect: !!redirect, parked, captcha, pasteCommand: !!pasteCommand };
}

// The address as it is requested: no #part, no tracking codes, and no query value holding an email address (a phishing page's
// link often carries the reader's own address, to fill it in: the service never sends it). null when the path itself holds one.
function sendable(url) {
    let u;
    try { u = new URL(withoutTracking(url)); } catch (e) { return null; }
    u.hash = '';
    if (/@|%40/i.test(u.pathname)) return null;
    for (const [k, v] of [...u.searchParams.entries()]) if (/@/.test(v) || /@|%40/i.test(k)) u.searchParams.delete(k);
    return u.href;
}

// (0.6.163) Whether a sign-in address's path still looks like it carries a one-time code or a reader's own token (it is then
// never requested, even without its query): a segment of 20 or more characters that looks random (hex, or letters and digits
// or mixed case with no word-like parts and high entropy), a JWT-like a.b.c, a one-time word, or an OAuth callback or
// authorize address with an id.
const TOKEN_WORD_RE = /(^|[^a-z])(reset|magic|token|tokens|otp|onetime|one-time|one_time|confirm\w*|unsubscribe|unsub|activat\w*|invit\w*|approv\w*|oauth\w*|nonce|ticket|passcode|passwordless)(?![a-z])/i;
const JWT_RE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
function entropy(s) {
    const n = new Map();
    for (const c of s) n.set(c, (n.get(c) || 0) + 1);
    let e = 0;
    for (const k of n.values()) { const p = k / s.length; e -= p * Math.log2(p); }
    return e;
}
function randomLooking(seg) {
    const s = String(seg || '');
    if (s.length < 20) return false;
    if (/^[0-9a-f]{20,}$/i.test(s)) return true;
    if (/[^A-Za-z0-9_\-+=~.%/]/.test(s)) return false;
    const parts = s.split(/[-_.~]+/).filter(Boolean);
    if (parts.every(p => /^[a-z]{1,15}$/.test(p) || /^[A-Z][a-z]{1,14}$/.test(p) || /^\d{1,8}$/.test(p))) return false;   // a word-like slug
    const mixed = (/\d/.test(s) && /[a-z]/i.test(s)) || (/[a-z]/.test(s) && /[A-Z]/.test(s));
    return mixed && entropy(s) >= 3;
}
function tokenLikePath(pathname) {
    const raw = String(pathname || '');
    let dec = raw;
    for (let i = 0; i < 2; i++) { try { dec = decodeURIComponent(dec); } catch (e) { break; } }
    if (JWT_RE.test(raw) || JWT_RE.test(dec)) return true;
    if (TOKEN_WORD_RE.test(dec)) return true;
    const segs = [...new Set([...raw.split('/'), ...dec.split('/')])].filter(Boolean);
    if (segs.some(randomLooking)) return true;
    if (segs.some(g => /^(callback|authori[sz]e|cb)$/i.test(g)) && segs.some(g => !/^(callback|authori[sz]e|cb)$/i.test(g) && (/\d/.test(g) || /^[A-Za-z0-9_-]{12,}$/.test(g)))) return true;
    return false;
}
// The address a sign-in address is requested at: no query string, no fragment; null when it can't be (a token-like path, an
// email address in the path).
function signInAddress(url) {
    let u;
    try { u = new URL(url); } catch (e) { return null; }
    if (!/^https?:$/.test(u.protocol) || u.username || u.password) return null;
    u.search = ''; u.hash = '';
    if (/@|%40/i.test(u.pathname) || tokenLikePath(u.pathname)) return null;
    return u.href;
}

// The landing-page reader. follower: follow.js's (its eligible() decides what may be requested, as for 'all'); get: the page
// request (tests); resolve: the DNS lookup used by the checked lookup (tests); onRead: called once per page read from the
// network (Health's count of pages read today).
function createLandingReader({ engine, follower, store = null, log = console, get = null, resolve = null, now = () => Date.now(), onRead = null } = {}) {
    const E = engine;
    const lookup = checkedLookup(resolve || dns.lookup);
    const ask = get || ((url) => fetchPage(url, { lookup }));
    const memory = new Map(), perHost = new Map();
    let hour = { start: now(), n: 0 };
    const stats = { read: 0, cached: 0, refused: 0, failed: 0 };
    const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.$/, ''); } catch (e) { return ''; } };

    // Whether a page may be requested, and at which address: what follow.js would request in 'all' mode ({ target, signIn:
    // false }), or (0.6.163) an address it refuses only for its sign-in words, as a sign-in address ({ target, signIn: true }:
    // no query, no token-like path); null for anything else. o.text: the link's text, when the link's own address is read.
    function access(url, o = {}) {
        if (!follower || typeof follower.eligible !== 'function') return null;
        const opts = Object.assign({}, o, { mode: 'all' }), text = String(o.text || '');
        let why;
        try { why = typeof follower.refusal === 'function' ? follower.refusal(url, text, opts) : (follower.eligible(url, text, opts) ? null : 'refused'); } catch (e) { return null; }
        if (why === null) { const target = sendable(url); return target ? { target, signIn: false } : null; }
        if (why !== 'sign-in-words') return null;
        const target = signInAddress(url);
        return target ? { target, signIn: true } : null;
    }
    const eligible = (url, o = {}) => !!access(url, o);
    const keyOf = (url, signIn) => { let u; try { u = new URL(url); } catch (e) { return ''; } return crypto.createHash('sha256').update(`spruce-landing|${signIn ? 'sign-in|' : ''}${u.hostname.toLowerCase()}|${u.pathname}`).digest('hex').slice(0, 32); };
    const remember = async (key, value, ms) => {
        memory.set(key, { at: now(), value });
        if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
        if (store && store.setCached) await store.setCached('landing', key, value || { failed: true }, ms).catch(() => {});
    };

    // What the page at url shows: { host, status, password, formElsewhere, brand, brandOwner, signIn, parked, redirect, from }
    // (and redirectHost for an HTTP redirect, signInWordsException: true for a sign-in address) or null (not read: not allowed,
    // a limit, a failure). o: { orgDomains, senderDomain, verified, fresh, text }.
    async function read(url, o = {}) {
        const may = access(url, o);
        if (!may) { stats.refused++; return null; }
        const target = may.target, host = hostOf(target), key = keyOf(target, may.signIn);
        if (!host || !key) return null;
        const mem = memory.get(key);
        if (mem && !mem.value && now() - mem.at < FAIL_MS) { stats.cached++; return null; }
        if (mem && mem.value && !o.fresh && now() - mem.at < MEMORY_MS) { stats.cached++; return Object.assign({}, mem.value, { from: 'cache' }); }
        if (store && store.getCached) {
            const c = await store.getCached('landing', key).catch(() => null);
            if (c && c.failed) { stats.cached++; memory.set(key, { at: now(), value: null }); return null; }
            if (c && c.host && !o.fresh) { stats.cached++; memory.set(key, { at: now(), value: c }); return Object.assign({}, c, { from: 'cache' }); }
        }
        if (now() - hour.start >= 3600 * 1000) hour = { start: now(), n: 0 };
        if (hour.n >= PER_HOUR) { stats.refused++; return null; }
        let c = perHost.get(host);
        if (!c || now() - c.start >= 3600 * 1000) { c = { start: now(), n: 0 }; perHost.set(host, c); if (perHost.size > 500) perHost.delete(perHost.keys().next().value); }
        if (c.n >= PER_HOST_HOUR) { stats.refused++; return null; }
        hour.n++; c.n++;
        let r;
        try { r = await ask(target); }
        catch (e) {
            stats.failed++;
            log.warn && log.warn(`landing page ${host}: ${String(e && e.message || e).slice(0, 120)}`);
            await remember(key, null, FAIL_MS);
            return null;
        }
        stats.read++;
        if (onRead) { try { await onRead(); } catch (e) { /* only a count */ } }
        const status = Number(r && r.status) || 0;
        const facts = r && typeof r.html === 'string' ? parsePage(r.html, target, E)
            : { password: false, formElsewhere: false, brand: '', brandOwner: '', signIn: false, redirect: status >= 300 && status < 400, parked: false, captcha: false, pasteCommand: false };
        if (status >= 400) facts.parked = true;
        if (status >= 300 && status < 400) facts.redirect = true;
        const value = Object.assign({ host: host.slice(0, 253), status }, facts,
            status >= 300 && status < 400 && r && r.redirectHost ? { redirectHost: String(r.redirectHost).slice(0, 253) } : {},
            may.signIn ? { signInWordsException: true } : {});
        await remember(key, value, CACHE_MS);
        return Object.assign({}, value, { from: 'network' });
    }
    // (0.6.227) A Google Form a link leads to (analyze.js readForms; 0.6.229: any link or written address, not only a QR code's):
    // what its questions ask for, read once, never sent or
    // run. Only https://docs.google.com/forms/d/… and https://forms.gle/… (one redirect, only to such a form); the form is
    // asked for at its own address with no query (no prefilled answers, no tracking). Kept a day per form, by a one-way hash:
    // { asks: ['a password', …] } only, never the form's words. null when not read.
    async function readForm(url) {
        const target = formAddress(url);
        if (!target) return null;
        const key = crypto.createHash('sha256').update(`spruce-form|${target}`).digest('hex').slice(0, 32);
        const mem = memory.get(key);
        if (mem && now() - mem.at < (mem.value ? MEMORY_MS : FAIL_MS)) { stats.cached++; return mem.value; }
        if (store && store.getCached) {
            const c = await store.getCached('landing', key).catch(() => null);
            if (c && Array.isArray(c.asks)) { stats.cached++; memory.set(key, { at: now(), value: c }); return c; }
            if (c && c.failed) { stats.cached++; memory.set(key, { at: now(), value: null }); return null; }
        }
        if (now() - hour.start >= 3600 * 1000) hour = { start: now(), n: 0 };
        if (hour.n >= PER_HOUR) { stats.refused++; return null; }
        let page = target, r = null;
        try {
            for (let step = 0; step < 2; step++) {
                hour.n++;
                r = await ask(page);
                stats.read++;
                if (onRead) { try { await onRead(); } catch (e) { /* only a count */ } }
                const st = Number(r && r.status) || 0;
                if (st >= 300 && st < 400 && step === 0 && r.redirectTo) { const next = formAddress(r.redirectTo, true); if (!next) { r = null; break; } page = next; continue; }
                break;
            }
        } catch (e) { r = null; stats.failed++; log.warn && log.warn(`Google Form: ${String(e && e.message || e).slice(0, 120)}`); }
        if (!r || typeof r.html !== 'string' || (Number(r.status) || 0) >= 300) { await remember(key, null, FAIL_MS); return null; }
        const value = { asks: formAsks(r.html) };
        await remember(key, value, CACHE_MS);
        return value;
    }
    return { read, readForm, eligible, stats, PER_EMAIL };
}

// (0.6.227) A Google Form's own address, or null: https://docs.google.com/forms/d/<id>/viewform (no query), or a forms.gle
// short link (unless onlyForm: then only the form itself, for the short link's redirect).
function formAddress(url, onlyForm = false) {
    let u;
    try { u = new URL(String(url || '')); } catch (e) { return null; }
    if (u.protocol !== 'https:' || u.port || u.username || u.password) return null;
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (host === 'forms.gle' && !onlyForm) { const m = /^\/([A-Za-z0-9_-]{6,40})\/?$/.exec(u.pathname); return m ? `https://forms.gle/${m[1]}` : null; }
    if (host !== 'docs.google.com') return null;
    const m = /^\/forms(?:\/u\/\d+)?\/d\/(e\/)?([A-Za-z0-9_-]{20,120})(?:\/|$)/.exec(u.pathname);
    return m ? `https://docs.google.com/forms/d/${m[1] || ''}${m[2]}/viewform` : null;
}
// (0.6.227) What a form's questions ask for that a form has no business asking: sign-in details or numbers a thief uses. Read
// from the question titles and descriptions in the page's text (Google writes them into the page, FB_PUBLIC_LOAD_DATA_).
const FORM_ASKS = [
    ['a password', /\b(pass ?words?|passcodes?|pass ?phrases?|contrase[nñ]as?|mot de passe)\b/i],
    ['a sign-in code', /\b(verification|security|sign[\s-]?in|login|one[\s-]?time|2fa|mfa|authenticat\w*) codes?\b|\bpin( number| code)?\b/i],
    ['a user name and sign-in', /\b(user ?names?|login (id|name|details|credentials)|sign[\s-]?in (details|credentials)|(account|login|school|network|e-?mail) credentials)\b/i],
    ['a Social Security number', /\b(social security|ssn)\b/i],
    ['a bank account or card number', /\b(bank account|account and routing|routing (and account )?numbers?|card numbers?|credit card|debit card|cvv|cvc|security code on (the|your) card|expiration date)\b/i],
    ['a driver\'s license or passport number', /\b(driver'?s? licen[cs]e|passport) (numbers?|no\.?|#)/i]
];
function formAsks(html) {
    let text = '';
    const m = /FB_PUBLIC_LOAD_DATA_\s*=\s*(\[[\s\S]*?\]);\s*<\/script>/.exec(String(html || ''));
    if (m) {
        try { const strings = []; const walk = (x) => { if (typeof x === 'string') strings.push(x); else if (Array.isArray(x)) x.forEach(walk); }; walk(JSON.parse(m[1])); text = strings.join('\n'); } catch (e) { text = ''; }
    }
    if (!text) text = String(html || '').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ');
    text = text.slice(0, TEXT_MAX * 2);
    return FORM_ASKS.filter(([, re]) => re.test(text)).map(([what]) => what);
}

module.exports = { formAddress, formAsks, createLandingReader, fetchPage, parsePage, sendable, signInAddress, tokenLikePath, PAGE_MS, LANDING_MAX, PARSE_MS, PER_EMAIL, PER_HOUR, PER_HOST_HOUR, CACHE_MS, FAIL_MS, UA };
