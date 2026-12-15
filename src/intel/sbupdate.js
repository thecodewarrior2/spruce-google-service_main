'use strict';
// (0.6.140) Google Safe Browsing's Update API (v4): Google's lists of dangerous sites, kept here, so a link is checked
// without asking Google, and without sending Google the link.
//
// Google's lists hold the first bytes (a "prefix", mostly 4) of the SHA-256 of each listed address, in Google's own form
// (canonicalize below: its host lowercased, escapes undone and done again its way, "/../" resolved...). A link is turned
// into the same form and into up to 30 expressions (its host and up to 4 parent domains, each with the exact path, the
// path without its query, and up to 4 leading folders: expressions), and each one's SHA-256 looked for in the lists.
//   - No prefix found (almost every link): clean. Nothing is sent anywhere.
//   - A prefix found: it could be another address with the same first bytes, so Google is asked for the full hashes
//     that start with it (fullHashes:find: the prefix only, never the address), and the link is dangerous only if one is
//     its own. Google says how long that answer stands (cacheDuration, negativeCacheDuration).
//
// The lists are downloaded for the whole installation (update: the hourly job, and at most every UPDATE_EVERY_MS after a
// Gmail notification), kept in the store (blobs sbl_<type>_<platform>, shared by every instance), and only what changed
// since the last download comes each time (Google's state for each list; its checksum proves the copy whole: a copy that
// doesn't match is downloaded whole again). Each instance loads the shared copy, and looks for a newer one every
// RELOAD_CHECK_MS. A copy older than STALE_MS isn't used (threats.js then asks the Lookup API, as before 0.6.140).
//
// Memory: a list's 4-byte prefixes in a sorted Uint32Array (4 bytes each), the few longer ones in a Set; each list is
// asked for at most MAX_ENTRIES prefixes (Google keeps the most relevant within that).
const crypto = require('crypto');
const zlib = require('zlib');
const url = require('url');

const API = 'https://safebrowsing.googleapis.com/v4';
const WANTED_TYPES = ['SOCIAL_ENGINEERING', 'MALWARE', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'];
const TYPE_WORDS = { MALWARE: 'malware', SOCIAL_ENGINEERING: 'phishing or a deceptive site', UNWANTED_SOFTWARE: 'unwanted software', POTENTIALLY_HARMFUL_APPLICATION: 'a harmful app' };
const MAX_ENTRIES = 1 << 20;                     // per list (Google: a power of 2, 2^10 to 2^20)
const UPDATE_EVERY_MS = 30 * 60 * 1000;          // at most this often (or Google's minimumWaitDuration, if longer)
const RELOAD_CHECK_MS = 5 * 60 * 1000;
const STALE_MS = 6 * 60 * 60 * 1000;             // a copy not updated for this long isn't used
const LISTS_CHECK_MS = 24 * 60 * 60 * 1000;      // which lists Google offers: asked again once a day
const STATE = 'sbLists';
const MAGIC = Buffer.from('SBL1');

// --- Google's form of an address (developers.google.com/safe-browsing/v4/urls-hashing) ---------------------------------
// Bytes as a "binary" string (one character per byte), so an escape like %80 stays one byte.
const bytesOf = (s) => Buffer.from(String(s), 'utf8').toString('latin1');
function unescapeAll(s) {
    for (let i = 0; i < 1024; i++) {
        const next = s.replace(/%([0-9a-fA-F]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
        if (next === s) return s;
        s = next;
    }
    return s;
}
function escapeOdd(s) {
    let out = '';
    for (const ch of s) {
        const c = ch.charCodeAt(0);
        out += c <= 32 || c >= 127 || ch === '#' || ch === '%' ? `%${c.toString(16).toUpperCase().padStart(2, '0')}` : ch;
    }
    return out;
}
// A host that is an IPv4 address in any form browsers accept (3279880203, 0xc3.0177.0.11, 195.127.11) as four numbers.
function ipv4(host) {
    const parts = host.split('.');
    if (parts.length < 1 || parts.length > 4 || parts.some(p => p === '')) return null;
    const nums = [];
    for (const p of parts) {
        let n;
        if (/^0x[0-9a-f]*$/i.test(p)) n = p.length === 2 ? 0 : parseInt(p.slice(2), 16);
        else if (/^0[0-7]*$/.test(p)) n = parseInt(p, 8) || 0;
        else if (/^[1-9][0-9]*$/.test(p)) n = parseInt(p, 10);
        else return null;
        if (!Number.isFinite(n)) return null;
        nums.push(n);
    }
    const last = nums.pop();
    if (nums.some(n => n > 255) || last >= 2 ** (8 * (4 - nums.length))) return null;
    let v = last;
    nums.forEach((n, i) => { v += n * 2 ** (8 * (3 - i)); });
    return [v >>> 24 & 255, v >>> 16 & 255, v >>> 8 & 255, v & 255].join('.');
}
function canonicalHost(raw) {
    let h = unescapeAll(raw).replace(/^\.+|\.+$/g, '').replace(/\.{2,}/g, '.').toLowerCase();
    if (/[^\x00-\x7f]/.test(h)) {
        // (a Unicode name, as the bytes of its UTF-8: its punycode form, as browsers ask for it)
        try { const a = url.domainToASCII(Buffer.from(h, 'latin1').toString('utf8')); if (a) h = a; } catch (e) { /* kept */ }
    }
    return ipv4(h) || h;
}
function canonicalPath(raw) {
    const p = unescapeAll(raw || '/');
    const segs = p.split('/');
    const out = [];
    for (let i = 0; i < segs.length; i++) {
        const s = segs[i];
        if (s === '' || s === '.') continue;
        if (s === '..') { out.pop(); continue; }
        out.push(s);
    }
    const last = segs[segs.length - 1];
    const dir = p.endsWith('/') || last === '.' || last === '..';
    return `/${out.join('/')}${out.length && dir ? '/' : ''}`;
}
// { host, path, query } in Google's form (query: null without "?"), or null for what isn't a web address.
function canonicalize(input) {
    let s = bytesOf(input).replace(/[\t\r\n]/g, '').trim();
    const hash = s.indexOf('#');
    if (hash >= 0) s = s.slice(0, hash);
    const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(s);
    let scheme = 'http';
    if (m) { scheme = m[1].toLowerCase(); s = s.slice(m[0].length); }
    else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d*(?:[/?]|$))/.test(s)) return null;   // (mailto:, tel:…; not "host:8080/")
    if (scheme !== 'http' && scheme !== 'https') return null;
    // (0.6.180) A browser reads "\" as "/" in a web address: "phish.example\@good.example" opens phish.example.
    s = s.replace(/\\/g, '/');
    const end = s.search(/[/?]/);
    let auth = end < 0 ? s : s.slice(0, end), rest = end < 0 ? '' : s.slice(end);
    auth = auth.slice(auth.lastIndexOf('@') + 1).replace(/:\d*$/, '');
    const host = canonicalHost(auth);
    if (!host) return null;
    const q = rest.indexOf('?');
    const path = canonicalPath(q < 0 ? rest : rest.slice(0, q));
    const query = q < 0 ? null : unescapeAll(rest.slice(q + 1));
    return { scheme, host: escapeOdd(host), path: escapeOdd(path), query: query === null ? null : escapeOdd(query) };
}
const canonicalUrl = (input) => { const c = canonicalize(input); return c ? `${c.scheme}://${c.host}${c.path}${c.query === null ? '' : `?${c.query}`}` : null; };
// The expressions Google hashes for an address (at most 5 hosts × 6 paths).
function expressions(input) {
    const c = typeof input === 'string' ? canonicalize(input) : input;
    if (!c) return [];
    const hosts = [c.host];
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(c.host)) {
        const parts = c.host.split('.');
        for (let i = Math.max(1, parts.length - 5); i < parts.length - 1 && hosts.length < 5; i++) hosts.push(parts.slice(i).join('.'));
    }
    const paths = [];
    if (c.query !== null) paths.push(`${c.path}?${c.query}`);
    paths.push(c.path);
    const segs = c.path.split('/').slice(1, -1);       // the folders (the last part is a file or empty)
    let p = '/';
    paths.push(p);
    for (let i = 0; i < segs.length && i < 3; i++) { p += `${segs[i]}/`; paths.push(p); }
    const out = new Set();
    for (const h of hosts) for (const x of paths) out.add(h + x);
    return [...out];
}
const sha256 = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'latin1')).digest();

// --- A list: its prefixes, and Google's changes applied to them -------------------------------------------------------
// { u32: Uint32Array (sorted), long: [Buffer] (sorted, longer than 4 bytes), state, count }
const emptyList = () => ({ u32: new Uint32Array(0), long: [], state: '', count: 0 });
// Every prefix in Google's order (bytes compared one by one; a shorter one first when it starts the other): fn(i, kind, j).
function walk(list, fn) {
    let a = 0, b = 0, i = 0;
    const A = list.u32, L = list.long;
    while (a < A.length || b < L.length) {
        let takeA;
        if (b >= L.length) takeA = true;
        else if (a >= A.length) takeA = false;
        else { const x = L[b].readUInt32BE(0); takeA = A[a] <= x; }
        if (takeA) fn(i++, 'u', a++); else fn(i++, 'l', b++);
    }
}
function checksumOf(list) {
    const h = crypto.createHash('sha256');
    const buf = Buffer.alloc(64 * 1024);
    let n = 0;
    const flush = () => { if (n) h.update(buf.subarray(0, n)); n = 0; };
    walk(list, (i, kind, j) => {
        if (kind === 'u') { if (n + 4 > buf.length) flush(); buf.writeUInt32BE(list.u32[j], n); n += 4; }
        else { flush(); h.update(list.long[j]); }
    });
    flush();
    return h.digest('base64');
}
// Google's answer for one list applied to it (removals first, by their place in the old list; then additions). Throws on
// what can't be applied (an unknown compression); the checksum is the caller's to compare.
function applyUpdate(list, r) {
    const base = r.responseType === 'FULL_UPDATE' ? emptyList() : list;
    const removed = new Set();
    for (const rm of r.removals || []) {
        if (rm.compressionType && rm.compressionType !== 'RAW') throw new Error(`unknown compression ${rm.compressionType}`);
        for (const x of (rm.rawIndices && rm.rawIndices.indices) || []) removed.add(Number(x));
    }
    const u = [], l = [];
    walk(base, (i, kind, j) => { if (removed.has(i)) return; if (kind === 'u') u.push(base.u32[j]); else l.push(base.long[j]); });
    for (const add of r.additions || []) {
        if (add.compressionType && add.compressionType !== 'RAW') throw new Error(`unknown compression ${add.compressionType}`);
        const rh = add.rawHashes || {};
        const size = Number(rh.prefixSize) || 4, bytes = Buffer.from(rh.rawHashes || '', 'base64');
        if (size < 4 || size > 32 || bytes.length % size) throw new Error('a malformed addition');
        for (let k = 0; k < bytes.length; k += size) {
            if (size === 4) u.push(bytes.readUInt32BE(k)); else l.push(Buffer.from(bytes.subarray(k, k + size)));
        }
    }
    const u32 = Uint32Array.from(u).sort();
    let w = 0;
    for (let k = 0; k < u32.length; k++) if (k === 0 || u32[k] !== u32[k - 1]) u32[w++] = u32[k];
    const long = l.sort(Buffer.compare).filter((x, k, a) => k === 0 || !x.equals(a[k - 1]));
    const out = { u32: u32.slice(0, w), long, state: r.newClientState || '' };
    out.count = out.u32.length + out.long.length;
    return out;
}
// Whether a full hash starts with a prefix of the list.
function hasPrefix(list, full) {
    const v = full.readUInt32BE(0);
    const A = list.u32;
    let lo = 0, hi = A.length - 1;
    while (lo <= hi) { const mid = (lo + hi) >>> 1; if (A[mid] === v) return 4; if (A[mid] < v) lo = mid + 1; else hi = mid - 1; }
    if (!list.longSet) list.longSet = new Map(list.long.map(x => [x.toString('hex'), x.length]));
    for (const [hex, len] of list.longSet) if (full.subarray(0, len).toString('hex') === hex) return len;
    return 0;
}
function encode(list) {
    const head = Buffer.alloc(8);
    MAGIC.copy(head, 0); head.writeUInt32BE(list.u32.length, 4);
    const u = Buffer.alloc(list.u32.length * 4);
    for (let k = 0; k < list.u32.length; k++) u.writeUInt32BE(list.u32[k], k * 4);
    const n = Buffer.alloc(4); n.writeUInt32BE(list.long.length, 0);
    const longs = list.long.map(x => Buffer.concat([Buffer.from([x.length]), x]));
    return zlib.gzipSync(Buffer.concat([head, u, n, ...longs]), { level: 1 });
}
function decode(gz, state) {
    const b = zlib.gunzipSync(gz);
    if (!b.subarray(0, 4).equals(MAGIC)) throw new Error('not a list');
    const n = b.readUInt32BE(4);
    const u32 = new Uint32Array(n);
    for (let k = 0; k < n; k++) u32[k] = b.readUInt32BE(8 + k * 4);
    let o = 8 + n * 4;
    const m = b.readUInt32BE(o); o += 4;
    const long = [];
    for (let k = 0; k < m; k++) { const len = b[o]; long.push(Buffer.from(b.subarray(o + 1, o + 1 + len))); o += 1 + len; }
    return { u32, long, state, count: n + m };
}
const durationMs = (d) => { const m = /^([\d.]+)s$/.exec(String(d || '')); return m ? Math.round(parseFloat(m[1]) * 1000) : 0; };
const listId = (l) => `${l.threatType}_${l.platformType}`;

// http: src/intel/http.js; key(): the API key in use (null: none); on(): Safe Browsing turned on; sbKey: where a refused
// key is noted (optional).
function createSbLists({ http, store, key, on = () => true, sbKey = null, version = '0', now = () => Date.now(), log = console }) {
    const client = { clientId: 'spruce-mail-protection', clientVersion: version };
    let loaded = null;              // { lists: Map(id → list), versions: { id: updated }, at }
    let lastCheck = 0, loading = null;
    const positive = new Map();     // full hash (hex) → { type, until }
    const negative = new Map();     // prefix (hex) → until

    async function post(path, body, k) {
        const res = await http.request(`${API}/${path}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': k }, body: JSON.stringify(body) }, 60000);
        if (!res.ok) {
            let why = '';
            try { why = String((((await res.json()) || {}).error || {}).message || ''); } catch (e) { /* not JSON */ }
            throw Object.assign(new Error(`HTTP ${res.status}${why ? `: ${why.slice(0, 120)}` : ''}`), { status: res.status });
        }
        return res.json();
    }
    async function offered(k) {
        const res = await http.request(`${API}/threatLists`, { headers: { 'x-goog-api-key': k } }, 20000);
        if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
        const all = ((await res.json()) || {}).threatLists || [];
        // Each wanted type's list for any platform (or, without one, for all platforms), of addresses.
        const out = [];
        for (const t of WANTED_TYPES) {
            const of = all.filter(l => l.threatType === t && l.threatEntryType === 'URL');
            const pick = of.find(l => l.platformType === 'ANY_PLATFORM') || of.find(l => l.platformType === 'ALL_PLATFORMS');
            if (pick) out.push({ threatType: t, platformType: pick.platformType, threatEntryType: 'URL' });
        }
        return out;
    }

    // Downloads what changed (every list, whole, the first time). { updated: [ids], changed, entries } or { skipped } or
    // { error }. force: even before Google's wait or UPDATE_EVERY_MS is over.
    async function update({ force = false } = {}) {
        if (!on()) return { skipped: 'Safe Browsing is off' };
        const k = await key();
        if (!k) return { skipped: 'no key' };
        const st = Object.assign({ lists: {} }, (await store.getState(STATE).catch(() => null)) || {});
        if (!force && st.nextAt && now() < st.nextAt) return { skipped: 'not due' };
        st.lastAttempt = now();
        st.nextAt = now() + UPDATE_EVERY_MS;
        await store.setState(STATE, st);
        try {
            if (!st.offered || !st.offeredAt || now() - st.offeredAt > LISTS_CHECK_MS) { st.offered = await offered(k); st.offeredAt = now(); }
            if (!st.offered.length) throw new Error('Google offers none of the lists');
            const have = await ready({ any: true }) || { lists: new Map() };
            const res = await post('threatListUpdates:fetch', {
                client,
                listUpdateRequests: st.offered.map(l => ({ threatType: l.threatType, platformType: l.platformType, threatEntryType: 'URL',
                    // (the state kept with the copy itself: the changes Google sends are from that copy)
                    state: (have.lists.get(listId(l)) || {}).state || '',
                    constraints: { maxUpdateEntries: MAX_ENTRIES, maxDatabaseEntries: MAX_ENTRIES, supportedCompressions: ['RAW'] } }))
            }, k);
            const wait = durationMs(res.minimumWaitDuration);
            st.nextAt = now() + Math.max(UPDATE_EVERY_MS, wait);
            const updated = [], bad = [];
            let changed = 0;
            for (const r of res.listUpdateResponses || []) {
                const id = listId(r);
                const old = have.lists.get(id) || emptyList();
                const next = applyUpdate(old, r);
                const sum = r.checksum && r.checksum.sha256;
                if (sum && checksumOf(next) !== sum) {
                    // (Google: a copy that doesn't match is cleared, and downloaded whole next time)
                    bad.push(id);
                    await store.putBlob(`sbl_${id}`, encode(emptyList()), { updated: now(), count: 0, state: '' });
                    st.lists[id] = { threatType: r.threatType, platformType: r.platformType, count: 0, error: 'its copy didn\'t match Google\'s checksum; downloaded whole at the next update', updated: (st.lists[id] || {}).updated || null };
                    st.nextAt = now() + 60 * 1000;
                    continue;
                }
                const same = r.responseType !== 'FULL_UPDATE' && !(r.additions || []).length && !(r.removals || []).length;
                // (nothing changed: the copy, and its state, stay as they are; Google's changes from that state are still right)
                if (!same) {
                    await store.putBlob(`sbl_${id}`, encode(next), { updated: now(), count: next.count, state: next.state });
                    changed++;
                }
                st.lists[id] = { threatType: r.threatType, platformType: r.platformType, count: next.count, updated: now() };
                updated.push(id);
            }
            st.okAt = now();
            st.error = bad.length ? `${bad.length} list${bad.length === 1 ? '' : 's'} to download again (checksum)` : null;
            await store.setState(STATE, st);
            lastCheck = 0;
            if (sbKey) await sbKey.noteResult(true, null).catch(() => {});
            return { updated, changed, again: bad, entries: Object.values(st.lists).reduce((n, l) => n + (l.count || 0), 0) };
        } catch (e) {
            st.error = String(e.message || e).slice(0, 160);
            if (e.status === 429) st.nextAt = now() + 2 * UPDATE_EVERY_MS;
            await store.setState(STATE, st).catch(() => {});
            if (sbKey && (e.status === 400 || e.status === 403)) await sbKey.noteResult(false, st.error).catch(() => {});
            return { error: st.error };
        }
    }

    async function load() {
        const st = (await store.getState(STATE).catch(() => null)) || {};
        const lists = new Map(), versions = {};
        for (const l of st.offered || []) {
            const id = listId(l);
            const info = await store.blobInfo(`sbl_${id}`);
            if (!info) continue;
            versions[id] = info.updated;
            if (loaded && loaded.versions[id] === info.updated && loaded.lists.has(id)) { lists.set(id, loaded.lists.get(id)); continue; }
            const b = await store.getBlob(`sbl_${id}`);
            if (b) lists.set(id, decode(b.bytes, b.info.state));
        }
        const offered = st.offered || [];
        loaded = { lists, versions, okAt: st.okAt || 0, offered: offered.length, types: [...new Set(offered.map(l => l.threatType))], platforms: [...new Set(offered.map(l => l.platformType))] };
    }
    // The lists, when every offered one is loaded and the copy was updated within STALE_MS; else null (any: whatever is
    // there, for applying an update).
    async function ready({ any = false } = {}) {
        if (loading) await loading;
        else if (!loaded || now() - lastCheck > RELOAD_CHECK_MS) {
            loading = (async () => {
                try {
                    lastCheck = now();
                    const st = (await store.getState(STATE).catch(() => null)) || {};
                    let newer = !loaded || (st.okAt || 0) !== loaded.okAt;
                    for (const l of st.offered || []) {
                        const info = await store.blobInfo(`sbl_${listId(l)}`).catch(() => null);
                        if ((info ? info.updated : undefined) !== (loaded && loaded.versions[listId(l)])) newer = true;
                    }
                    if (newer) await load();
                } catch (e) { log.error && log.error('Safe Browsing lists:', e); }
            })().finally(() => { loading = null; });
            await loading;
        }
        if (!loaded) return null;
        if (any) return loaded;
        const usable = loaded.offered > 0 && loaded.lists.size === loaded.offered && [...loaded.lists.values()].every(l => l.state) && now() - loaded.okAt < STALE_MS;
        return usable ? loaded : null;
    }

    // urls → Map(url → { verdict: 'unsafe'|'clean'|'unknown', by, reason, from: 'list' }) when the lists can be used, else null
    // (the caller asks the Lookup API). Only on a prefix found is Google asked, for the full hashes of that prefix.
    async function check(urls) {
        const L = await ready();
        if (!L) return null;
        const out = new Map();
        const want = new Map();          // url → [{ full, prefix }]
        for (const u of urls) {
            const hits = [];
            for (const x of expressions(u)) {
                const full = sha256(x);
                for (const list of L.lists.values()) {
                    const len = hasPrefix(list, full);
                    if (len) { hits.push({ full, prefix: full.subarray(0, len) }); break; }
                }
            }
            if (!hits.length) out.set(u, { verdict: 'clean', by: 'Google Safe Browsing', from: 'list' });
            else want.set(u, hits);
        }
        if (!want.size) return out;
        // Google's answers kept: a full hash it listed (until its cacheDuration ends), a prefix it had nothing more for.
        const t = now(), ask = new Map();
        let fromStore = false;
        const answer = (hits) => {
            for (const h of hits) { const p = positive.get(h.full.toString('hex')); if (p && p.until > t) return { verdict: 'unsafe', type: p.type }; }
            if (hits.every(h => (negative.get(h.prefix.toString('hex')) || 0) > t)) return { verdict: 'clean' };
            return null;
        };
        for (const [u, hits] of want) {
            if (answer(hits)) continue;
            for (const h of hits) if (!((negative.get(h.prefix.toString('hex')) || 0) > t)) ask.set(h.prefix.toString('hex'), h.prefix);
        }
        // (0.6.244) Google's answers kept in the shared store too (by the prefix: Google's own fingerprint, never the address),
        // so another instance, or this one after a restart or an update, doesn't ask Google again while the answer stands.
        if (ask.size && store && typeof store.getCached === 'function') {
            await Promise.all([...ask.keys()].map(async (p) => {
                const kept = await store.getCached('sbfh', p).catch(() => null);
                if (!kept || !(kept.neg > now())) return;
                negative.set(p, kept.neg);
                for (const m of kept.pos || []) if (m && m.hash && m.until > now()) positive.set(m.hash, { type: m.type, until: m.until });
                ask.delete(p);
            }));
            if (!ask.size) fromStore = true;
        }
        let failed = null;
        if (ask.size) {
            try {
                const k = await key();
                if (!k) throw new Error('no key');
                const res = await post('fullHashes:find', {
                    client,
                    clientStates: [...L.lists.values()].map(l => l.state).filter(Boolean),
                    threatInfo: { threatTypes: L.types, platformTypes: L.platforms,
                        threatEntryTypes: ['URL'], threatEntries: [...ask.values()].map(p => ({ hash: p.toString('base64') })) }
                }, k);
                const neg = durationMs(res.negativeCacheDuration) || 5 * 60 * 1000;
                for (const p of ask.keys()) negative.set(p, now() + neg);
                for (const m of res.matches || []) {
                    const hash = Buffer.from((m.threat && m.threat.hash) || '', 'base64').toString('hex');
                    if (hash) positive.set(hash, { type: m.threatType, until: now() + (durationMs(m.cacheDuration) || 5 * 60 * 1000) });
                }
                if (store && typeof store.setCached === 'function') {
                    const until = now() + neg;
                    await Promise.all([...ask.keys()].map((p) => {
                        const pos = [...positive].filter(([h, v]) => h.startsWith(p) && v.until > now()).map(([hash, v]) => ({ hash, type: v.type, until: v.until }));
                        const keep = Math.max(until, ...pos.map(x => x.until)) - now();
                        return store.setCached('sbfh', p, { neg: until, pos }, keep).catch(() => {});
                    }));
                }
                if (positive.size + negative.size > 50000) { for (const [h, v] of positive) if (v.until <= now()) positive.delete(h); for (const [p, v] of negative) if (v <= now()) negative.delete(p); }
            } catch (e) { failed = e; }
        }
        for (const [u, hits] of want) {
            const a = answer(hits);
            if (a && a.verdict === 'unsafe') out.set(u, { verdict: 'unsafe', by: 'Google Safe Browsing', from: 'list', reason: `Google Safe Browsing lists it as ${TYPE_WORDS[a.type] || String(a.type || 'a threat').toLowerCase()}` });
            else if (a) out.set(u, { verdict: 'clean', by: 'Google Safe Browsing', from: 'list' });
            else out.set(u, { verdict: 'unknown', by: 'Google Safe Browsing', from: 'list', reason: `not checked (${failed && failed.status === 429 ? 'Google\'s lookup quota is used up' : 'lookup failed'})` });
        }
        return out;
    }

    // For Status and Settings → Safe Browsing: { lists: [{ id, threatType, count, updated, error }], okAt, lastAttempt,
    // nextAt, error, usable, entries }.
    async function status() {
        const st = (await store.getState(STATE).catch(() => null)) || {};
        const lists = Object.entries(st.lists || {}).map(([id, l]) => ({ id, threatType: l.threatType, platformType: l.platformType, count: l.count || 0, updated: l.updated || null, error: l.error || null }));
        const usable = !!(st.okAt && now() - st.okAt < STALE_MS && (st.offered || []).length && (st.offered || []).every(l => (st.lists || {})[listId(l)] && !(st.lists || {})[listId(l)].error));
        return { lists, okAt: st.okAt || null, lastAttempt: st.lastAttempt || null, nextAt: st.nextAt || null, error: st.error || null, usable, entries: lists.reduce((n, l) => n + l.count, 0) };
    }

    return { update, ready, check, status };
}

module.exports = { createSbLists, canonicalize, canonicalUrl, expressions, applyUpdate, checksumOf, hasPrefix, encode, decode, emptyList, durationMs,
    UPDATE_EVERY_MS, STALE_MS, MAX_ENTRIES, WANTED_TYPES };
