'use strict';
// The phishing lists (PHISH_FEEDS in vendor/spruce/shared.js: OpenPhish's community feed of phishing URLs,
// Phishing Army's list of phishing domains, HaGeZi's Threat Intelligence Feeds, TweetFeed's domains reported
// by security researchers, Sefinek's list of scam-sender addresses), and abuse.ch's when it is on (0.5.37:
// src/intel/abusech.js), matched here.
//
// Downloaded ONCE A DAY for the whole district by a Cloud Scheduler task (/tasks/sync-feeds), out of
// respect for the projects that publish them for free, and kept in the store (gzip, shared by every
// instance). Each instance loads the shared copy and looks again for a newer one every 30 minutes.
// Matching is local: nothing about an email is sent anywhere.
//
// Licenses (docs/PRIVACY.md): OpenPhish community feed terms; Phishing Army CC BY-NC 4.0
// (non-commercial use, as a school district's own protection is); HaGeZi GPL-3.0 (the list is used, not
// redistributed); TweetFeed CC0 1.0; Sefinek MIT.
const zlib = require('zlib');

const SYNC_MIN_INTERVAL_MS = 20 * 60 * 60 * 1000;     // at most about once a day
const RELOAD_CHECK_MS = 30 * 60 * 1000;
// A list "missed its download" (0.5.22) when its last download failed, or when its copy is older than this
// (the daily download isn't happening at all). The overview, Settings → About and Status say so, and the
// admins get an alert.
const STALE_MS = 48 * 60 * 60 * 1000;
// Each list's download health, in the store (state): { [id]: { lastAttempt, error, failedSince, failures } }.
const HEALTH = 'feedHealth';

// extra: () => more lists (0.5.37: abuse.ch's, src/intel/abusech.js), each like a PHISH_FEEDS entry plus
// fetchWith() (makes its own request, with its key), unpack(res) (the answer as lines), minEntries and
// enabled() (turned on, with a key). A list that isn't enabled isn't downloaded or used; its status says "off".
function createFeeds({ http, store, engine, now = () => Date.now(), log = console, extra = () => [] }) {
    const E = engine;
    const extras = () => { try { return extra() || []; } catch (e) { return []; } };
    const allFeeds = () => [...E.PHISH_FEEDS, ...extras()];
    const isOn = async (feed) => (typeof feed.enabled === 'function' ? !!(await feed.enabled()) : true);
    let sets = null, versions = {}, lastCheck = 0, loading = null;
    const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { return ''; } };   // (0.6.108) no trailing dot

    // A download as lines: plain text as it is; TweetFeed's CSV (date,user,type,value,tags,tweet) as the values of
    // its domain rows (a download that isn't that gives nothing, so the previous copy is kept).
    function linesOf(feed, text) {
        if (feed.format !== 'tweetfeed-csv') return String(text).split('\n');
        return String(text).split('\n').map(l => l.split(',')).filter(c => c.length >= 4 && c[2] === 'domain').map(c => c[3]);
    }
    // How sure a list is (PHISH_FEEDS confidence): 'report' for community reports, else 'list'.
    const confidenceOf = (name) => { const f = allFeeds().find(x => x.name === name); return (f && f.confidence) || 'list'; };

    // The extension's sanitizeFeed: what an entry must look like, and what a list may never contain (the
    // protected brands' own domains, cloud-storage hosts, whole personal-mail domains).
    // (0.6.111) Email security gateways' click-time link protection (each rewrites every link of the mail it protects through
    // its own host): a broad domain list that lists the wrapper's host whole flagged every protected link (a vendor's own
    // signature link through url.emailprotection.link). A domain entry for one of them is left out; an exact URL entry
    // still counts, and the destination a wrapper names is judged as any link.
    const LINK_WRAPPERS = ['emailprotection.link', 'urldefense.com', 'urldefense.proofpoint.com', 'safelinks.protection.outlook.com', 'mimecastprotect.com',
        'protect-us.mimecast.com', 'protect-eu.mimecast.com', 'protect-au.mimecast.com', 'linkprotect.cudasvc.com', 'secure-web.cisco.com', 'clicktime.symantec.com', 'scanner.topsec.com'];
    const wrapperHost = (d) => LINK_WRAPPERS.some(w => d === w || d.endsWith(`.${w}`));
    // (0.6.281) A link shortener's or a bulk-mail click tracker's whole domain (E.builtinTrackers: bit.ly, hubs.ly, sendgrid.net…),
    // listed as a domain: every link of every company that uses the service matched it (a phishing list listing hubs.ly whole
    // flagged every HubSpot short link a vendor sent). Left out, as the link wrappers are: a shortener's link is followed and
    // its destination matched against every list, and an exact URL entry on it still counts.
    const trackerWhole = (d) => { const T = E.builtinTrackers; if (!T || !T.has) return false; const r = E.registrableDomain(d); return T.has(d) || ((d === r || d === `www.${r}`) && T.has(r)); };
    function sanitize(feed, text) {
        const out = new Set();
        for (const raw of linesOf(feed, text)) {
            const line = raw.trim();
            if (!line || line.startsWith('#') || line.startsWith('!')) continue;
            if (feed.kind === 'url') {
                const n = E.normalizeFeedUrl(line);
                if (!n) continue;
                const h = n.split('/')[0].split('?')[0].replace(/:\d+$/, '');
                if (!h.includes('.')) continue;
                // (0.6.215) An exact page on a protected domain stays: phishing built on a big platform (a Google
                // Form, a SharePoint page) is matched by its exact address, which flags nothing else there. Before,
                // every such entry was thrown away, so a listed lure on those platforms was never matched. A bare
                // host alone would flag every link to the platform, so that is still refused for protected domains,
                // and now for the link-wrapper hosts too.
                const hostOnly = !/[/?]/.test(n);
                if (hostOnly && (E.PROTECTED_DOMAINS.has(E.registrableDomain(h)) || wrapperHost(h) || trackerWhole(h))) continue;
                out.add(n);
            } else if (feed.kind === 'domain') {
                const d = line.split(/\s+/).pop().toLowerCase().replace(/^\*\./, '');
                if (!E.SENDER_DOMAIN_RE.test(d) || E.PROTECTED_DOMAINS.has(E.registrableDomain(d)) || E.cloudStoragePage(`https://${d}/x.html`) || wrapperHost(d) || trackerWhole(d)) continue;
                out.add(d);
            } else if (feed.kind === 'ip') {
                // (0.6.145) A server's address (ThreatFox's "ip:port", Lumu's endpoints): the address alone, never a private one.
                const R = require('../engine/route');
                const v = line.split(/[\s,;]+/)[0].replace(/^\[|\](:\d+)?$/g, '');
                const ip = R.isIpv4(v.replace(/:\d+$/, '')) ? v.replace(/:\d+$/, '') : v.toLowerCase();
                if ((!R.isIpv4(ip) && !R.isIpv6(ip)) || R.reservedIp(ip)) continue;
                out.add(ip);
            } else if (feed.kind === 'cert') {
                // (0.6.224) A certificate's SHA-1 fingerprint (abuse.ch's SSL Blacklist): 40 hex digits, lower-case, no colons.
                const v = line.split(/[\s,;"]+/).map(x => x.replace(/:/g, '')).filter(x => /^[A-Fa-f0-9]{40}$/.test(x))[0];
                if (!v) continue;
                out.add(v.toLowerCase());
            } else if (feed.kind === 'hash') {
                // (0.6.217) A file's fingerprint (MalwareBazaar's recent files): a SHA-256, lower-case.
                const v = line.split(/[\s,;"]+/).filter(x => /^[A-Fa-f0-9]{64}$/.test(x))[0];
                if (!v) continue;
                out.add(v.toLowerCase());
            } else if (feed.kind === 'address') {
                const a = E.normalizeSenderEntry(line.split(/[\s,;]+/)[0]);
                const d = a.slice(a.lastIndexOf('@') + 1);
                if (!a.includes('@') || (E.PROTECTED_DOMAINS.has(E.registrableDomain(d)) && !E.isPersonalMailDomain(d))) continue;
                out.add(a);
            }
            if (out.size >= E.PHISH_FEED_MAX_ENTRIES) break;
        }
        return out;
    }

    // The daily task: download each list (unless the shared copy is recent), check it, keep it.
    //   force: every list, even a recent one; retryFailed: also a list whose last download failed, even
    //   when its copy is recent; only: just these lists (ids). Each list's outcome is kept (HEALTH): a
    //   failure says since when and how often, and the next success clears it.
    //   { feeds: [{ id, name, count, kind?, added? } | { id, name, skipped } | { id, name, error, newly }], recovered: [names] }
    //   added: the entries that weren't in the previous copy (none on a list's first download).
    async function sync({ force = false, retryFailed = false, only = null, storedOnly = false } = {}) {
        const results = [], recovered = [];
        const health = Object.assign({}, (await store.getState(HEALTH).catch(() => null)) || {});
        for (const feed of allFeeds()) {
            if (only && !only.includes(feed.id)) continue;
            if (!(await isOn(feed))) continue;
            const name = `feed_${feed.id}`;
            const info = await store.blobInfo(name);
            const prev = health[feed.id] || {};
            // (checkedAt: the last download that found the same entries, 0.6.7)
            // (0.6.132) A list fetched more often than daily says how often (minIntervalMs: Lumu's incidents, every 10 minutes).
            const interval = typeof feed.minIntervalMs === 'number' ? feed.minIntervalMs : SYNC_MIN_INTERVAL_MS;
            // (0.6.231) A list downloaded in parts (URLhaus: feed.pending) is continued every hour until it is complete.
            const continuing = typeof feed.pending === 'function' && !!(await feed.pending().catch(() => false));
            if (!continuing && !force && !(retryFailed && prev.error) && info && now() - Math.max(info.updated, prev.error ? 0 : prev.checkedAt || 0) < interval) { results.push({ id: feed.id, name: feed.name, skipped: 'recent' }); continue; }
            // (0.6.226) A list whose service rate-limited us (rateHoldMs: URLhaus holds a client for 72 hours) isn't asked
            // again until the hold is over, whatever asks (the daily download, the 3-hour retry, Re-check, force).
            if (prev.holdUntil && now() < prev.holdUntil) { results.push({ id: feed.id, name: feed.name, skipped: 'rate limit hold', holdUntil: prev.holdUntil }); continue; }
            // (0.6.226) A list asked for at most once a day (onceADay: URLhaus): no second attempt within the day, even
            // after a failed download or an admin's Re-check; only force (a test) overrides it.
            if (!force && !continuing && feed.onceADay && prev.lastAttempt && now() - prev.lastAttempt < SYNC_MIN_INTERVAL_MS) { results.push({ id: feed.id, name: feed.name, skipped: 'once a day' }); continue; }
            try {
                // (a keyed list makes its own request: fetchWith, src/intel/abusech.js)
                // (0.6.170) storedOnly: a list that keeps its own history (Lumu's) answers from it, without asking its service
                // (0.6.231) a list that keeps itself up to date (URLhaus: in parts, then from its API) gives its text: pull()
                let text;
                if (feed.pull) text = await feed.pull();
                else {
                    const res = feed.fetchWith ? await feed.fetchWith(storedOnly ? { storedOnly } : undefined) : await http.request(feed.url, {}, 60000);
                    if (res.status === 429) throw Object.assign(new Error('HTTP 429: rate limited'), { rateLimited: true });
                    if (!res.ok) throw new Error(res.status === 401 || res.status === 403 ? `HTTP ${res.status}: the key was refused` : `HTTP ${res.status}`);
                    text = feed.unpack ? await feed.unpack(res) : await res.text();
                }
                if (text.length > E.PHISH_FEED_MAX_BYTES) throw new Error(`too large (${text.length} bytes)`);
                const entries = sanitize(feed, text);
                const min = typeof feed.minEntries === 'number' ? feed.minEntries : E.PHISH_FEED_MIN_ENTRIES;
                if (entries.size < min) throw new Error(`only ${entries.size} entries; the previous copy is kept`);
                // What this download adds to the previous copy (0.5.35): delivered mail is checked again for it
                // (pipeline.js recheckFromLists). Nothing on a list's first download (everything would be new).
                let added = null;
                // (0.6.132) recheckFirst: a list of the district's own incidents (Lumu): its first download is looked for in
                // delivered mail too (a general list's first download would make everything new).
                if (!info && feed.recheckFirst) added = [...entries];
                if (info) {
                    try {
                        const old = await store.getBlob(name);
                        if (old) {
                            // (0.6.215) A copy stored before 0.6.215 holds full addresses with their scheme: read in the
                            // canonical form, so the first download after the update doesn't count the whole list as new.
                            const had = new Set(zlib.gunzipSync(old.bytes).toString('utf8').split('\n').map(x => oldForm(feed, x)));
                            added = [];
                            for (const x of entries) if (!had.has(x)) added.push(x);
                        }
                    } catch (e) { added = null; log.error && log.error(`${feed.name}, the previous copy:`, e); }
                }
                // (0.6.7) The same entries as the copy kept: not written again (every instance reloaded every list after
                // each daily download, up to 1.5 million entries each, holding two copies in memory while it did).
                const same = !!(info && added && added.length === 0 && info.count === entries.size);
                if (!same) {
                    const gz = zlib.gzipSync([...entries].sort().join('\n'));
                    // (0.6.180) Always later than the copy it replaces: two writes in one millisecond (an entry removed and put
                    // back) left the same date, and the copy loaded before was kept.
                    const prior = await store.blobInfo(name).catch(() => null);
                    await store.putBlob(name, gz, { updated: Math.max(now(), (Number(prior && prior.updated) || 0) + 1), count: entries.size, name: feed.name, kind: feed.kind });
                }
                results.push(Object.assign({ id: feed.id, name: feed.name, count: entries.size }, added ? { kind: feed.kind, added } : {}));
                if (prev.error) {
                    recovered.push(feed.name);
                    await store.addEvent({ kind: 'lists', text: `${feed.name} downloaded again (${entries.size.toLocaleString('en-US')} entries), after missing its download since ${new Date(prev.failedSince || prev.lastAttempt || now()).toISOString().slice(0, 16).replace('T', ' ')} UTC.` });
                }
                health[feed.id] = { lastAttempt: now(), checkedAt: now() };
            } catch (e) {
                // (0.6.231) A download in parts not complete yet: no failure, its progress shown (the copy kept is still used).
                if (e && e.inProgress) {
                    results.push({ id: feed.id, name: feed.name, skipped: 'in progress', note: String(e.note || '').slice(0, 200) });
                    health[feed.id] = Object.assign({}, prev.error ? {} : { lastAttempt: prev.lastAttempt, checkedAt: prev.checkedAt }, { progress: String(e.note || '').slice(0, 200), progressAt: now() });
                    continue;
                }
                // (never an address: a keyed list's has its key in it)
                let error = String(e.message || e).replace(/https?:\/\/\S+/g, '(its address)').slice(0, 160);
                const holdUntil = e.rateLimited && typeof feed.rateHoldMs === 'number' ? now() + feed.rateHoldMs : null;
                if (holdUntil) error = `${error}; not asked again until ${new Date(holdUntil).toISOString().slice(0, 16).replace('T', ' ')} UTC`.slice(0, 200);
                results.push(Object.assign({ id: feed.id, name: feed.name, error, newly: !prev.error }, holdUntil ? { holdUntil } : {}));
                health[feed.id] = Object.assign({ lastAttempt: now(), error, failedSince: prev.error ? (prev.failedSince || now()) : now(), failures: (prev.error ? (prev.failures || 1) : 0) + 1 }, holdUntil ? { holdUntil } : {});
                // (0.6.132) A list fetched every few minutes (frequent): the event once, when it starts failing.
                if (!feed.frequent || !prev.error) await store.addEvent({ kind: 'error', text: `${feed.name} could not be updated (${error.slice(0, 120)}); the previous copy is kept.` });
            }
        }
        await store.setState(HEALTH, health).catch(e => log.error && log.error('phishing lists, health:', e));
        lastCheck = 0;                                         // look for the new copy at the next use
        return { feeds: results, recovered };
    }

    // (0.6.215) An entry as a copy stored before 0.6.215 wrote it (a full address with its scheme), in the
    // canonical form; any other entry as it is. Used until the next daily download rewrites the copy.
    const oldForm = (feed, x) => (feed.kind === 'url' && /^https?:\/\//i.test(x) ? E.normalizeFeedUrl(x) || x : x);
    async function load() {
        const parts = { url: [], domain: [], address: [], ip: [], hash: [], cert: [] }, vers = {};
        const inHeaders = { domain: [], ip: [] };
        for (const feed of allFeeds()) {
            if (!(await isOn(feed))) { vers[feed.id] = 'off'; continue; }
            const b = await store.getBlob(`feed_${feed.id}`);
            if (!b) continue;
            vers[feed.id] = b.info.updated;
            const part = { name: feed.name, list: new Set(zlib.gunzipSync(b.bytes).toString('utf8').split('\n').filter(Boolean).map(x => oldForm(feed, x))) };
            parts[feed.kind].push(part);
            if (feed.headers && inHeaders[feed.kind]) inHeaders[feed.kind].push(part);
        }
        const lookup = (ps) => ({ size: ps.reduce((n, p) => n + p.list.size, 0), get: (k) => { const p = ps.find(x => x.list.has(k)); return p ? p.name : null; },
            all: (k) => ps.filter(x => x.list.has(k)).map(x => x.name) });
        sets = { url: lookup(parts.url), domain: lookup(parts.domain), address: lookup(parts.address), ip: lookup(parts.ip), hash: lookup(parts.hash), cert: lookup(parts.cert),
            headerDomain: lookup(inHeaders.domain), headerIp: lookup(inHeaders.ip) };
        versions = vers;
    }
    // Loads the shared copy the first time, and again when the daily task has made a newer one.
    async function ready() {
        // (while a newer copy is being loaded, every caller waits for it: not the old copy, 0.5.35)
        if (loading) return loading;
        if (sets && now() - lastCheck < RELOAD_CHECK_MS) return sets;
        loading = (async () => {
            try {
                lastCheck = now();
                let newer = !sets;
                // Newer: a list's stored copy (or its being off) differs from what was loaded.
                for (const feed of allFeeds()) { const i = (await isOn(feed)) ? await store.blobInfo(`feed_${feed.id}`) : null; if ((i ? i.updated : (await isOn(feed)) ? undefined : 'off') !== versions[feed.id]) newer = true; }
                if (newer) await load();
            } catch (e) { log.error && log.error('phishing lists:', e); if (!sets) sets = null; }
            return sets;
        })().finally(() => { loading = null; });
        return loading;
    }

    // The list that has this link (its exact address, or its site), or null. Never a whole site that is
    // shared hosting (a cloud-storage page is matched by its exact address only), nor one of the
    // organization's own (exactOnly: a hacked school site listed whole must not flag every staff email).
    // (0.6.246) skipName(name): true for a name whose listing as a whole host or domain doesn't count (an allowed link
    // domain, its www. and the domains above it: network.js); a listing of another subdomain, or of the exact page, still does.
    async function urlHit(url, { exactOnly = false, skipName = null } = {}) {
        const s = await ready();
        if (!s) return null;
        const n = E.normalizeFeedUrl(url);
        if (n && s.url.get(n)) return s.url.get(n);
        const host = hostOf(url);
        if (!host || exactOnly) return null;
        const skip = typeof skipName === 'function' ? skipName : null;
        // (0.6.215) A bare-host entry is canonically the host alone (before, the scheme was part of the entry).
        if (!E.cloudStoragePage(url) && !(skip && skip(host))) { const hit = s.url.get(host); if (hit) return hit; }
        return domainHitIn(s, host, skip);
    }
    function domainHitIn(s, host, skip = null) {
        const parts = String(host || '').replace(/\.+$/, '').split('.');
        for (let i = 0; i < parts.length - 1; i++) {
            const name = parts.slice(i).join('.');
            if (skip && skip(name)) continue;
            const hit = s.domain.get(name); if (hit) return hit;
        }
        return null;
    }
    async function domainHit(host) { const s = await ready(); return s ? domainHitIn(s, String(host || '').toLowerCase()) : null; }
    // (0.6.145) The list that has this server address (src/engine/route.js), or null.
    async function ipHit(ip) { const s = await ready(); return s && s.ip ? s.ip.get(String(ip || '').toLowerCase()) : null; }
    // (0.6.217) The list that has this file fingerprint (an attachment's SHA-256), or null.
    async function hashHit(sha256) { const s = await ready(); return s && s.hash ? s.hash.get(String(sha256 || '').toLowerCase()) : null; }
    // (0.6.224) Every list an address is on (an address can be on ThreatFox and the SSL Blacklist both), and a certificate's
    // SHA-1 fingerprint on the SSL Blacklist.
    async function ipLists(ip) { const s = await ready(); return s && s.ip && s.ip.all ? s.ip.all(String(ip || '').toLowerCase()) : []; }
    async function certHit(sha1) { const s = await ready(); return s && s.cert ? s.cert.get(String(sha1 || '').toLowerCase().replace(/:/g, '')) : null; }
    // (0.6.170) The lists matched against every domain and server address in an email's headers (a feed's headers: true, so
    // far Lumu's: src/engine/header-intel.js): [{ value, where, list }] for the ones listed.
    async function headerHits({ domains = [], ips = [] } = {}) {
        const s = await ready();
        if (!s || !s.headerDomain) return [];
        const out = [];
        for (const d of domains) { const hit = domainHitIn({ domain: s.headerDomain }, String(d.value || '').toLowerCase()); if (hit) out.push({ value: d.value, where: d.where, list: hit }); }
        for (const i of ips) { const hit = s.headerIp.get(String(i.value || '').toLowerCase()); if (hit) out.push({ value: i.value, where: i.where, list: hit }); }
        return out;
    }
    async function addressHit(address) { const s = await ready(); return s ? s.address.get(E.normalizeSenderEntry(address)) : null; }
    // Each list's state, for the dashboard: its copy (updated, count), its last download (lastAttempt, and
    // error, failedSince, failures when it failed), and missed: 'failed' (its last download failed), 'stale'
    // (its copy is older than two days: the daily download isn't happening) or null.
    async function status() {
        const out = [];
        const health = (await store.getState(HEALTH).catch(() => null)) || {};
        for (const feed of allFeeds()) {
            const on = await isOn(feed);
            const i = await store.blobInfo(`feed_${feed.id}`);
            const hl = on ? health[feed.id] || {} : {};
            const updated = i ? Math.max(i.updated, (!hl.error && hl.checkedAt) || 0) : null;   // (0.6.7: or the last download that found the same entries)
            const missed = !on ? null : hl.error ? 'failed' : updated && now() - updated > STALE_MS ? 'stale' : null;
            out.push({ id: feed.id, name: feed.name, kind: feed.kind, confidence: feed.confidence || 'list', home: feed.home || null, updated, count: i ? i.count : 0, off: !on || undefined, optional: !!feed.enabled || undefined, optionalId: feed.optional || undefined,
                lastAttempt: hl.lastAttempt || null, error: hl.error || null, failedSince: hl.error ? (hl.failedSince || hl.lastAttempt || null) : null, failures: hl.error ? (hl.failures || 1) : 0, missed,
                progress: on && !hl.error && hl.progress ? hl.progress : null, progressAt: on && !hl.error && hl.progress ? (hl.progressAt || null) : null });
        }
        return out;
    }
    // (0.6.231) The lists the hourly job asks every hour (hourly: true; URLhaus), not only once a day.
    const hourlyIds = () => allFeeds().filter(f => f.hourly).map(f => f.id);
    return { sync, hourlyIds, ready, urlHit, domainHit, addressHit, ipHit, ipLists, hashHit, certHit, headerHits, status, sanitize, confidenceOf };
}

module.exports = { createFeeds, SYNC_MIN_INTERVAL_MS, STALE_MS };
