'use strict';
// abuse.ch (0.5.37; optional, off by default: Settings → abuse.ch): URLhaus (links spreading malware), ThreatFox
// (malware sites, links and control servers) and (0.6.217) MalwareBazaar's recent files (fingerprints of the malware
// of the past 48 hours), downloaded once a day for the whole district with the admin's free abuse.ch key and matched
// like the phishing lists (src/intel/feeds.js: the `extra` lists). Nothing about any email is sent to abuse.ch.
//
// - URLhaus: its export of the URLs added in the past 30 days, recent.csv. abuse.ch puts the key in the
//   export's address (https://urlhaus-api.abuse.ch/v2/files/exports/<key>/recent.csv), so that address is
//   made only when the download starts, and never written anywhere: errors say only the HTTP status.
// - ThreatFox: its API (the key in the Auth-Key header), get_iocs for the last 7 days: the domain and URL
//   indicators, as two lists.
//
// abuse.ch's terms: for not-for-profit use with a key; the data may not be used to train or improve an AI
// model, so the retraining export leaves out what these lists found (src/training.js).
const URLHAUS = (key) => `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(key)}/recent.csv`;
// (0.6.217) MalwareBazaar's export of the files added in the past 48 hours, recent.csv, the same way as URLhaus's
// (the key in the export's address, made only when the download starts, never written anywhere).
const MALWAREBAZAAR = (key) => `https://mb-api.abuse.ch/v2/files/exports/${encodeURIComponent(key)}/recent.csv`;
const THREATFOX_API = 'https://threatfox-api.abuse.ch/api/v1/';
const KEY_RE = /^[A-Za-z0-9]{24,80}$/;
// (0.6.226) URLhaus's hold on a client that asked too often: 72 hours; we wait one more.
const URLHAUS_HOLD_MS = 73 * 60 * 60 * 1000;
const RATE_LIMIT_RE = /rate[\s_-]*limit|too many requests/i;

// (0.6.231) URLhaus's export is now about 31 MB, and abuse.ch sends it at about 90 KB/s and resets the connection after a few
// minutes: one request never finished within the worker's limit (Cloud Run, 120 s), so URLhaus was never downloaded. Now:
//   1. the export is downloaded in parts (HTTP Range, URLHAUS_PART_BYTES each, under a minute each), one or two an hourly run,
//      until the whole file is in (If-Range: a file abuse.ch replaced meanwhile starts again, never mixed);
//   2. from then on, URLhaus's API is asked every URLHAUS_API_EVERY_MS for its 1,000 newest addresses (about a day's worth),
//      which are added; addresses older than URLHAUS_DAYS drop off, as they do from the export;
//   3. a gap (the 1,000 newest don't reach back to the newest address kept) downloads the export in parts again.
// The list's addresses are kept with the date URLhaus added them (blob URLHAUS_DATES); the progress in state URLHAUS_PULL.
const URLHAUS_API_RECENT = 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/';
const URLHAUS_PART_BYTES = 3 * 1024 * 1024;
const URLHAUS_PART_MS = 55 * 1000;
const URLHAUS_RUN_MS = 70 * 1000;
const URLHAUS_API_EVERY_MS = 4 * 60 * 60 * 1000;
const URLHAUS_DAYS = 30;
const URLHAUS_PART_FAILURES = 12;
const URLHAUS_PULL = 'urlhausPull', URLHAUS_DATES = 'urlhaus_dates', URLHAUS_PARTIAL = 'urlhaus_partial';

// URLhaus's CSV: comment lines (#), then "id","dateadded","url","url_status",…: the url column.
function urlhausUrls(text) {
    const out = [];
    for (const line of String(text).split('\n')) {
        if (!line || line.startsWith('#')) continue;
        const m = /^"[^"]*","[^"]*","((?:[^"]|"")*)"/.exec(line);
        if (m) out.push(m[1].replace(/""/g, '"'));
    }
    return out.join('\n');
}
// (0.6.231) Each data line's date added and address: [[date, url]]; with the text's last line, which may be cut off (rest).
function urlhausRows(text) {
    const lines = String(text).split('\n'), rest = lines.pop(), rows = [];
    for (const line of lines) {
        if (!line || line.startsWith('#')) continue;
        const m = /^"[^"]*","([^"]*)","((?:[^"]|"")*)"/.exec(line);
        if (m) rows.push([m[1], m[2].replace(/""/g, '"')]);
    }
    return { rows, rest };
}
const urlhausTime = (d) => { const t = Date.parse(`${String(d).trim().replace(' UTC', '').replace(' ', 'T')}Z`); return Number.isFinite(t) ? t : null; };

// (0.6.231) The URLhaus list, kept up to date in parts and then from the API (above). pull(): the list's text (one address a
// line) when it is complete, else it throws { inProgress, note } (nothing to report yet). pending(): whether a download in
// parts is under way or due (feeds.js then continues it every hour, not once a day). due(): whether the API is due.
function createUrlhausPull({ http, key, store, now = () => Date.now(), log = console }) {
    const gz = (lines) => require('zlib').gzipSync(lines.join('\n'));
    const ungz = (b) => (b && b.bytes ? require('zlib').gunzipSync(b.bytes).toString('utf8').split('\n').filter(Boolean) : []);
    const state = async () => Object.assign({ phase: 'full' }, (await store.getState(URLHAUS_PULL).catch(() => null)) || {});
    const save = (st) => store.setState(URLHAUS_PULL, st);
    const inProgress = (note) => Object.assign(new Error(note), { inProgress: true, note });
    const mb = (n) => (n / 1048576).toFixed(1);
    // The addresses kept, with their dates, without those older than URLHAUS_DAYS.
    const fresh = (map) => { const cut = now() - URLHAUS_DAYS * 86400000; for (const [u, d] of map) { const t = urlhausTime(d); if (t != null && t < cut) map.delete(u); } return map; };
    async function keep(map, st) {
        fresh(map);
        await store.putBlob(URLHAUS_DATES, gz([...map].map(([u, d]) => `${d}\t${u}`)), { updated: now(), count: map.size });
        let newest = '';
        for (const d of map.values()) if (d > newest) newest = d;
        await save(Object.assign({}, st, { phase: 'api', newest, apiAt: now(), file: null, partFailures: 0 }));
        return [...map.keys()].join('\n');
    }
    async function pending() { const st = await state(); return st.phase === 'full'; }
    async function due() { const st = await state(); return st.phase === 'full' || !st.apiAt || now() - st.apiAt >= URLHAUS_API_EVERY_MS; }
    // The API's 1,000 newest: added to what is kept; a gap starts a download in parts.
    async function fromApi(st) {
        const res = await http.request(URLHAUS_API_RECENT, { headers: { 'Auth-Key': await key.get() } }, 30000);
        if (res.status === 429) throw Object.assign(new Error('HTTP 429: rate limited'), { rateLimited: true });
        if (!res.ok) throw new Error(res.status === 401 || res.status === 403 ? `HTTP ${res.status}: the key was refused` : `HTTP ${res.status}`);
        const j = await res.json();
        if (j && RATE_LIMIT_RE.test(String(j.query_status || ''))) throw Object.assign(new Error('rate limited'), { rateLimited: true });
        if (!j || j.query_status !== 'ok' || !Array.isArray(j.urls)) throw new Error(`URLhaus answered ${String(j && j.query_status || 'nothing').slice(0, 60)}`);
        const got = j.urls.filter(x => x && typeof x.url === 'string' && x.date_added).map(x => [String(x.date_added).replace(' UTC', ''), x.url]);
        let oldest = null;
        for (const [d] of got) if (oldest == null || d < oldest) oldest = d;
        if (got.length >= 1000 && st.newest && oldest > st.newest) return null;   // a gap
        const map = new Map(ungz(await store.getBlob(URLHAUS_DATES)).map(l => { const i = l.indexOf('\t'); return [l.slice(i + 1), l.slice(0, i)]; }));
        for (const [d, u] of got) if (!map.has(u) || map.get(u) < d) map.set(u, d);
        return keep(map, st);
    }
    // The export, a part at a time, within URLHAUS_RUN_MS.
    async function inParts(st) {
        const t0 = Date.now();
        let file = st.file || { got: 0, total: null, tag: null, rest: '' };
        const k = await key.get();
        while (Date.now() - t0 + URLHAUS_PART_MS <= URLHAUS_RUN_MS) {
            const headers = { Range: `bytes=${file.got}-${file.got + URLHAUS_PART_BYTES - 1}` };
            if (file.got > 0 && file.tag) headers['If-Range'] = file.tag;
            let res;
            try { res = await http.request(URLHAUS(k), { headers, maxBytes: URLHAUS_PART_BYTES + 65536 }, URLHAUS_PART_MS); }
            catch (e) { return partFailed(st, file, e); }
            if (res.status === 429) throw Object.assign(new Error('HTTP 429: rate limited'), { rateLimited: true });
            if (res.status === 401 || res.status === 403) throw new Error(`HTTP ${res.status}: the key was refused`);
            if (res.status === 416 && file.total && file.got >= file.total) break;
            if (res.status === 200 && file.got > 0) {
                // abuse.ch replaced the file since the first part: start again (the whole new file isn't read now)
                try { if (res.body && typeof res.body.cancel === 'function') await res.body.cancel(); } catch (e) { /* dropped */ }
                await store.putBlob(URLHAUS_PARTIAL, gz([]), { updated: now(), count: 0 });
                file = { got: 0, total: null, tag: null, rest: '' };
                continue;
            }
            if (res.status !== 206 && res.status !== 200) return partFailed(st, file, new Error(`HTTP ${res.status}`));
            let text;
            try { text = await res.text(); } catch (e) { return partFailed(st, file, e); }
            const range = /bytes\s+(\d+)-(\d+)\/(\d+)/.exec((res.headers && res.headers.get && res.headers.get('content-range')) || '');
            const tag = (res.headers && res.headers.get && (res.headers.get('etag') || res.headers.get('last-modified'))) || null;
            if (file.got === 0) { file.tag = tag; await store.putBlob(URLHAUS_PARTIAL, gz([]), { updated: now(), count: 0 }); }
            const { rows, rest } = urlhausRows(file.rest + text);
            if (!rows.length && text.length < 4096 && RATE_LIMIT_RE.test(text)) throw Object.assign(new Error('rate limited'), { rateLimited: true });
            const had = ungz(await store.getBlob(URLHAUS_PARTIAL));
            await store.putBlob(URLHAUS_PARTIAL, gz(had.concat(rows.map(([d, u]) => `${d}\t${u}`))), { updated: now(), count: had.length + rows.length });
            file.rest = rest;
            file.got = range ? Number(range[2]) + 1 : file.got + Buffer.byteLength(text);
            file.total = range ? Number(range[3]) : (res.status === 200 ? file.got : file.total);
            st.partFailures = 0;
            if (file.total != null && file.got >= file.total) break;
        }
        if (file.total != null && file.got >= file.total) {
            const { rows } = urlhausRows(`${file.rest}\n`);
            const lines = ungz(await store.getBlob(URLHAUS_PARTIAL)).concat(rows.map(([d, u]) => `${d}\t${u}`));
            const map = new Map();
            for (const l of lines) { const i = l.indexOf('\t'), d = l.slice(0, i), u = l.slice(i + 1); if (!map.has(u) || map.get(u) < d) map.set(u, d); }
            const text = await keep(map, st);
            await store.putBlob(URLHAUS_PARTIAL, gz([]), { updated: now(), count: 0 });
            return text;
        }
        await save(Object.assign({}, st, { phase: 'full', file }));
        throw inProgress(`downloading in parts: ${mb(file.got)} of ${file.total ? mb(file.total) : '?'} MB (abuse.ch sends this file slowly; a part every hour until it is complete)`);
    }
    async function partFailed(st, file, e) {
        const n = (st.partFailures || 0) + 1;
        await save(Object.assign({}, st, { phase: 'full', file, partFailures: n }));
        if (n >= URLHAUS_PART_FAILURES) throw new Error(`${n} parts in a row failed (${String(e && e.message || e).replace(/https?:\/\/\S+/g, '(its address)').slice(0, 80)})`);
        throw inProgress(`downloading in parts: ${mb(file.got)} of ${file.total ? mb(file.total) : '?'} MB; a part failed (${String(e && e.message || e).replace(/https?:\/\/\S+/g, '(its address)').slice(0, 60)}), tried again next hour`);
    }
    async function pull() {
        const st = await state();
        if (st.phase === 'api') {
            const text = await fromApi(st);
            if (text != null) return text;
            log.warn && log.warn('URLhaus: the API\'s 1,000 newest don\'t reach back to the last address kept; downloading the export in parts again');
            await save(Object.assign({}, st, { phase: 'full', file: null, partFailures: 0, gapAt: now() }));
            return inParts(Object.assign({}, st, { phase: 'full', file: null, partFailures: 0 }));
        }
        return inParts(st);
    }
    return { pull, pending, due, state };
}

// (0.6.217) MalwareBazaar's recent.csv: comment lines (#), then quoted columns ("first_seen_utc","sha256_hash",…):
// the first value on each line that is a SHA-256. Read by shape, not by column number, so a column added or moved
// doesn't break it (src/intel/feeds.js sanitize checks each entry again).
function malwarebazaarHashes(text) {
    const out = [];
    for (const line of String(text).split('\n')) {
        if (!line || line.startsWith('#')) continue;
        const m = /\b[A-Fa-f0-9]{64}\b/.exec(line);
        if (m) out.push(m[0].toLowerCase());
    }
    return out.join('\n');
}
// ThreatFox's answer: { query_status, data: [{ ioc, ioc_type: 'domain' | 'url' | 'ip:port', … }] }.
function threatfoxIocs(json, type) {
    if (!json || json.query_status !== 'ok' || !Array.isArray(json.data)) {
        if (json && json.query_status && json.query_status !== 'no_result') throw new Error(`ThreatFox answered ${String(json.query_status).slice(0, 60)}`);
        return '';
    }
    return json.data.filter(x => x && x.ioc_type === type && typeof x.ioc === 'string').map(x => x.ioc).join('\n');
}

// The lists, for feeds.js: on only when abuse.ch is turned on (cfg.abusech, a policy setting) and a key is
// saved (keys: src/intel/apikey.js).
function abusechFeeds({ cfg, key, http, store, now, log }) {
    const enabled = async () => !!cfg.abusech && !!(await key.get().catch(() => null));
    const threatfox = (type) => async () => {
        const k = await key.get();
        const res = await http.request(THREATFOX_API, { method: 'POST', headers: { 'Auth-Key': k, 'content-type': 'application/json' }, body: JSON.stringify({ query: 'get_iocs', days: 7 }) }, 60000);
        return res;
    };
    const base = { license: 'abuse.ch terms of use (not-for-profit; no AI training)', confidence: 'list', optional: 'abusech', enabled };
    return [
        // (0.6.226) Downloaded at most once a day, even after a failed download (no retry every 3 hours, no extra
        // download from an admin's Re-check): the next attempt is the next day's. Rate-limited (HTTP 429, or an answer
        // that says so), URLhaus holds the client for 72 hours: not asked again for 73 (rateHoldMs).
        // (0.6.231) In parts, then from the API every 4 hours (createUrlhausPull): pull, pending (continued hourly) and due (the
        // API's interval). Rate-limited (HTTP 429), not asked again for 73 hours (rateHoldMs, 0.6.226).
        Object.assign({ id: 'urlhaus', name: 'URLhaus (abuse.ch)', kind: 'url', home: 'https://urlhaus.abuse.ch/', rateHoldMs: URLHAUS_HOLD_MS, hourly: true,
            minIntervalMs: URLHAUS_API_EVERY_MS - 10 * 60 * 1000 }, base, store ? (() => { const p = createUrlhausPull({ http, key, store, now, log }); return { pull: p.pull, pending: p.pending }; })() : {}),
        // (0.6.217) MalwareBazaar's files of the past 48 hours, as fingerprints (SHA-256): an attachment whose
        // fingerprint is on it is known malware (matched in src/engine/analyze.js; nothing about any email is sent).
        Object.assign({ id: 'malwarebazaar', name: 'MalwareBazaar recent files (abuse.ch)', kind: 'hash', home: 'https://bazaar.abuse.ch/',
            fetchWith: async () => http.request(MALWAREBAZAAR(await key.get()), {}, 60000),
            unpack: async (res) => malwarebazaarHashes(await res.text()) }, base),
        // (a week of ThreatFox can hold few of one kind: a small list is still a good one)
        Object.assign({ id: 'threatfoxdomains', name: 'ThreatFox domains (abuse.ch)', kind: 'domain', home: 'https://threatfox.abuse.ch/', minEntries: 1,
            fetchWith: threatfox('domain'), unpack: async (res) => threatfoxIocs(await res.json(), 'domain') }, base),
        Object.assign({ id: 'threatfoxurls', name: 'ThreatFox links (abuse.ch)', kind: 'url', home: 'https://threatfox.abuse.ch/', minEntries: 1,
            fetchWith: threatfox('url'), unpack: async (res) => threatfoxIocs(await res.json(), 'url') }, base),
        // (0.6.145) ThreatFox's server addresses (malware and control servers, "ip:port"), for the server that delivered an email
        // to Gmail (src/engine/route.js). Matched by address only.
        Object.assign({ id: 'threatfoxips', name: 'ThreatFox server addresses (abuse.ch)', kind: 'ip', home: 'https://threatfox.abuse.ch/', minEntries: 1,
            fetchWith: threatfox('ip:port'), unpack: async (res) => threatfoxIocs(await res.json(), 'ip:port') }, base)
    ];
}

// A key tried with abuse.ch: the ThreatFox API's smallest question (the last day's indicators).
async function testAbusechKey(http, key) {
    let res;
    try { res = await http.request(THREATFOX_API, { method: 'POST', headers: { 'Auth-Key': key, 'content-type': 'application/json' }, body: JSON.stringify({ query: 'get_iocs', days: 1 }) }, 15000); }
    catch (e) { return { ok: false, why: 'abuse.ch couldn\'t be reached.', fix: 'Try again in a minute.' }; }
    if (res.status === 401 || res.status === 403) return { ok: false, why: 'abuse.ch refused this key.', fix: 'Copy the Auth-Key again from your profile at auth.abuse.ch.' };
    if (!res.ok) return { ok: false, why: `abuse.ch answered HTTP ${res.status}.`, fix: 'Try again later.' };
    return { ok: true };
}

module.exports = { URLHAUS_HOLD_MS, createUrlhausPull, urlhausRows, URLHAUS_API_RECENT, URLHAUS_PART_BYTES, URLHAUS_API_EVERY_MS, URLHAUS_DAYS, URLHAUS_PULL, URLHAUS_DATES, abusechFeeds, testAbusechKey, urlhausUrls, malwarebazaarHashes, threatfoxIocs, KEY_RE, URLHAUS, MALWAREBAZAAR, THREATFOX_API };
