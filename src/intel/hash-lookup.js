'use strict';
// (0.6.210) Known-malware lookups of a file's SHA-256, for Inspect the attachments (src/file-inspect.js): asked only when an
// admin inspects an email's files. Only the fingerprint is sent, never the file, its name or anything of the email.
//
// - MalwareBazaar (abuse.ch): its API's get_info, with the abuse.ch Auth-Key an admin saved under Threat feeds → abuse.ch
//   (the same key as URLhaus and ThreatFox). A known file comes back with its malware family, first sighting and tags.
// - AlienVault OTX: the file indicator's general section, with the OTX key an admin saved under Threat feeds → OTX. A known
//   file comes back with how many community reports (pulses) name it, and their malware families.
//
// This informs an admin; it judges nothing. (0.6.211) Each service's answer per fingerprint is kept in the service's own
// database (store.setCached, by the fingerprint alone, shared by every copy of the service and kept over a restart): a known
// file for KNOWN_MS (0.6.244: 30 days, as long as records are kept: a file's fingerprint only matches the same bytes, so a
// file known as malware stays malware), a file not known for CACHE_MS (an hour: it may be reported later). A file in many copies of a campaign is asked
// once. A service that can't be asked says why: no key, refused, busy or failed; never "not malware". Failures aren't kept.
const MB_API = 'https://mb-api.abuse.ch/api/v1/';
const OTX_API = 'https://otx.alienvault.com/api/v1';
const CACHE_MS = 60 * 60 * 1000, KNOWN_MS = 30 * 24 * 60 * 60 * 1000, CACHE_MAX = 2000, TIMEOUT_MS = 10000, ANSWER_MAX = 2 * 1024 * 1024;
const SHA256_RE = /^[0-9a-f]{64}$/;
// (0.6.244) On arrival (arrival() below): every attached file's fingerprint, asked of each service at most ARRIVAL_PER_MIN
// times a minute per instance (more waits for the next email: the answers kept cover a campaign's copies); a service that
// answers 429 (too many) isn't asked on arrival for PAUSE_MS. An email waits at most ARRIVAL_WAIT_MS for the answers; a later
// answer is still kept, for the next copy.
const ARRIVAL_PER_MIN = 30, PAUSE_MS = 15 * 60 * 1000, ARRIVAL_WAIT_MS = 4000, ARRIVAL_MAX_FILES = 10;
const timing = require('../timing');
const cut = (s, n) => String(s || '').slice(0, n);

// A MalwareBazaar answer (JSON) as { state, family, firstSeen, tags, fileType }.
function readMalwareBazaar(j) {
    const st = j && j.query_status;
    if (st === 'ok' && Array.isArray(j.data) && j.data[0]) {
        const d = j.data[0];
        return { state: 'found', family: cut(d.signature, 80) || null, firstSeen: cut(d.first_seen, 40) || null,
            tags: (Array.isArray(d.tags) ? d.tags : []).slice(0, 8).map(t => cut(t, 40)), fileType: cut(d.file_type, 20) || null };
    }
    if (st === 'hash_not_found' || st === 'no_results') return { state: 'none' };
    return { state: 'error', error: cut(st || 'an answer it couldn\'t read', 60) };
}
// An OTX answer (JSON) as { state, pulses, names, families }.
function readOtx(j) {
    const p = j && j.pulse_info;
    const count = p && Number(p.count) || 0;
    if (!count) return { state: 'none' };
    const pulses = Array.isArray(p.pulses) ? p.pulses : [];
    const families = [...new Set(pulses.flatMap(x => (Array.isArray(x.malware_families) ? x.malware_families : []).map(f => cut(f && (f.display_name || f.id || f), 60))).filter(Boolean))].slice(0, 5);
    return { state: 'found', pulses: count, names: pulses.slice(0, 3).map(x => cut(x.name, 120)).filter(Boolean), families };
}

// keys: { abusech, otx } (src/intel/apikey.js: get() gives the saved key or null).
function createHashLookup({ http, keys, store = null, now = () => Date.now() }) {
    const cache = new Map();
    const keepFor = (answer) => (answer.state === 'found' ? KNOWN_MS : CACHE_MS);
    const remembered = (k) => { const v = cache.get(k); return v && now() - v.at < keepFor(v.answer) ? v.answer : null; };
    const remember = async (k, answer) => {
        if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
        cache.set(k, { at: now(), answer });
        if (store && store.setCached) await store.setCached('hash', k, { answer, at: now() }, keepFor(answer)).catch(() => {});
    };
    const pausedUntil = { mb: 0, otx: 0 }, window = { mb: { at: 0, n: 0 }, otx: { at: 0, n: 0 } };
    // A fresh question on arrival allowed now (the minute's budget, no pause).
    const mayAsk = (service) => {
        if (pausedUntil[service] > now()) return false;
        const w = window[service];
        if (now() - w.at >= 60 * 1000) { w.at = now(); w.n = 0; }
        if (w.n >= ARRIVAL_PER_MIN) return false;
        w.n++;
        return true;
    };
    async function ask(service, sha, key, fn, { arrival = false } = {}) {
        const k = `${service}|${sha}`;
        const step = 'Known-malware lookup (attachments)';
        const hit = remembered(k);
        if (hit) { if (arrival) timing.note(step, 0, 'memory'); return hit; }
        const stored = store && store.getCached ? await store.getCached('hash', k).catch(() => null) : null;
        if (stored && stored.answer && now() - (stored.at || 0) < keepFor(stored.answer)) { cache.set(k, { at: stored.at, answer: stored.answer }); if (arrival) timing.note(step, 0, 'store'); return stored.answer; }
        if (arrival && !mayAsk(service)) return { state: 'skipped' };
        if (arrival) timing.note(step, 0, 'network');
        let answer;
        try { answer = await fn(key); }
        catch (e) { answer = { state: 'error', error: e && e.name === 'ServiceBusyError' ? 'busy: asked again later' : 'couldn\'t be reached' }; }
        if (answer.state === 'found' || answer.state === 'none') await remember(k, answer);
        return answer;
    }
    const malwareBazaar = (sha, key, o) => ask('mb', sha, key, async () => {
        const res = await http.request(MB_API, { method: 'POST', headers: { 'Auth-Key': key, 'content-type': 'application/x-www-form-urlencoded' },
            body: `query=get_info&hash=${sha}`, maxBytes: ANSWER_MAX }, TIMEOUT_MS);
        if (res.status === 401 || res.status === 403) return { state: 'refused' };
        if (res.status === 429) { pausedUntil.mb = now() + PAUSE_MS; return { state: 'error', error: 'busy: asked again later' }; }
        if (!res.ok) return { state: 'error', error: `HTTP ${res.status}` };
        return readMalwareBazaar(await res.json());
    }, o);
    const otx = (sha, key, o) => ask('otx', sha, key, async () => {
        const res = await http.request(`${OTX_API}/indicators/file/${sha}/general`, { headers: { 'X-OTX-API-KEY': key }, maxBytes: ANSWER_MAX }, TIMEOUT_MS);
        if (res.status === 401 || res.status === 403) return { state: 'refused' };
        if (res.status === 404) return { state: 'none' };
        if (res.status === 429) { pausedUntil.otx = now() + PAUSE_MS; return { state: 'error', error: 'busy: asked again later' }; }
        if (!res.ok) return { state: 'error', error: `HTTP ${res.status}` };
        return readOtx(await res.json());
    }, o);
    // shas: SHA-256s (hex). → Map sha → { malwarebazaar, otx }, each { state: 'found' | 'none' | 'nokey' | 'refused' | 'error', … }.
    async function lookup(shas) {
        const list = [...new Set((shas || []).map(s => String(s || '').toLowerCase()).filter(s => SHA256_RE.test(s)))].slice(0, 30);
        const mbKey = keys.abusech ? await keys.abusech.get().catch(() => null) : null;
        const otxKey = keys.otx ? await keys.otx.get().catch(() => null) : null;
        const out = new Map();
        await Promise.all(list.map(async (sha) => {
            const [m, o] = await Promise.all([mbKey ? malwareBazaar(sha, mbKey) : { state: 'nokey' }, otxKey ? otx(sha, otxKey) : { state: 'nokey' }]);
            out.set(sha, { malwarebazaar: m, otx: o });
        }));
        if (keys.otx && otxKey && typeof keys.otx.noteResult === 'function') {
            const answers = [...out.values()].map(x => x.otx);
            if (answers.some(a => a.state === 'refused')) await keys.otx.noteResult(false, 'OTX refused the key').catch(() => {});
            else if (answers.some(a => a.state === 'found' || a.state === 'none')) await keys.otx.noteResult(true, null).catch(() => {});
        }
        return out;
    }
    // (0.6.244) On arrival, for the verdict: each attached file's fingerprint (shas, at most ARRIVAL_MAX_FILES), asked of the
    // services whose key is saved, within waitMs. → Map sha → { malwarebazaar, otx } of the answers in time ('skipped': over
    // the minute's budget or paused; 'late': not answered in time, kept when it comes). Only fingerprints are sent.
    async function arrival(shas, { waitMs = ARRIVAL_WAIT_MS } = {}) {
        const list = [...new Set((shas || []).map(s => String(s || '').toLowerCase()).filter(s => SHA256_RE.test(s)))].slice(0, ARRIVAL_MAX_FILES);
        const out = new Map();
        if (!list.length) return out;
        const mbKey = keys.abusech ? await keys.abusech.get().catch(() => null) : null;
        const otxKey = keys.otx ? await keys.otx.get().catch(() => null) : null;
        if (!mbKey && !otxKey) return out;
        let timer;
        const late = new Promise((resolve) => { timer = setTimeout(() => resolve({ state: 'late' }), waitMs); if (timer.unref) timer.unref(); });
        const inTime = (p) => Promise.race([p.catch(() => ({ state: 'error' })), late]);
        try {
            await Promise.all(list.map(async (sha) => {
                const [m, o] = await Promise.all([mbKey ? inTime(malwareBazaar(sha, mbKey, { arrival: true })) : { state: 'nokey' },
                    otxKey ? inTime(otx(sha, otxKey, { arrival: true })) : { state: 'nokey' }]);
                out.set(sha, { malwarebazaar: m, otx: o });
            }));
        } finally { clearTimeout(timer); }
        return out;
    }
    return { lookup, arrival };
}

// An OTX key tried with OTX: who the key belongs to (the smallest question its API answers).
const KEY_RE = /^[0-9a-f]{64}$/i;
async function testOtxKey(http, key) {
    let res;
    try { res = await http.request(`${OTX_API}/user/me`, { headers: { 'X-OTX-API-KEY': key } }, 15000); }
    catch (e) { return { ok: false, why: 'OTX couldn\'t be reached.', fix: 'Try again in a minute.' }; }
    if (res.status === 401 || res.status === 403) return { ok: false, why: 'OTX refused this key.', fix: 'Copy the OTX Key again from your OTX settings page (otx.alienvault.com → Settings).' };
    if (!res.ok) return { ok: false, why: `OTX answered HTTP ${res.status}.`, fix: 'Try again later.' };
    return { ok: true };
}

module.exports = { createHashLookup, readMalwareBazaar, readOtx, testOtxKey, KEY_RE, MB_API, OTX_API, CACHE_MS, KNOWN_MS, ARRIVAL_PER_MIN, PAUSE_MS, ARRIVAL_WAIT_MS };
