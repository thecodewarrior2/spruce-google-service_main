'use strict';
// (0.6.225) Settings → Policy → Attached files → YARA scan (YARA_SCAN, OFF by default): attached files scanned with
// YARAify's public YARA rules (abuse.ch, https://yaraify.abuse.ch/yarahub/), inside the service, with YARA-X (VirusTotal's
// open-source YARA engine, run as a library: no account, nothing sent to VirusTotal). No file ever leaves the service.
//
//   - The rules: yaraify-rules.zip (every public, TLP:CLEAR rule; YARAify makes it every 5 minutes and asks not to be
//     asked more often), downloaded once a day with the threat lists (pipeline.js syncFeeds). Each rule file is built on
//     its own first, and one YARA-X can't build (an unknown module, a syntax it lacks) is left out; the rest are kept in
//     the store (gzip), shared by every instance. Each instance builds them once (about 5 s and 160 MB), each file in its
//     own namespace (two files can name a rule alike), when the first file needs scanning; not while the instance is short
//     of memory (attachments.js memoryHigh): then files aren't scanned there, and the status says so.
//   - A file: its SHA-256 first, against the answers already kept (store, by the fingerprint, shared by every instance:
//     a file in 300 copies of a campaign is scanned once). For programs, scripts, archives, Office files and PDFs, with
//     the abuse.ch key saved, the fingerprint (never the file) is looked up in YARAify (lookup_hash): its earlier scans'
//     rules and ClamAV's names. Then the local scan, at most SCAN_MS a file.
//   - What counts: a rule naming a malware family (its malpedia_family, or a famille other than "unknown" whose
//     confidence isn't "low"), or ClamAV naming the file malware in YARAify's answer (not a "PUA." name): 5, in
//     analyze.js. Any other rule ("packed", "obfuscated", a sample's look) is shown, not counted yet, to be measured.
//
// The rules are community-written: each carries its own licence (yarahub_license: CC0, CC BY-SA…); YARAify's data is CC0
// (abuse.ch terms of use, 3.4) and, like all abuse.ch data, never used for retraining (src/training.js).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const RULES_URL = 'https://yaraify.abuse.ch/yarahub/yaraify-rules.zip';
const YARAIFY_API = 'https://yaraify-api.abuse.ch/api/v1/';
const BLOB = 'yara_rules';
const SYNC_EVERY_MS = 20 * 60 * 60 * 1000;
const ZIP_MAX = 30 * 1024 * 1024, FILE_MAX = 512 * 1024, FILES_MAX = 6000;
const SCAN_MS = 3000;
const KEEP_MS = 24 * 60 * 60 * 1000;                     // a file's answer kept: a day (the rules change every day)
const LOOKUP_KNOWN_MS = 7 * 24 * 60 * 60 * 1000, LOOKUP_NONE_MS = 24 * 60 * 60 * 1000;
// The kinds of files whose fingerprint is looked up in YARAify (by extension): the ones malware travels in.
const RISKY_EXT = /\.(exe|dll|scr|com|pif|cpl|msi|msp|jar|js|jse|vbs|vbe|wsf|wsh|ps1|psm1|bat|cmd|hta|lnk|iso|img|vhd|vhdx|zip|rar|7z|gz|tgz|tar|cab|ace|arj|docm|xlsm|pptm|dotm|xlam|xls|doc|ppt|rtf|one|pdf|html?|svg|xll)$/i;

let enginePromise = null;
// YARA-X, its WebAssembly read from the package itself (never fetched).
function engine() {
    if (!enginePromise) enginePromise = (async () => {
        const yx = await import('@virustotal/yara-x');
        const dir = path.dirname(require.resolve('@virustotal/yara-x/package.json'));
        yx.initSync({ module: fs.readFileSync(path.join(dir, 'pkg', 'yara_x_js_bg.wasm')) });
        return yx;
    })().catch((e) => { enginePromise = null; throw e; });
    return enginePromise;
}

// A rule's meta as { name: value }.
const metaOf = (m) => Object.fromEntries((m && m.metadata || []).map(x => [String(x.identifier || ''), x.value]));
// The malware family a rule names, or '' (a general rule).
function familyOf(meta) {
    const mp = String(meta.malpedia_family || '').trim();
    if (mp) return mp;
    const fam = String(meta.famille || '').trim(), conf = String(meta.confidence_suggeree || '').trim().toLowerCase();
    if (fam && fam.toLowerCase() !== 'unknown' && conf !== 'low') return fam;
    return '';
}
// The family a source file's rules name, by their YARAhub ids (for YARAify's answers, which give the rule's id only).
function familiesInSource(src) {
    const out = {};
    for (const block of String(src).split(/(?:^|\n)\s*(?:private\s+|global\s+)*rule\s+/).slice(1)) {
        const meta = {};
        const head = block.split(/\bstrings\s*:|\bcondition\s*:/)[0];   // the meta section only
        for (const m of head.matchAll(/\b([a-z_]+)\s*=\s*"([^"]*)"/gi)) if (!(m[1] in meta)) meta[m[1]] = m[2];
        const f = familyOf(meta);
        if (f && meta.yarahub_uuid) out[meta.yarahub_uuid] = f;
    }
    return out;
}

// cfg: yaraScan; keys.abusech: the abuse.ch Auth-Key (get()), for the fingerprint lookup; memoryHigh(): the instance is
// short of memory (attachments.js).
function createYara({ cfg, store, http, keys = {}, log = console, now = () => Date.now(), memoryHigh = () => false }) {
    let built = null, building = null, skipped = '';
    const stats = { scanned: 0, cached: 0, looked: 0, matched: 0, late: 0 };
    const on = () => !!cfg.yaraScan;

    // The daily download: the zip, each rule file built alone, the good ones kept. { count, failed, version } or why not.
    async function sync({ force = false } = {}) {
        if (!on()) return { skipped: 'off' };
        const last = Number(await store.getState('yaraRulesAt').catch(() => 0)) || 0;
        if (!force && now() - last < SYNC_EVERY_MS) return { skipped: 'checked within the day' };
        await store.setState('yaraRulesAt', now());
        const res = await http.request(RULES_URL, {}, 120000);
        if (!res.ok) throw new Error(`YARAify answered HTTP ${res.status}`);
        const zip = Buffer.from(await res.arrayBuffer());
        if (zip.length > ZIP_MAX || zip.slice(0, 2).toString('latin1') !== 'PK') throw new Error('YARAify\'s answer is not the rules\' zip');
        const version = crypto.createHash('sha256').update(zip).digest('hex').slice(0, 16);
        const info = await store.blobInfo(BLOB).catch(() => null);
        if (!force && info && info.version === version) return { count: info.count, failed: info.failed, version, unchanged: true };
        const { unzipSync } = require('fflate');
        const files = unzipSync(new Uint8Array(zip), { filter: (f) => /\.ya?ra?$/i.test(f.name) && f.originalSize <= FILE_MAX });
        const yx = await engine();
        const good = [], failedNames = [], families = {};
        for (const [name, bytes] of Object.entries(files).slice(0, FILES_MAX)) {
            const src = Buffer.from(bytes).toString('utf8');
            const c = new yx.Compiler();
            try { c.addSource(src); c.build().free(); good.push({ n: path.basename(name).slice(0, 120), s: src }); Object.assign(families, familiesInSource(src)); }
            catch (e) { failedNames.push(path.basename(name).slice(0, 120)); }
            finally { try { c.free(); } catch (e) { /* freed */ } }
        }
        if (!good.length) throw new Error('none of YARAify\'s rules could be built');
        const blob = zlib.gzipSync(Buffer.from(JSON.stringify({ version, files: good, families, failed: failedNames.slice(0, 200) })));
        await store.putBlob(BLOB, blob, { updated: now(), version, count: good.length, failed: failedNames.length });
        return { count: good.length, failed: failedNames.length, version };
    }

    // The rules, built on this instance (once per version): the scanner, or null while building, without rules, when
    // off, or when the instance is short of memory (then skipped says why).
    async function rules() {
        if (!on()) return null;
        const info = await store.blobInfo(BLOB).catch(() => null);
        if (!info) { skipped = 'no rules downloaded yet'; return null; }
        if (built && built.version === info.version) return built;
        if (building) return null;
        if (memoryHigh()) { skipped = 'the worker is short of memory'; return null; }
        building = (async () => {
            try {
                const b = await store.getBlob(BLOB);
                const data = JSON.parse(zlib.gunzipSync(b.bytes).toString('utf8'));
                const yx = await engine();
                const c = new yx.Compiler();
                data.files.forEach((f, i) => { c.newNamespace(`r${i}`); c.addSource(f.s); });
                const r = c.build();
                try { c.free(); } catch (e) { /* freed */ }
                const scanner = r.scanner();
                scanner.setTimeoutMs(SCAN_MS);
                scanner.setMaxMatchesPerPattern(10);
                if (built) { try { built.rules.free(); } catch (e) { /* freed */ } }
                built = { version: data.version, rules: r, scanner, families: data.families || {}, count: data.files.length };
                skipped = '';
            } catch (e) { skipped = 'the rules couldn\'t be built'; log.error && log.error('YARA rules:', e); }
            finally { building = null; }
        })();
        return null;   // this file waits for nothing: the next ones are scanned once built
    }

    // YARAify's earlier scans of a fingerprint (never the file): { rules: [{ rule, uuid }], clamav: [names] } or null.
    async function lookup(sha256) {
        const key = keys.abusech && typeof keys.abusech.get === 'function' ? await keys.abusech.get().catch(() => null) : null;
        if (!key) return null;
        const kept = await store.getCached('yaraify', sha256).catch(() => null);
        if (kept) return kept.known ? kept : null;
        stats.looked++;
        let j;
        try {
            const res = await http.request(YARAIFY_API, { method: 'POST', headers: { 'Auth-Key': key, 'content-type': 'application/json' }, body: JSON.stringify({ query: 'lookup_hash', search_term: sha256 }) }, 8000);
            if (!res.ok) return null;
            j = await res.json();
        } catch (e) { return null; }   // (a failure isn't kept: asked again next time)
        const tasks = j && j.query_status === 'ok' && j.data && Array.isArray(j.data.tasks) ? j.data.tasks : [];
        const out = { known: tasks.length > 0, rules: [], clamav: [] };
        for (const t of tasks) {
            for (const r of [...(t.static_results || []), ...((t.unpack_results || []).flatMap(u => u.unpacked_yara_matches || []))]) {
                if (r && r.rule_name && r.rule_name !== 'xxx' && !out.rules.some(x => x.rule === r.rule_name)) out.rules.push({ rule: String(r.rule_name).slice(0, 120), uuid: r.yarahub_uuid || null });
            }
            for (const c of t.clamav_results || []) if (c && !out.clamav.includes(c)) out.clamav.push(String(c).slice(0, 120));
        }
        out.rules = out.rules.slice(0, 20); out.clamav = out.clamav.slice(0, 10);
        await store.setCached('yaraify', sha256, out, out.known ? LOOKUP_KNOWN_MS : LOOKUP_NONE_MS).catch(() => {});
        return out.known ? out : null;
    }

    // items: [{ name, sha256, buf }] (attachments.js, with YARA on). → [{ name, sha256, matches: [{ rule, family, via }],
    // clamav: [names] }] for the files with anything found. deadline: the email's time budget.
    async function scanFiles(items, { deadline = Date.now() + 10000 } = {}) {
        if (!on() || !items || !items.length) return [];
        const r = await rules();
        const out = [];
        for (const it of items) {
            if (!it || !it.sha256) continue;
            let answer = await store.getCached('yara', it.sha256).catch(() => null);
            if (answer && (answer.version === (r && r.version) || now() - (answer.at || 0) < KEEP_MS)) stats.cached++;
            else {
                answer = null;
                const matches = [];
                let clamav = [];
                if (RISKY_EXT.test(String(it.name || ''))) {
                    const y = await lookup(it.sha256);
                    if (y) {
                        for (const m of y.rules) matches.push({ rule: m.rule, family: (r && m.uuid && r.families[m.uuid]) || '', via: 'YARAify' });
                        clamav = y.clamav.filter(c => !/^PUA\./i.test(c));
                    }
                }
                if (r && it.buf && Date.now() < deadline - 500) {
                    try {
                        const res = r.scanner.scan(new Uint8Array(it.buf.buffer, it.buf.byteOffset, it.buf.byteLength));
                        stats.scanned++;
                        for (const m of (res && res.matches) || []) {
                            const meta = metaOf(m);
                            if (!matches.some(x => x.rule === m.identifier)) matches.push({ rule: String(m.identifier).slice(0, 120), family: familyOf(meta).slice(0, 80), via: 'local' });
                        }
                    } catch (e) { stats.late++; }   // (a scan over SCAN_MS stops: nothing found is said)
                }
                if (r || matches.length || clamav.length) {
                    answer = { version: r ? r.version : null, at: now(), matches: matches.slice(0, 20), clamav };
                    await store.setCached('yara', it.sha256, answer, KEEP_MS).catch(() => {});
                }
            }
            if (answer && (answer.matches.length || answer.clamav.length)) { stats.matched++; out.push({ name: it.name, sha256: it.sha256, matches: answer.matches, clamav: answer.clamav }); }
        }
        return out;
    }

    async function status() {
        const info = await store.blobInfo(BLOB).catch(() => null);
        const key = keys.abusech && typeof keys.abusech.get === 'function' ? await keys.abusech.get().catch(() => null) : null;
        return { on: on(), count: info ? info.count : 0, failed: info ? info.failed : 0, updated: info ? info.updated : null, version: info ? info.version : null,
            built: !!(built && info && built.version === info.version), skipped, hashLookup: !!key, stats: Object.assign({}, stats) };
    }
    return { on, sync, rules, scanFiles, lookup, status, stats };
}

module.exports = { createYara, familyOf, familiesInSource, metaOf, RISKY_EXT, RULES_URL, YARAIFY_API };
