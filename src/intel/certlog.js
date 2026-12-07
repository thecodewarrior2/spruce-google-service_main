'use strict';
// (0.6.162) Settings → Policy → Certificate logs (CERT_WATCH, off by default; needs the look-alike watch on): a second source for
// the look-alike watch (src/lookalike.js). Every web certificate a public authority issues is written in public Certificate
// Transparency logs, usually before the site it is for is used. Once a day, crt.sh (a public search of those logs, run by
// Sectigo) is asked, one name a run, for the certificates whose names contain your domain's name (its label: maple-schools for
// maple-schools.example): `https://crt.sh/?q=%25<label>%25&output=json&exclude=expired`.
//
// A name counts only when its own registrable domain imitates yours: its name (the part before the ending) contains your
// label, or is one small change from it (a letter left out, doubled, swapped, a look-alike letter: lookalike.js labelEdits).
// A name that has your label only in a subdomain of someone else's domain (maple-schools.instructure.example, the way
// school platforms name each district's site) never counts: that is how vendors serve you. Your own domains never count.
// A domain found this way joins the look-alike watch's list ("found in certificate logs"): the same alert, the same re-check
// of delivered mail and the same sign in mail as a look-alike the DNS watch finds, and an admin marks it the same way.
//
// What is sent: only your domain's label, with % around it, to crt.sh (your domain is public in DNS anyway); nothing about
// any email or person. Politeness: one query a run, at most one run an hour, a full round (every label) once a day; a
// failure (crt.sh is often slow or busy) is tried again at the next hourly run. Labels shorter than MIN_LABEL letters are
// never asked (the search would return half the internet).
const { partsOf, labelEdits } = require('../lookalike');

const CRT = 'https://crt.sh/';
const WAIT_MS = 40000;                 // crt.sh's substring searches take 5 to 40 seconds
const MIN_LABEL = 5, MAX_ROWS = 20000, MAX_BYTES = 30 * 1024 * 1024, MAX_HITS = 50;
const UA = 'Mozilla/5.0 (compatible; cert-check)';
const NAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// The labels asked for: each organization domain's registrable label (and, when it has a hyphen, the same without it), at
// least MIN_LABEL letters; { label, of: the domain } in a fixed order.
function labelsOf(E, orgDomains) {
    const out = [], seen = new Set();
    for (const d of orgDomains || []) {
        const p = partsOf(E, d);
        if (!p) continue;
        for (const l of [p.label, p.label.includes('-') ? p.label.replace(/-/g, '') : '']) {
            if (!l || l.length < MIN_LABEL || seen.has(l)) continue;
            seen.add(l);
            out.push({ label: l, of: p.reg });
        }
    }
    return out;
}
const searchUrl = (label) => `${CRT}?q=${encodeURIComponent(`%${label}%`)}&output=json&exclude=expired`;

// The certificates crt.sh lists for a label: [{ names: [..], issued: ms }] (throws on a failure: no answer, a refusal, not JSON).
async function search(http, label) {
    const res = await http.request(searchUrl(label), { headers: { accept: 'application/json', 'user-agent': UA }, maxBytes: MAX_BYTES }, WAIT_MS);
    if (!res.ok) throw new Error(`crt.sh: HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_BYTES) throw new Error('crt.sh: the answer is too large');
    let rows;
    try { rows = JSON.parse(text); } catch (e) { throw new Error('crt.sh: not JSON (busy?)'); }
    if (!Array.isArray(rows)) throw new Error('crt.sh: not a list');
    return rows.slice(0, MAX_ROWS).map(r => ({ names: String((r && r.name_value) || '').split(/\s+/).concat(String((r && r.common_name) || '')).filter(Boolean),
        issued: Date.parse(String((r && r.not_before) || '').replace(/(T\d\d:\d\d:\d\d)$/, '$1Z')) || null }));
}

// The look-alike domains in crt.sh's rows (see the head of the file): Map domain → { domain, names: [up to 3 certificate
// names], issued: the latest certificate's date }, at most MAX_HITS, the most recent first.
function lookalikesIn(E, rows, orgDomains) {
    const own = (orgDomains || []).map(d => String(d).toLowerCase());
    const isOwn = (d) => own.some(o => d === o || d.endsWith(`.${o}`) || o.endsWith(`.${d}`));
    const labels = new Set(), edits = new Set();
    for (const d of own) { const p = partsOf(E, d); if (!p) continue; labels.add(p.label); if (p.label.includes('-')) labels.add(p.label.replace(/-/g, '')); labelEdits(p.label).forEach(x => edits.add(x)); }
    const long = [...labels].filter(l => l.length >= MIN_LABEL);
    const hits = new Map();
    for (const r of rows || []) {
        for (const raw of r.names || []) {
            const n = String(raw).toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
            if (!NAME_RE.test(n)) continue;
            const p = partsOf(E, n);
            if (!p || isOwn(p.reg)) continue;
            const flat = p.label.replace(/-/g, '');
            if (!(long.some(l => p.label.includes(l) || flat.includes(l.replace(/-/g, ''))) || edits.has(p.label))) continue;
            const h = hits.get(p.reg) || { domain: p.reg, names: [], issued: null };
            if (h.names.length < 3 && !h.names.includes(n)) h.names.push(n);
            if (r.issued && (!h.issued || r.issued > h.issued)) h.issued = r.issued;
            hits.set(p.reg, h);
        }
    }
    return new Map([...hits.values()].sort((a, b) => (b.issued || 0) - (a.issued || 0)).slice(0, MAX_HITS).map(h => [h.domain, h]));
}

// http: src/intel/http.js. { search(label) } (tests give their own).
function createCertLog({ http }) {
    return { search: (label) => search(http, label) };
}

module.exports = { createCertLog, labelsOf, lookalikesIn, searchUrl, search, CRT, WAIT_MS, MIN_LABEL, MAX_HITS, UA };
