'use strict';
// (0.6.241) Copies of one email from inside the organization (a district-wide message reaches hundreds of mailboxes at once):
// each mailbox's copy is still read and judged on its own, with its own headers and everything about its reader, but a copy
// whose body is the same as one this instance has just downloaded doesn't download the body again. Its headers are read
// alone (a small read), and the body kept in memory is put after them.
//
// When a body counts as the same (every condition, on the copy's own headers as Gmail gives them):
//   - the topmost Authentication-Results is Gmail's own (mx.google.com: anything lower may be the sender's), reads cleanly,
//     and holds exactly one DKIM result: pass;
//   - the copy has exactly one DKIM-Signature (so Gmail's pass can only be that one's), signed by one of the organization's
//     own domains, with no l= (a signature over only the first part of a body would let text be added after it), and its
//     identity (header.i, header.b) is the signature's;
//   - the From address is one of the organization's own domains (inside mail only);
//   - its body hash (bh=), Message-ID, Content-Type and Content-Transfer-Encoding are those of the body kept.
// Gmail's DKIM pass says the copy's body hashes to bh= (relaxed canonicalization ignores only spaces at line ends and runs of
// spaces); the body kept was hashed here when it was kept, so it is the body that hash names. Anything else, or anything that
// doesn't read cleanly, downloads the email whole, as before. Outside bulk mail (one copy made for each reader, with its own
// tracking links) never matches, by design.
//
// Kept in this instance's memory only (never in the store, never logged), for TTL_MS; at most MAX_ENTRIES bodies and
// MAX_TOTAL bytes; only bodies of at least MIN_BYTES (a small email downloads quickly anyway). Headers are read first only
// while a body is kept (active()), so ordinary mail costs nothing extra.
// (0.6.252) And only while tries are left: a body newly kept allows TRIES header-first reads, and each copy found allows
// TRIES more. Before, every email this instance read while any body was kept (20 minutes) had its headers read first, and
// on one district 44,000 such reads found nothing (1,700 found a copy): a large email from inside sent to one reader, or
// to a few, kept a body that no copy ever came for, and the mail of the next 20 minutes paid an extra Gmail read each.
// A district-wide email's copies arrive together, so the tries go on while they keep coming, and stop soon after.

const crypto = require('crypto');

const MIN_BYTES = 32 * 1024;
const MAX_BYTES = 20 * 1024 * 1024;
const MAX_TOTAL = 48 * 1024 * 1024;
const MAX_ENTRIES = 16;
const TTL_MS = 20 * 60 * 1000;
const TRIES = 25;

// A raw email's header block and body (the bytes after the first empty line).
function split(raw) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw || ''), 'utf8');
    let i = buf.indexOf('\r\n\r\n'), skip = 4;
    const j = buf.indexOf('\n\n');
    if (i < 0 || (j >= 0 && j < i)) { i = j; skip = 2; }
    if (i < 0) return null;
    return { head: buf.subarray(0, i).toString('utf8'), body: buf.subarray(i + skip) };
}
// Header lines, unfolded, in order: [[lower-case name, value]].
function headerPairs(head) {
    const out = [];
    for (const line of String(head).replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ').split('\n')) {
        const m = /^([!-9;-~]+):\s*(.*)$/.exec(line);
        if (m) out.push([m[1].toLowerCase(), m[2].trim()]);
    }
    return out;
}
// Gmail's headers (format metadata: [{ name, value }]) the same way.
const pairsOf = (headers) => (headers || []).map(h => [String(h.name || '').toLowerCase(), String(h.value || '').replace(/\r?\n[ \t]+/g, ' ').trim()]);

function tagsOf(value) {
    const out = {};
    for (const part of String(value).split(';')) {
        const i = part.indexOf('=');
        if (i < 0) continue;
        const k = part.slice(0, i).trim().toLowerCase();
        if (k && !(k in out)) out[k] = part.slice(i + 1).replace(/\s+/g, '');
    }
    return out;
}
const ownDomain = (d, orgDomains) => { d = String(d || '').toLowerCase(); return !!d && (orgDomains || []).some(o => { o = String(o).toLowerCase(); return d === o || d.endsWith(`.${o}`); }); };
const fromDomain = (v) => { const m = /<([^<>@\s]+@[^<>\s]+)>/.exec(v) || /([^\s<>"@,;]+@[^\s<>",;]+)/.exec(v); return m ? m[1].split('@').pop().toLowerCase().replace(/[>.]+$/, '') : ''; };
const ALGS = { 'rsa-sha256': 'sha256', 'ed25519-sha256': 'sha256', 'rsa-sha1': 'sha1' };

// DKIM's body hash (RFC 6376 3.4.3, 3.4.4): base64.
function bodyHash(body, canon, alg) {
    let s = (Buffer.isBuffer(body) ? body : Buffer.from(String(body))).toString('latin1').replace(/\r?\n/g, '\r\n');
    if (canon === 'relaxed') {
        s = s.split('\r\n').map(l => l.replace(/[ \t]+/g, ' ').replace(/ $/, '')).join('\r\n').replace(/(\r\n)+$/, '');
        if (s) s += '\r\n';
    } else {
        s = s.replace(/(\r\n)+$/, '') + '\r\n';
    }
    return crypto.createHash(alg).update(Buffer.from(s, 'latin1')).digest('base64');
}

// The key a copy's body is kept under, or null when the copy doesn't qualify (above).
function copyKey(pairs, orgDomains) {
    const spruce = require('../engine/spruce').load();
    const ars = pairs.filter(([n]) => n === 'authentication-results');
    if (!ars.length) return null;
    const ar = spruce.authResultsParts(ars[0][1]);
    if (ar.broken || ar.id !== 'mx.google.com') return null;
    const dkim = ar.parts.filter(p => p.method === 'dkim');
    if (dkim.length !== 1 || dkim[0].result !== 'pass') return null;
    const sigs = pairs.filter(([n]) => n === 'dkim-signature');
    if (sigs.length !== 1) return null;
    const t = tagsOf(sigs[0][1]);
    if (t.v !== '1' || 'l' in t || !ALGS[String(t.a || '').toLowerCase()] || !t.d || !t.bh || !t.b) return null;
    const d = t.d.toLowerCase();
    if (!ownDomain(d, orgDomains)) return null;
    const props = dkim[0].props || {};
    if (props['header.b'] && !t.b.startsWith(props['header.b'])) return null;
    const ident = props['header.i'] || props['header.d'];
    if (ident) { const id = ident.split('@').pop().toLowerCase(); if (id !== d && !id.endsWith(`.${d}`)) return null; }
    const one = (n) => { const v = pairs.filter(([x]) => x === n); return v.length === 1 ? v[0][1] : v.length ? null : ''; };
    const from = one('from'), mid = one('message-id'), ctype = one('content-type'), cte = one('content-transfer-encoding');
    if (!from || !mid || ctype == null || cte == null || !ownDomain(fromDomain(from), orgDomains)) return null;
    const canon = (String(t.c || 'simple/simple').toLowerCase().split('/')[1] || 'simple') === 'relaxed' ? 'relaxed' : 'simple';
    const alg = ALGS[t.a.toLowerCase()];
    const key = crypto.createHash('sha256').update([d, t.bh, alg, canon, mid, ctype.replace(/\s+/g, ' '), cte.replace(/\s+/g, ' ').toLowerCase()].join('\n')).digest('hex');
    return { key, bh: t.bh, canon, alg };
}

// A header value as one header line (Gmail's values may be folded or not).
const lineOf = (h) => `${h.name}: ${String(h.value || '').replace(/\r?\n(?=[ \t])/g, '\r\n').replace(/\r?\n(?![ \t])/g, '\r\n ')}`;

class CopyBodies {
    constructor({ now = () => Date.now() } = {}) {
        this.now = now;
        this.kept = new Map();   // key → { body, at }
        this.stats = { kept: 0, used: 0, missed: 0 };
        this.tries = 0;          // (0.6.252) header-first reads left before a copy is found or another body kept
    }
    total() { let n = 0; for (const e of this.kept.values()) n += e.body.length; return n; }
    prune() {
        const cut = this.now() - TTL_MS;
        for (const [k, e] of this.kept) if (e.at < cut) this.kept.delete(k);
        while (this.kept.size > MAX_ENTRIES || (this.kept.size && this.total() > MAX_TOTAL)) this.kept.delete(this.kept.keys().next().value);
    }
    // Whether a body is kept and tries are left (headers are read first only then).
    active() { this.prune(); return this.kept.size > 0 && this.tries > 0; }
    // An email downloaded whole: its body kept when it qualifies. Returns whether it was kept.
    remember(raw, orgDomains) {
        try {
            const sp = split(raw);
            if (!sp || sp.body.length < MIN_BYTES || sp.body.length > MAX_BYTES) return false;
            const k = copyKey(headerPairs(sp.head), orgDomains);
            if (!k || bodyHash(sp.body, k.canon, k.alg) !== k.bh) return false;
            this.kept.delete(k.key);
            this.kept.set(k.key, { body: Buffer.from(sp.body), at: this.now() });
            this.stats.kept++;
            this.tries = Math.max(this.tries, TRIES);
            this.prune();
            return true;
        } catch (e) { return false; }
    }
    // A copy's headers (Gmail's format metadata): the whole email, its headers and the body kept, or null.
    find(headers, orgDomains) {
        try {
            this.prune();
            if (!this.kept.size || !Array.isArray(headers) || !headers.length) return null;
            const k = copyKey(pairsOf(headers), orgDomains);
            const e = k && this.kept.get(k.key);
            if (!e) { this.tries = Math.max(0, this.tries - 1); this.stats.missed++; return null; }
            this.stats.used++;
            this.tries = Math.max(this.tries, TRIES);
            return Buffer.concat([Buffer.from(headers.map(lineOf).join('\r\n'), 'utf8'), Buffer.from('\r\n\r\n'), e.body]);
        } catch (err) { return null; }
    }
}

module.exports = { CopyBodies, copyKey, bodyHash, headerPairs, split, MIN_BYTES, TTL_MS, MAX_ENTRIES, TRIES };
