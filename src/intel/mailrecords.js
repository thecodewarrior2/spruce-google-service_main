'use strict';
// (0.6.162) The sender's mail records, measured (weight 0: shown and counted in Health, never in a verdict). For an email from
// outside the organization (never mail from inside, never Trusted senders), two public DNS lookups about the sender's domain:
//
//   MX    Can the sender's domain receive mail? Its mail servers (MX), or, with none, an address (A or AAAA: the "implicit MX"
//         of RFC 5321). A "null MX" (RFC 7505: "0 .") says it accepts no mail. The Reply-To domain too, when it isn't the
//         sender's. A domain that sends to you but can't be written back to is odd (sign `sender-no-mx`). A domain that doesn't
//         exist at all (NXDOMAIN) makes no sign here: the engine's own `sender-domain-missing` already covers it.
//   BIMI  Only when Gmail confirmed the sender (DMARC passed): does its domain (or its organizational domain) publish a BIMI
//         record (default._bimi.<domain>, TXT "v=BIMI1; l=…; a=…"), does that record name a Verified Mark Certificate (a=,
//         an https address), and is the domain's DMARC policy at enforcement (p=quarantine or p=reject, applied to all of its
//         failing mail: no pct below 100, not in testing mode t=y), as BIMI requires? (0.6.183) For a subdomain sender its
//         organizational domain's own policy must be at enforcement too (its p=, and its sp= not none), as BIMI requires: a
//         brand that enforces DMARC only on one subdomain hasn't protected its name. A verified brand is evidence toward
//         genuine (sign `bimi-vmc`).
//         Neither the logo (l=) nor the certificate (a=) is ever downloaded or checked: only the TXT records are read.
//
// What is sent: domain names only (the sender's and Reply-To domains, with _dmarc. and default._bimi. in front), to
// Cloudflare's public resolver (cloudflare-dns.com, DNS over HTTPS), as the look-alike watch and the ownership check do.
// Nothing else about the email. Each answer is kept a day per domain, in memory and in the shared store, so a campaign's
// copies cost one lookup; a failed lookup 30 minutes (unknown: no sign, `senderMx` null). At most PER_HOUR domains an hour per
// instance; past that, unknown.
const crypto = require('crypto');

const DOH = 'https://cloudflare-dns.com/dns-query';
const WAIT_MS = 3000;                       // each DNS request
const DAY_MS = 24 * 3600 * 1000, FAIL_MS = 30 * 60 * 1000, MEMORY_MAX = 5000, PER_HOUR = 3000;
const TYPE = { A: 1, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 };
const NAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// A TXT record's tags (v=BIMI1; l=…; a=…), lower-case names, values as written.
const tagsOf = (txt) => Object.fromEntries(String(txt || '').split(';').map(p => p.trim()).filter(Boolean)
    .map(p => { const i = p.indexOf('='); return i < 0 ? [p.toLowerCase(), ''] : [p.slice(0, i).trim().toLowerCase(), p.slice(i + 1).trim()]; }));
// A long TXT record comes as several quoted strings: joined, as receivers read it.
const txtData = (d) => String(d || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '');

// A BIMI record: { record: the domain publishes a logo (l=) or a certificate (a=), vmc: a= names an https address }.
// "v=BIMI1; l=; a=;" (both empty) is a declination: no BIMI.
function parseBimi(records) {
    const r = (records || []).map(txtData).filter(t => /^\s*v\s*=\s*bimi1\s*(;|$)/i.test(t));
    if (r.length !== 1) return { record: false, vmc: false };   // none, or more than one (receivers ignore it then)
    const t = tagsOf(r[0]);
    const https = (v) => /^https:\/\/[^\s;]+$/i.test(String(v || ''));
    return { record: https(t.l) || https(t.a), vmc: https(t.a) };
}
// A DMARC record's policy for a domain: p= on its own record, sp= (else p=) when it is its organizational domain's record.
// { policy: 'reject' | 'quarantine' | 'none' | '', pct, enforced }. (0.6.183) t=y (DMARCbis's testing mode, which asks
// receivers to apply one step less) is not enforcement.
function dmarcPolicy(records, { inherited = false } = {}) {
    const r = (records || []).map(txtData).filter(t => /^\s*v\s*=\s*dmarc1\s*(;|$)/i.test(t));
    if (r.length !== 1) return { policy: '', pct: null, enforced: false };
    const t = tagsOf(r[0]);
    const p = String((inherited && t.sp) || t.p || '').toLowerCase();
    const policy = ['reject', 'quarantine', 'none'].includes(p) ? p : '';
    const pct = t.pct === undefined || t.pct === '' ? 100 : Number(t.pct);
    const testing = String(t.t || '').toLowerCase() === 'y';
    return { policy, pct: Number.isFinite(pct) ? pct : null, enforced: (policy === 'reject' || policy === 'quarantine') && pct === 100 && !testing };
}

// resolve(name, type): { status (0 found, 3 no such name, else a failure), answers: [{ type, data }] }; throws on no answer.
function dohResolver(http, base = DOH) {
    return async function resolve(name, type) {
        const res = await http.request(`${base}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } }, WAIT_MS);
        if (!res.ok) throw new Error(`DNS: HTTP ${res.status}`);
        const j = await res.json();
        return { status: Number(j.Status), answers: Array.isArray(j.Answer) ? j.Answer.map(a => ({ type: Number(a.type), data: String(a.data || '') })) : [] };
    };
}

// http: src/intel/http.js (DNS over HTTPS); resolve: a resolver of the same shape (tests); engine: for registrable domains.
function createMailRecords({ http = null, resolve = null, store = null, engine: E = null, log = console, now = () => Date.now() } = {}) {
    const ask = resolve || (http ? dohResolver(http) : null);
    const memory = new Map(), flights = new Map();
    let hour = { start: now(), n: 0 };
    const stats = { looked: 0, cached: 0, failed: 0, refused: 0 };
    const regOf = (d) => { try { return (E && E.registrableDomain(d)) || d; } catch (e) { return d; } };
    const keyOf = (kind, d) => crypto.createHash('sha256').update(`spruce-${kind}|${d}`).digest('hex').slice(0, 32);
    const txt = async (name) => {
        const r = await ask(name, 'TXT');
        if (r.status === 3) return [];
        if (r.status !== 0) throw new Error(`DNS answered status ${r.status}`);
        return r.answers.filter(a => a.type === TYPE.TXT).map(a => a.data);
    };

    // Kept a day per kind and domain (a failure 30 minutes); one lookup at a time per domain.
    async function cached(kind, domain, look) {
        const key = keyOf(kind, domain), mk = `${kind}|${domain}`;
        const m = memory.get(mk);
        if (m && now() - m.at < (m.value ? DAY_MS : FAIL_MS)) { stats.cached++; return m.value; }
        if (flights.has(mk)) return flights.get(mk);
        const p = (async () => {
            if (store && store.getCached) {
                const c = await store.getCached(kind, key).catch(() => null);
                if (c) { stats.cached++; const v = c.failed ? null : c; memory.set(mk, { at: now(), value: v }); return v; }
            }
            if (now() - hour.start >= 3600 * 1000) hour = { start: now(), n: 0 };
            if (hour.n >= PER_HOUR) { stats.refused++; return null; }
            hour.n++;
            let v = null;
            try { v = await look(); stats.looked++; }
            catch (e) { stats.failed++; log.warn && log.warn(`mail records (${kind}) ${domain}: ${String(e && e.message || e).slice(0, 120)}`); }
            memory.set(mk, { at: now(), value: v });
            if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
            if (store && store.setCached) await store.setCached(kind, key, v || { failed: true }, v ? DAY_MS : FAIL_MS).catch(() => {});
            return v;
        })().finally(() => flights.delete(mk));
        flights.set(mk, p);
        return p;
    }

    // Whether a domain can receive mail: { mail: true | false, why: 'mx' | 'address' | 'null-mx' | 'none' | 'nxdomain' }, or
    // null (not known: the lookup failed).
    function mailOf(domain) {
        return cached('mx', domain, async () => {
            const mx = await ask(domain, 'MX');
            if (mx.status === 3) return { mail: false, why: 'nxdomain' };
            if (mx.status !== 0) throw new Error(`DNS answered status ${mx.status}`);
            const hosts = mx.answers.filter(a => a.type === TYPE.MX).map(a => a.data.trim());
            const real = hosts.filter(x => !/^\d+\s+\.?$/.test(x));
            if (real.length) return { mail: true, why: 'mx' };
            if (hosts.length) return { mail: false, why: 'null-mx' };
            const [a, aaaa] = await Promise.all([ask(domain, 'A'), ask(domain, 'AAAA')]);
            for (const r of [a, aaaa]) if (r.status !== 0 && r.status !== 3) throw new Error(`DNS answered status ${r.status}`);
            const addr = a.answers.some(x => x.type === TYPE.A) || aaaa.answers.some(x => x.type === TYPE.AAAA);
            return addr ? { mail: true, why: 'address' } : { mail: false, why: 'none' };
        });
    }
    // The domain's BIMI record and DMARC policy, its organizational domain's when it has none of its own:
    // { domain: where the BIMI record is (or the domain), record, vmc, dmarc: policy, pct, enforced, org: the organizational
    // domain when the sender is a subdomain ('' otherwise) }, or null (failed). (0.6.183) enforced also needs, for a
    // subdomain, the organizational domain's own record at enforcement (p= quarantine or reject, pct 100, not t=y) with sp=
    // not none, whether or not the subdomain has a record of its own.
    function bimiOf(domain) {
        return cached('bimi', domain, async () => {
            const org = regOf(domain);
            let at = domain, b = parseBimi(await txt(`default._bimi.${domain}`));
            if (!b.record && org && org !== domain) { const o = parseBimi(await txt(`default._bimi.${org}`)); if (o.record) { b = o; at = org; } }
            let d = dmarcPolicy(await txt(`_dmarc.${domain}`)), orgOk = true;
            const sub = !!(org && org !== domain);
            if (sub) {
                const orgRec = await txt(`_dmarc.${org}`);
                const own = dmarcPolicy(orgRec), inherited = dmarcPolicy(orgRec, { inherited: true });
                if (!d.policy) d = inherited;
                orgOk = own.enforced && inherited.policy !== 'none';
            }
            return { domain: at, record: b.record, vmc: b.vmc, dmarc: d.policy, pct: d.pct, enforced: d.enforced && orgOk, org: sub ? org : '' };
        });
    }

    // One email's lookups. o: { senderDomain, replyDomains: [..], verified (Gmail's DMARC passed for the sender), orgDomains }.
    // { sender: { domain, mail, why } | null, replyTo: [{ domain, mail, why }], bimi: {…} | null }. Nothing for a domain of the
    // organization's own; never throws.
    async function lookup(o = {}) {
        if (!ask) return null;
        const own = (d) => (o.orgDomains || []).some(x => d === x || d.endsWith(`.${x}`));
        const clean = (d) => { const x = String(d || '').toLowerCase().replace(/\.$/, ''); return NAME_RE.test(x) && !own(x) ? x : ''; };
        const sender = clean(o.senderDomain);
        if (!sender) return null;
        const replies = [...new Set((o.replyDomains || []).map(clean).filter(d => d && d !== sender))].slice(0, 2);
        const one = async (d) => { const m = await mailOf(d).catch(() => null); return { domain: d, mail: m ? m.mail : null, why: m ? m.why : '' }; };
        const [s, r, b] = await Promise.all([one(sender), Promise.all(replies.map(one)), o.verified ? bimiOf(sender).catch(() => null) : Promise.resolve(null)]);
        return { sender: s, replyTo: r, bimi: b };
    }
    return { lookup, mailOf, bimiOf, stats };
}

// The signs, weight 0 (measured, not counted), added after the verdict (analyze.js).
function mailRecordSigns(r) {
    const out = [];
    if (!r) return out;
    const b = r.bimi;
    if (b && b.vmc && b.enforced) {
        out.push({ weight: 0, kind: 'bimi-vmc', text: `The sender's domain ${b.domain} publishes a BIMI brand logo naming a mark certificate (not checked here), and enforces DMARC (p=${b.dmarc}${b.org ? `, and ${b.org} enforces it for itself and its subdomains` : ''}): evidence toward a genuine brand (only its DNS records were read; the logo and the certificate weren't downloaded or checked). Not counted yet: being measured.` });
    }
    const why = (m) => (m.why === 'null-mx' ? 'it publishes a "null MX": it accepts no mail' : 'it has no mail servers (MX) and no address');
    const s = r.sender && r.sender.mail === false && r.sender.why !== 'nxdomain' ? r.sender : null;
    const rt = (r.replyTo || []).find(x => x && x.mail === false && x.why !== 'nxdomain') || null;
    if (s || rt) {
        const parts = [s ? `The sender's domain ${s.domain} can't receive mail (${why(s)})` : '', rt ? `${s ? 'and replies go to' : 'Replies go to'} ${rt.domain}, which can't receive mail (${why(rt)})` : ''].filter(Boolean);
        out.push({ weight: 0, kind: 'sender-no-mx', text: `${parts.join(', ')}: an answer would bounce. Not counted yet: being measured.` });
    }
    return out;
}

// What the record keeps (nothing else): the domains, yes/no answers and the DMARC policy word.
function cleanMailRecords(x) {
    if (!x || typeof x !== 'object') return null;
    const dom = (v) => (typeof v === 'string' && NAME_RE.test(v) ? v : '');
    const mailOne = (m) => (m && dom(m.domain) ? { domain: dom(m.domain), mail: typeof m.mail === 'boolean' ? m.mail : null, why: ['mx', 'address', 'null-mx', 'none', 'nxdomain'].includes(m.why) ? m.why : '' } : null);
    const b = x.bimi && typeof x.bimi === 'object' && dom(x.bimi.domain) ? { domain: dom(x.bimi.domain), record: x.bimi.record === true, vmc: x.bimi.vmc === true,
        dmarc: ['reject', 'quarantine', 'none'].includes(x.bimi.dmarc) ? x.bimi.dmarc : '', enforced: x.bimi.enforced === true, org: dom(x.bimi.org) } : null;
    return { sender: mailOne(x.sender), replyTo: (Array.isArray(x.replyTo) ? x.replyTo : []).map(mailOne).filter(Boolean).slice(0, 2), bimi: b };
}

module.exports = { createMailRecords, mailRecordSigns, cleanMailRecords, parseBimi, dmarcPolicy, dohResolver, DOH, DAY_MS, FAIL_MS, PER_HOUR };
