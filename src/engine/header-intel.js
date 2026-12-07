'use strict';
// (0.6.170) The district's own Lumu incidents, matched against every domain and server address in an email's headers.
//
// The phishing lists judge an email's links, its sender's address and domain, and the server that delivered it to Gmail
// (network.js, route.js). A domain or server address Lumu caught the district's network contacting (a phishing site, malware,
// command and control) is dangerous wherever it shows in an email, so the lists marked for it (feeds.js: a feed's headers:
// true, so far Lumu's: src/intel/lumu.js) are also matched against:
//   - the Reply-To, Sender and Return-Path addresses' domains, and an "envelope-from" a server wrote;
//   - the domain of each DKIM signature (d=) and of the Message-ID;
//   - every server named in the Received lines (each "from" name, its reverse-DNS name, "by" names) and each address in [ ];
//   - X-Originating-IP and the like (the address a webmail sender wrote from);
//   - the List-Unsubscribe links' and addresses' domains.
// (The From domain is the sender's: network.js matches it with every list, sender-domain-listed.)
// Never the organization's own domains, nor private or reserved addresses. Each Received line before Gmail's own was
// written by servers the sender chose: one naming a listed server either passed through it or was written to look so; either
// way the email is tied to the incident.
//
// One sign, lumu-header (weight 5, as a sender domain on a phishing list), naming where each listed value was found.
// Matching is local (the lists are in the store): nothing about the email is sent anywhere.
const spruce = require('./spruce');
const Route = require('./route');

const MAX_DOMAINS = 60, MAX_IPS = 30;
const HEADER_LUMU_WEIGHT = 5;
const IP_HEADERS = ['x-originating-ip', 'x-sender-ip', 'x-source-ip', 'x-real-ip', 'x-forwarded-for', 'x-client-ip'];
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Every domain and server address in the headers: { domains: [{ value, where }], ips: [{ value, where }] }.
// orgDomains: the organization's own (left out).
function headerIndicators(facts, { orgDomains = [] } = {}) {
    const E = spruce.load();
    const headers = E.parseRawHeaders((facts && (facts.rawForHeaders || facts.rawHead)) || '');
    const domains = new Map(), ips = new Map();
    const own = (d) => (orgDomains || []).some(o => E.isOwnDomain(d, String(o).toLowerCase()));
    const addDomain = (raw, where) => {
        const d = String(raw || '').toLowerCase().trim().replace(/^.*@/, '').replace(/[>\]),;]+$/, '').replace(/\.+$/, '');
        if (!DOMAIN_RE.test(d) || own(d) || domains.has(d) || domains.size >= MAX_DOMAINS) return;
        domains.set(d, where);
    };
    const addIp = (raw, where) => {
        let v = String(raw || '').trim().replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '').toLowerCase();
        if (Route.isIpv4(v.replace(/:\d+$/, ''))) v = v.replace(/:\d+$/, '');
        if ((!Route.isIpv4(v) && !Route.isIpv6(v)) || Route.reservedIp(v) || ips.has(v) || ips.size >= MAX_IPS) return;
        ips.set(v, where);
    };
    const addressesIn = (v) => (String(v || '').match(/[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}/g) || []);

    for (const a of (facts && facts.replyTo) || []) addDomain(a, 'the Reply-To address');
    for (const [name, value] of headers) {
        if (name === 'reply-to') for (const a of addressesIn(value)) addDomain(a, 'the Reply-To address');
        else if (name === 'sender') for (const a of addressesIn(value)) addDomain(a, 'the Sender line');
        else if (name === 'return-path') for (const a of addressesIn(value)) addDomain(a, 'the Return-Path (where bounces go)');
        else if (name === 'message-id') { const m = /@([^>\s]+)>?\s*$/.exec(value); if (m) addDomain(m[1], 'the Message-ID'); }
        else if (name === 'dkim-signature') { const m = /(?:^|;)\s*d\s*=\s*([^;\s]+)/i.exec(value); if (m) addDomain(m[1], 'a DKIM signature (d=)'); }
        else if (name === 'list-unsubscribe') {
            for (const m of value.matchAll(/<\s*(https?:\/\/[^>\s]+)\s*>/gi)) { try { addDomain(new URL(m[1]).hostname, 'the List-Unsubscribe link'); } catch (e) { /* not a link */ } }
            for (const a of addressesIn(value)) addDomain(a, 'the List-Unsubscribe address');
        } else if (name === 'received') {
            const at = value.split(';')[0];
            const from = /^\s*from\s+(\S+)(?:\s*\(([^)]*)\))?/i.exec(at);
            if (from) {
                addDomain(from[1], 'a server in the Received lines');
                const inner = from[2] || '';
                const rdns = /([a-z0-9.-]+\.[a-z]{2,63})\.?\s*\[/i.exec(inner);
                if (rdns) addDomain(rdns[1], 'a server in the Received lines');
            }
            for (const m of at.matchAll(/\[(?:ipv6:)?([0-9a-f.:]+)\]/gi)) addIp(m[1], 'a server in the Received lines');
            const by = /\bby\s+(\S+)/i.exec(at);
            if (by) addDomain(by[1], 'a server in the Received lines');
            const env = /envelope-from\s*<?([^>\s;]+@[^>\s;]+)>?/i.exec(at);
            if (env) addDomain(env[1], 'the envelope sender (Received lines)');
        } else if (IP_HEADERS.includes(name)) for (const part of value.split(/[\s,]+/)) addIp(part, `the ${name.replace(/(^|-)([a-z])/g, (m, a, b) => a + b.toUpperCase())} line`);
    }
    return { domains: [...domains].map(([value, where]) => ({ value, where })), ips: [...ips].map(([value, where]) => ({ value, where })) };
}

// The lookups (intel.feeds.headerHits) and the sign: { signs, hits }.
async function headerLookups(intel, facts, ctx = {}) {
    if (!intel || !intel.feeds || typeof intel.feeds.headerHits !== 'function') return { signs: [], hits: [] };
    const found = headerIndicators(facts, ctx);
    if (!found.domains.length && !found.ips.length) return { signs: [], hits: [] };
    const hits = await intel.feeds.headerHits(found).catch(() => []);
    if (!hits.length) return { signs: [], hits: [] };
    const shown = hits.slice(0, 3).map(h => `${h.value} (${h.where})`).join('; ');
    const lists = [...new Set(hits.map(h => h.list))].join(', ');
    return { hits, signs: [{ weight: HEADER_LUMU_WEIGHT, kind: 'lumu-header',
        text: `Its headers name ${hits.length === 1 ? 'a domain or server' : `${hits.length} domains or servers`} from your district's own Lumu incidents (${lists}): ${shown}${hits.length > 3 ? ` and ${hits.length - 3} more` : ''}.` }] };
}

module.exports = { headerIndicators, headerLookups, HEADER_LUMU_WEIGHT, MAX_DOMAINS, MAX_IPS };
