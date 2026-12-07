'use strict';
// (0.6.159) Near-copy answers. An admin's answer (Mark safe, Phishing or Spam) also answers the next emails that are near
// copies of the answered one: the same template written again with another invoice number, amount, date or name (a fuel
// company's invoices, a vendor's statements), from the same sender organization, Gmail confirming the sender (DMARC) on both.
//
// The fingerprint keeps no text. The AI model (phish-tiny's model.onnx) gives only its answers (outputs logits and
// spam_logits), no embedding of the email, and the model is never changed here; so the fingerprint is a SimHash (Charikar)
// of the email's words, worked out in memory:
//   - the subject and the visible text, lower case, the reader's names and a greeting's name taken out (as remember.js),
//     every word with a digit in it (an invoice or account number, an amount, a date, a code) made one placeholder, month
//     and weekday names another, and runs of placeholders made one;
//   - features: each pair of neighbouring words of the text (a shingle), and each word of the subject, each counted once;
//   - each feature's 128-bit hash (SHA-256) votes on each of the 128 bits; the fingerprint is the sign of the votes.
// Two emails' likeness is the share of the 128 bits they agree on. Only the 128 bits (32 hex digits) are kept, with a few
// 8-digit hashes of where the email leads (its links' domains, its reply address's domain, its attachments' kinds): no word
// of the email, and nothing that can be turned back into one (128 bits from hundreds of words).
//
// A near-copy answer is a remembered answer (pipeline.js autoAnswerOf, rememberNear): it lasts remember.KEEP_MS (90 days),
// at most NEAR_PER_ORG per sender organization and NEAR_MAX in all (the least recently seen dropped first), is listed in
// Settings → Sender lists → Remembered answers (Remove), and an email it answered can be undone like any answer.
const crypto = require('crypto');
const { GREETING, SUBJECT_NAME, dropPattern } = require('./remember');

const BITS = 128;
// (Chosen on made-up mail: 3,000 random pairs of each kind, and test/near-copy.test.js.) The same invoice template with other
// invoice and account numbers, amounts, dates, names, delivery sites and one to three line items agreed on 100 of the 128
// bits or more (78%, median 112); a utility's bill with other numbers and one of two closing sentences on 97 or more (76%);
// another kind of email of the same sender (a receipt, a password reset, a newsletter, a statement, a price notice, a
// delivery notice, an outage notice, a tips letter) on 82 or fewer (64%; median 65). Two emails are near copies at
// NEAR_MIN_BITS agreeing bits or more (96 of 128: 75%), on the near copies' side of the gap. An invoice with one sentence
// added about new bank details still agreed on 93 to 110 (96% of pairs matched): the likeness alone can't tell that apart, so
// a Mark safe carries only to a near copy with no sign the answered email didn't have, never with a request for bank
// details, a wire, a password… (NEVER_SAFE_SIGNS), and never one the AI finds much more like phishing (pipeline.js
// nearAnswerOf).
const NEAR_MIN_BITS = 96;
const NEAR_PER_ORG = 40;     // answers kept per sender organization
const NEAR_MAX = 2000;       // answers kept in all (a state document of a few hundred KB, in parts above 1 MiB)
const AUX_MAX = 24;          // where-it-leads hashes kept per email

const MONTHS = /^(jan|january|feb|february|mar|march|apr|april|may|jun|june|jul|july|aug|august|sep|sept|september|oct|october|nov|november|dec|december|mon|monday|tue|tues|tuesday|wed|wednesday|thu|thur|thurs|thursday|fri|friday|sat|saturday|sun|sunday)$/;

// The words of a text as the fingerprint counts them (placeholders for numbers and dates).
function tokens(t, drop, { subject = false } = {}) {
    let s = String(t || '').toLowerCase().normalize('NFKC');
    s = subject ? s.replace(/^((re|fw|fwd)\s*:\s*)+/g, '').replace(SUBJECT_NAME, '') : s.replace(GREETING, '$1$2 ');
    if (drop) s = s.replace(drop, ' ');
    const out = [];
    for (const w0 of s.split(/[\s]+/)) {
        // A word with a digit (INV-20391, $1,204.50, 12/03/2026, 4.2%) is one placeholder whatever its letters.
        const w = /\d/.test(w0) ? '#' : w0.replace(/[^\p{L}]+/gu, '');
        if (!w) continue;
        const k = MONTHS.test(w) ? '@' : w;
        if ((k === '#' || k === '@') && out.length && out[out.length - 1] === k) continue;
        out.push(k);
    }
    return out;
}

const hBits = (s) => crypto.createHash('sha256').update(s).digest();
const h32 = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 8);

function simhash(features) {
    const v = new Int32Array(BITS);
    for (const f of features) {
        const b = hBits(f);
        for (let i = 0; i < BITS; i++) v[i] += (b[i >> 3] >> (i & 7)) & 1 ? 1 : -1;
    }
    const out = Buffer.alloc(BITS / 8);
    for (let i = 0; i < BITS; i++) if (v[i] > 0) out[i >> 3] |= 1 << (i & 7);
    return out.toString('hex');
}

// Where an email leads, as short one-way hashes: each link's registrable domain (l:), each reply address's domain (r:),
// each attachment's kind (a:, its extension or type). A Mark safe carries only to a near copy that leads nowhere new.
function auxOf(facts, E) {
    const reg = (d) => { const x = String(d || '').toLowerCase().replace(/\.$/, ''); try { return (E && E.registrableDomain(x)) || x; } catch (e) { return x; } };
    const set = new Set();
    for (const l of facts.links || []) {
        let host = '';
        try { const u = new URL(String(l.href || l.url || '').trim()); host = /^https?:$/.test(u.protocol) ? u.hostname : u.protocol; } catch (e) { host = ''; }
        if (host) set.add(`l:${reg(host)}`);
    }
    for (const a of facts.replyTo || []) set.add(`r:${reg(String(a).split('@').pop())}`);
    for (const f of facts.attachmentFiles || []) {
        if (f.inline) continue;
        const ext = (/\.([a-z0-9]{1,8})$/i.exec(String(f.name || '')) || [])[1];
        set.add(`a:${ext ? ext.toLowerCase() : String(f.type || '').toLowerCase().slice(0, 60)}`);
    }
    return [...set].map(h32).sort().slice(0, AUX_MAX);
}

// The near-copy fingerprint of an email (facts from mime.readMessage; user: the reader's address), or null for an email too
// short to say anything about (fewer than 8 words): { h: 32 hex digits, x: [8-hex hashes] }.
function nearPrintOf(facts, user, E = null) {
    const local = String(user || '').split('@')[0].toLowerCase();
    const named = ((facts.people && facts.people.to) || []).flatMap(p => String(p.name || '').toLowerCase().split(/\s+/));
    const drop = dropPattern([local, ...local.split(/[._-]+/), ...named]);
    const body = tokens(String(facts.visibleText || '').slice(0, 50000), drop);
    const subj = tokens(facts.subject, drop, { subject: true });
    if (body.length + subj.length < 8) return null;
    const features = new Set();
    for (let i = 0; i + 1 < body.length; i++) features.add(`b:${body[i]} ${body[i + 1]}`);
    if (body.length === 1) features.add(`b:${body[0]}`);
    for (const w of subj) features.add(`s:${w}`);
    return { h: simhash(features), x: auxOf(facts, E) };
}

// How many of the 128 bits two fingerprints agree on (0 for anything that isn't one).
const HEX = /^[0-9a-f]{32}$/;
function agreeingBits(a, b) {
    if (!HEX.test(String(a || '')) || !HEX.test(String(b || ''))) return 0;
    let x = BigInt(`0x${a}`) ^ BigInt(`0x${b}`), d = 0;
    while (x) { d += Number(x & 1n); x >>= 1n; }
    return BITS - d;
}
const alikePercent = (bits) => Math.round((bits / BITS) * 100);

// The sender organization an answer belongs to: the registrable domain of the address, or the address itself at a personal
// mail provider (gmail.com: one person, not everyone there), as Spam senders count a sender.
// (0.6.171) Domains whose every customer gets a subdomain of their own (a Microsoft 365 tenant, a shop, a help desk, a hosted
// site): each customer is its own sender organization, never the service's whole domain (DMARC passes for any tenant, so an
// answer on one tenant's mail carried to another's near copy).
// (0.6.177) The same list as vendor/spruce/shared.js SHARED_TENANT_DOMAINS (test/scan4-trust.test.js keeps them alike).
const SHARED_TENANT_DOMAINS = ['onmicrosoft.com', 'sharepoint.com', 'myshopify.com', 'zendesk.com', 'freshdesk.com', 'freshservice.com',
    'helpscoutapp.com', 'intercom-mail.com', 'sendgrid.net', 'amazonses.com', 'mailgun.org', 'mailchimpapp.com', 'mandrillapp.com',
    'hubspotemail.net', 'herokuapp.com', 'github.io', 'gitlab.io', 'blogspot.com', 'wixsite.com', 'weebly.com', 'square.site',
    'squarespace.com', 'wordpress.com', 'appspot.com', 'web.app', 'firebaseapp.com', 'netlify.app', 'vercel.app', 'pages.dev',
    'workers.dev', 'azurewebsites.net', 'cloudfront.net', 'glitch.me', 'repl.co', 'onrender.com', 'fly.dev', 'ngrok.io',
    'myftpupload.com', 'webflow.io', 'carrd.co', 'notion.site', 'typeform.com', 'jotform.com', 'zohodesk.com', 'my.salesforce.com'];
function sharedTenantOf(d) {
    for (const s of SHARED_TENANT_DOMAINS) {
        if (d === s) return d;
        if (d.endsWith(`.${s}`)) { const rest = d.slice(0, -s.length - 1); return `${rest.slice(rest.lastIndexOf('.') + 1)}.${s}`; }
    }
    return null;
}
function senderOrgOf(address, E) {
    const a = String(address || '').toLowerCase(), d = (a.split('@')[1] || '').replace(/\.+$/, '');
    if (!d) return '';
    if (E && E.isPersonalMailDomain(d)) return a;
    const tenant = sharedTenantOf(d);
    if (tenant) return tenant === d && SHARED_TENANT_DOMAINS.includes(d) ? a : tenant;
    try { return (E && E.registrableDomain(d)) || d; } catch (e) { return d; }
}

// Sign kinds a Mark safe carries over whether or not the answered email had them: they say who sent it, not what it says.
const NEUTRAL_SIGNS = new Set(['outside-org', 'first-time', 'first-time-sender', 'new-sender']);
// Sign kinds a Mark safe never carries over, even when the answered email had them too: a look-alike, a phishing list, a
// blocked or listed sender (they move an email on their own).
// And a request to act (high-risk-request: new bank details, a wire, a password, a code, gift cards, remote access): an
// invoice written again with "our bank details have changed" is a near copy by its words (above).
const NEVER_SAFE_SIGNS = /lookalike|look-alike|phish|scam-sender|sender-domain-blocked|sender-domain-listed|blocked|malware|high-risk-request|lumu-header/;
// An email's sign kinds (with a request's own kinds: high-risk-request:bank), the neutral ones left out: what a Mark safe
// answered, kept with the answer (the service's own words for its checks, never the email's).
function signKindsOf(signals) {
    const out = new Set();
    for (const s of signals || []) {
        const k = String((s && s.kind) || '');
        // (0.6.161) Nor the landing-page signs (measured, not counted, and found only when a page was read): they never decide
        // whether an answer carries. (0.6.162) Nor the mail records' (bimi-vmc, sender-no-mx: measured, and known only when
        // DNS answered).
        if (!k || NEUTRAL_SIGNS.has(k) || /^landing-/.test(k) || k === 'bimi-vmc' || k === 'sender-no-mx') continue;
        out.add(k);
        for (const sub of Array.isArray(s.kinds) ? s.kinds : []) out.add(`${k}:${String(sub).slice(0, 30)}`);
    }
    return [...out].sort().slice(0, 30);
}

module.exports = { nearPrintOf, agreeingBits, alikePercent, senderOrgOf, SHARED_TENANT_DOMAINS, signKindsOf, tokens, NEAR_MIN_BITS, NEAR_PER_ORG, NEAR_MAX, BITS, NEVER_SAFE_SIGNS };
