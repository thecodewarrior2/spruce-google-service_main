'use strict';
// (0.6.145) How an email reached Gmail, and whether its sender's signature covers what the reader sees.
//
// Only Gmail's own records are read. The delivering server (who handed the email to Gmail) is in the first "Received"
// line Gmail wrote (by mx.google.com): its address is the connection's, so it is real. Every earlier line was written by
// servers the sender chose, or by the sender, so nothing here reads them (headerAnomalies already finds forged ones).
//
// What it finds:
//   - the delivering server: { ip, name } (its reverse-DNS name, else the name it gave itself), for the lookups
//     (routeLookups: Spamhaus's IP and domain lists, the phishing lists, ThreatFox's and Lumu's IP addresses);
//   - signs at weight 0 (shown, counted in Health → Signs on false alarms, judging nothing yet):
//       route-unrelated-server: the server isn't the sender's, and the sender's domain doesn't list it (SPF didn't pass);
//       route-resent-copy: a signed email addressed to someone else, delivered here by a server that isn't the signer's,
//         the way a genuine (often a big company's) signed email is re-sent to others ("DKIM replay");
//       route-old-signature: a signature made days before the email reached Gmail;
//   - signs that count (dkimTamper), only when the sender check (DMARC) passed through the DKIM signature alone (SPF didn't
//     pass for the sender's domain): then whoever can change the email on the way can change what the signature leaves out.
//       dkim-appended: the signature covers only the first part of the text (DKIM's l= length) and more follows it;
//       dkim-unsigned-header: a Subject or Reply-To the signature doesn't cover.
//     Either makes the sender not confirmed (analyze.js): what the reader sees isn't what the sender signed.
// Every result is a plain object; nothing here reads the network.

const spruce = require('./spruce');

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
function isIpv4(s) { const m = IPV4_RE.exec(String(s || '')); return !!m && m.slice(1).every(x => Number(x) <= 255); }
function isIpv6(s) { const t = String(s || ''); return /^[0-9a-f:]+$/i.test(t) && t.includes(':') && t.split('::').length <= 2; }
// An address on a private, local or reserved network: never looked up, never "the delivering server".
function reservedIp(ip) {
    if (isIpv4(ip)) {
        const [a, b] = ip.split('.').map(Number);
        return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
    }
    if (isIpv6(ip)) return /^(::1?$|fe[89ab]|f[cd]|ff)/i.test(ip);
    return true;
}
// The IPv6 address written out in full (8 groups of 4 hex digits), for Spamhaus's nibble lookup.
function expandIpv6(ip) {
    const [head, tail] = String(ip).toLowerCase().split('::');
    const h = head ? head.split(':') : [], t = tail !== undefined && tail ? tail.split(':') : [];
    const fill = tail !== undefined ? Array(8 - h.length - t.length).fill('0') : [];
    const all = [...h, ...fill, ...t];
    return all.length === 8 ? all.map(g => g.padStart(4, '0')).join('') : null;
}
// The name an IP address is looked up under in a DNS blocklist: 1.2.3.4 → 4.3.2.1; IPv6 by nibbles.
function reversedIp(ip) {
    if (isIpv4(ip)) return ip.split('.').reverse().join('.');
    const x = isIpv6(ip) ? expandIpv6(ip) : null;
    return x ? x.split('').reverse().join('.') : null;
}

// The delivering server, from Gmail's own first Received line: "from HELO (RDNS. [IP]) by mx.google.com with …".
// null when Gmail wrote none (mail between two accounts of one Google Workspace, or an inserted message).
function deliveringServer(headers, receiverHost = 'mx.google.com') {
    const by = new RegExp(`\\bby ${receiverHost.replace(/\./g, '\\.')}\\b`, 'i');
    // (0.6.180) Only Gmail's own: the first such line, with nothing but Gmail's own lines above it. When Gmail wrote none, one
    // further down is the sender's to write.
    let line = null;
    for (const [h, v] of headers) {
        if (h !== 'received') continue;
        if (by.test(v) && /^\s*from\s/i.test(v)) { line = v; break; }
        if (!/\bby\s+(?:[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}|[a-z0-9.-]+\.google\.com)\b/i.test(v)) break;
    }
    if (!line) return null;
    const m = /^\s*from\s+(\S+)\s*\(([^)]*)\)/i.exec(line);
    if (!m) return null;
    const inner = m[2];
    const ipm = /\[(?:IPv6:)?([0-9a-f.:]+)\]/i.exec(inner);
    const ip = ipm ? ipm[1].toLowerCase() : '';
    if (!ip || reservedIp(ip)) return null;
    const rdns = (/^([a-z0-9.-]+\.[a-z]{2,})\.?\s*\[/i.exec(inner.trim()) || [])[1] || '';
    const helo = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(m[1]) ? m[1] : '';
    return { ip, name: (rdns || helo).toLowerCase().replace(/\.$/, ''), rdns: !!rdns, helo: helo.toLowerCase() };
}

// The DKIM-Signature headers: [{ d, h: [lowercase names], l: number | null, t: seconds | null, b: the signature's start }].
function dkimSignatures(headers) {
    return headers.filter(([h]) => h === 'dkim-signature').map(([, v]) => {
        const tags = {};
        for (const part of v.split(';')) { const i = part.indexOf('='); if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).replace(/\s+/g, ''); }
        const num = (x) => (/^\d+$/.test(String(x || '')) ? Number(x) : null);
        return { d: String(tags.d || '').toLowerCase(), h: String(tags.h || '').toLowerCase().split(':').filter(Boolean), l: num(tags.l), t: num(tags.t),
            c: String(tags.c || 'simple/simple').toLowerCase(), b: String(tags.b || ''), whole: v.replace(/\s+/g, '') };
    }).filter(s => s.d);
}

// The body as DKIM measures it (RFC 6376 3.4.3 and 3.4.4), in bytes. simple: trailing empty lines removed; relaxed: also
// spaces at line ends removed and runs of spaces made one. null when the body read is cut (MAX_RAW): it can't be measured.
function canonicalBody(raw, mode) {
    const text = String(raw || '');
    const sep = /\r?\n\r?\n/.exec(text);
    if (!sep) return '';
    let lines = text.slice(sep.index + sep[0].length).replace(/\r\n/g, '\n').split('\n');
    // (0.6.180) Spaces at a line's end taken off in a loop: /[ \t]+$/ took 7 s on a line of 100,000 spaces.
    if (mode === 'relaxed') lines = lines.map(l => { let e = l.length; while (e > 0 && (l.charCodeAt(e - 1) === 32 || l.charCodeAt(e - 1) === 9)) e--; return l.slice(0, e).replace(/[ \t]+/g, ' '); });
    while (lines.length && lines[lines.length - 1] === '') lines.pop();
    if (!lines.length) return mode === 'relaxed' ? '' : '\r\n';
    return lines.join('\r\n') + '\r\n';
}

const sameOrg = (E, a, b) => { const x = String(a || '').toLowerCase(), y = String(b || '').toLowerCase(); return !!x && !!y && (x === y || (E.registrableDomain(x) || x) === (E.registrableDomain(y) || y)); };

// Everything about the route, from the facts mime.readMessage gives (rawForHeaders, rawHead, auth, to, senderAddress).
// ctx: { mailbox, orgDomains, maxRaw (the most mime.js reads: a longer email's body can't be measured) }.
function readRoute(facts, ctx = {}) {
    const E = spruce.load();
    const headers = E.parseRawHeaders(facts.rawForHeaders || facts.rawHead || '');
    const receiver = (E.gmailReceiver && E.gmailReceiver.host) || 'mx.google.com';
    const server = deliveringServer(headers, receiver);
    const auth = facts.auth || {};
    const senderDomain = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
    const fromDomain = auth.headerFrom || senderDomain;
    // (Gmail's own DMARC result: mime.js sets auth.dmarc to 'none' when the signature leaves out what the reader sees, and
    // keeps Gmail's in gmailDmarc.)
    const dmarcPass = (auth.gmailDmarc || auth.dmarc) === 'pass';
    const signs = [];
    const out = { server, signs, tamper: false };
    if (!senderDomain) return out;
    const own = ctx.orgDomains || [];
    const inOrg = (d) => own.some(o => E.isOwnDomain(String(d || '').toLowerCase(), o));
    // The organization's own mail (DMARC passing for its domain) isn't judged by its route here (the measured signs below).
    // (0.6.218) Its signature is still checked for what it leaves out (dkim-copied, dkim-appended, dkim-unsigned-header): a
    // genuine staff email re-sent from outside with text added past its signed length, or a new subject or Reply-To, passed
    // as staff mail before (the AI skipped, the staff brakes on), since this returned before those checks.
    const ownMail = inOrg(senderDomain) && dmarcPass && !auth.tamper;
    const spfAligned = auth.spf === 'pass' && sameOrg(E, auth.spfDomain, fromDomain);
    const sigs = dkimSignatures(headers);
    // The signatures Gmail verified: by their start (header.b), else every one whose domain passed.
    const arLine = headers.find(([h, v]) => h === 'authentication-results' && v.split(';')[0].trim().toLowerCase() === receiver);
    const parts = arLine ? (E.authResultsParts(arLine[1]).parts || []) : [];
    const passed = parts.filter(p => p.method === 'dkim' && p.result === 'pass');
    // (0.6.180) Gmail names a passing signature by its start (header.b) and its domain: both must match, and a signature whose
    // start another one shares isn't taken as the one that passed (a copy of a genuine signature without its length limit,
    // signing the subject, matched Gmail's pass and hid what the genuine one leaves out: dkimCopies below).
    const signerOf = (p) => String(p.props['header.i'] || p.props['header.d'] || '').replace(/^.*@/, '');
    // (0.6.213) Only a copy that differs counts: one signature header repeated exactly, every tag the same (spacing aside),
    // is a relay's doing (Microsoft 365 adds it again when mail passes through it twice) and vouches for nothing more than one.
    const shared = (s) => sigs.filter(x => x !== s && x.whole !== s.whole && s.b.length >= 8 && x.b.length >= 8 && (x.b.startsWith(s.b.slice(0, 8)) || s.b.startsWith(x.b.slice(0, 8)))).length > 0;
    const verifiedSig = (s) => !shared(s) && passed.some(p => (p.props['header.b'] ? s.b.startsWith(p.props['header.b']) && (!signerOf(p) || sameOrg(E, signerOf(p), s.d)) : sameOrg(E, signerOf(p), s.d)));
    const dkimCopies = sigs.some(shared);
    const goodSigs = sigs.filter(verifiedSig);
    const aligned = goodSigs.filter(s => sameOrg(E, s.d, fromDomain));
    const signer = (aligned[0] || goodSigs[0] || {}).d || '';
    const serverOrg = server && server.name ? (E.registrableDomain(server.name) || server.name) : '';
    const serverIsSenders = !!serverOrg && [senderDomain, fromDomain, auth.spf === 'pass' ? auth.spfDomain : '', ...goodSigs.map(s => s.d)].some(d => d && sameOrg(E, d, serverOrg));
    if (server) out.server = Object.assign({}, server, { org: serverOrg, senders: serverIsSenders });

    // The delivering server isn't the sender's, and the sender's domain doesn't list it.
    if (!ownMail && server && auth.spf !== 'pass' && !serverIsSenders) {
        signs.push({ weight: 0, kind: 'route-unrelated-server', text: `Gmail received it from ${server.name || 'a server with no name'} (${server.ip}), which isn't ${senderDomain}'s own server, and ${senderDomain}'s list of its mail servers (SPF) doesn't include it. Not counted yet: being measured.` });
    }
    // A signed email addressed to someone else, brought here by a server that isn't the signer's.
    if (!ownMail && dmarcPass && aligned.length && !spfAligned && aligned.some(s => s.h.includes('to'))) {
        const toList = (facts.to || []).map(a => String(a).toLowerCase());
        const mailbox = String(ctx.mailbox || '').toLowerCase();
        const forUs = (mailbox && toList.includes(mailbox)) || toList.some(a => inOrg(a.split('@')[1]));
        const listed = headers.some(([h]) => h === 'list-id' || h === 'list-unsubscribe');
        if (!forUs && !listed && toList.length && !(serverOrg && sameOrg(E, serverOrg, signer))) {
            signs.push({ weight: 0, kind: 'route-resent-copy', text: `It is signed by ${signer} for ${toList.length === 1 ? 'another address' : `${toList.length} other addresses`}, not this mailbox or your organization, and was delivered by ${server ? (server.name || server.ip) : 'a server'} that isn't ${signer}'s: the way a genuine signed email is re-sent to other people (it still passes the sender check), though an email forwarded to this mailbox from another one looks the same. Not counted yet: being measured.` });
        }
    }
    // A signature made days before the email reached Gmail.
    const gmailAt = (() => { const v = headers.filter(([h]) => h === 'received').map(([, x]) => x).find(x => new RegExp(`\\bby ${receiver.replace(/\./g, '\\.')}\\b`, 'i').test(x)); const d = v ? Date.parse(v.split(';').pop().trim()) : NaN; return Number.isFinite(d) ? d : null; })();
    const ages = aligned.filter(s => s.t).map(s => (gmailAt ? gmailAt / 1000 : 0) - s.t);
    if (!ownMail && gmailAt && ages.length && Math.min(...ages) > 3 * 86400) {
        const days = Math.floor(Math.min(...ages) / 86400);
        signs.push({ weight: 0, kind: 'route-old-signature', text: `${signer}'s signature was made ${days} days before the email reached Gmail: genuine mail is signed as it is sent. Not counted yet: being measured.` });
    }

    // (0.6.180) Two signatures with one start: one is a copy of the other, which no sender writes (a genuine signature replayed
    // with changes Gmail failed, while its pass still read as theirs).
    // (0.6.213) Not when another signature of the sender's, no copy of any, passed on its own: the sender is confirmed by it
    // (never by SPF alone, which a shared sending service can pass for many senders).
    if (dmarcPass && dkimCopies && !aligned.length) {
        out.tamper = true;
        signs.push({ weight: 3, kind: 'dkim-copied', text: 'It carries two copies of one sender signature (DKIM), one changed: a genuine email\'s signature reused, the way a forged copy keeps passing the sender check. The sender isn\'t counted as confirmed.' });
    }
    // What the signature leaves out, when the sender check rests on it alone.
    if (dmarcPass && aligned.length && !spfAligned) {
        // The best signature (any aligned one without the weakness clears it).
        const appended = aligned.every(s => {
            if (s.l === null) return false;
            // (0.6.214) Mail at the 2 MB cap was assumed tampered without being measured, which marked genuine large
            // newsletters from length-limited signers. The part we hold past l= is measured like any other email's;
            // when the signed part runs past what we hold, nothing after it is visible, so no claim is made.
            const raw = String(facts.rawForHeaders || '');
            const body = canonicalBody(raw, s.c.split('/')[1] === 'relaxed' ? 'relaxed' : 'simple');
            const bytes = Buffer.from(body, 'utf8');
            // (0.6.180) Text, or markup that shows or links something (a picture, a link, a form): an appended linked picture is
            // only tags, and kept the sender confirmed.
            const after = bytes.subarray(s.l).toString('utf8');
            return bytes.length > s.l + 2 && (/\S/.test(after.replace(/<[^>]*>/g, ' ').replace(/&nbsp;|=\r?\n|=20/gi, ' '))
                || /<\s*(?:img|a|form|input|button|iframe|object|embed|svg|image|video|area|base|meta|link|style)\b|\b(?:href|src|srcset|action|formaction|background)\s*(?:=|3D)/i.test(after));
        });
        if (appended) {
            out.tamper = true;
            signs.push({ weight: 3, kind: 'dkim-appended', text: `${signer}'s signature covers only the first part of this email's text (a length limit in the signature), and more text follows it: anyone along the way could have added that part, and it would still pass the sender check. The sender isn't counted as confirmed.` });
        }
        const present = (n) => headers.some(([h]) => h === n);
        // (0.6.147) A Reply-To at the sender's own organization (its From or signer's domain) sends replies back to the
        // sender whoever wrote it, so leaving it unsigned changes nothing: only one elsewhere counts.
        const replyDomains = headers.filter(([h]) => h === 'reply-to').flatMap(([, v]) => (String(v).match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/gi) || []).map(a => a.split('@')[1].toLowerCase()));
        const replyElsewhere = replyDomains.length === 0 || replyDomains.some(d => !sameOrg(E, d, fromDomain) && !aligned.some(s => sameOrg(E, d, s.d)));
        let unsigned = ['subject', 'reply-to'].filter(n => present(n) && aligned.every(s => !s.h.includes(n)) && (n !== 'reply-to' || replyElsewhere));
        // (0.6.223) A Reply-To in the sender's own block of headers: one Reply-To only, below the sender's signature header (the
        // headers its server wrote; ones added along the way land above it). Microsoft 365's signature leaves Reply-To out, so
        // genuine senders with a help desk or CRM Reply-To lost "confirmed". It counts as the sender's, except: a sender on
        // the Trusted senders list (mime.js/pipeline.js mark auth.replyToTrusted: a replayed email would skip every check) and
        // the organization's own domains (inside status; a replayed staff email, 0.6.218).
        // (Only when the Reply-To is all the signature leaves out: an unsigned Subject too keeps the sender unconfirmed.)
        if (unsigned.includes('reply-to') && !unsigned.includes('subject')) {
            const rIdx = headers.reduce((a, [h], i) => (h === 'reply-to' ? a.concat(i) : a), []);
            const sigIdx = headers.findIndex(([h, v]) => h === 'dkim-signature' && aligned.some(s => s.whole === v.replace(/\s+/g, '')));
            const inBlock = rIdx.length === 1 && sigIdx >= 0 && rIdx[0] > sigIdx;
            if (inBlock && !auth.replyToTrusted && !inOrg(senderDomain) && !inOrg(fromDomain)) {
                unsigned = unsigned.filter(n => n !== 'reply-to');
                out.replyToInBlock = true;
                signs.push({ weight: 0, kind: 'dkim-reply-to-sender-block', text: `Its Reply-To address (at another organization) isn't covered by ${signer}'s signature, but it sits among the headers ${signer}'s own server wrote, below its signature: counted as the sender's (Microsoft 365's signature leaves Reply-To out). Not for a sender on Trusted senders or your own domains.` });
            }
        }
        if (unsigned.length) {
            out.tamper = true;
            const what = unsigned.map(n => (n === 'subject' ? 'subject' : 'Reply-To address')).join(' and ');
            signs.push({ weight: 0, kind: 'dkim-unsigned-header', text: `Its ${what} ${unsigned.length > 1 ? 'aren\'t' : 'isn\'t'} covered by ${signer}'s signature, and nothing else confirms the sender: anyone along the way could have written ${unsigned.length > 1 ? 'them' : 'it'}. The sender isn't counted as confirmed.` });
        }
    }
    return out;
}

// The lookups for the delivering server (intel: src/intel; each one optional): Spamhaus's IP lists (ZEN) and domain list
// (DBL, its name's domain), the phishing lists (its name), ThreatFox's and Lumu's IP addresses. Signs at weight 0.
const ZEN = {
    '127.0.0.2': 'Spamhaus SBL (spam sources)', '127.0.0.3': 'Spamhaus CSS (low-reputation senders)', '127.0.0.4': 'Spamhaus XBL (hijacked or infected computers)',
    '127.0.0.5': 'Spamhaus XBL (hijacked or infected computers)', '127.0.0.6': 'Spamhaus XBL (hijacked or infected computers)', '127.0.0.7': 'Spamhaus XBL (hijacked or infected computers)',
    '127.0.0.9': 'Spamhaus DROP (networks run by criminals)', '127.0.0.10': 'Spamhaus PBL (addresses that should never send mail directly)', '127.0.0.11': 'Spamhaus PBL (addresses that should never send mail directly)'
};
async function routeLookups(intel, server) {
    if (!intel || !server || !server.ip) return { signs: [], found: [] };
    const E = spruce.load();
    const found = [];
    const bigBrand = server.name && E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(server.org || '');
    const jobs = [];
    if (intel.spamhaus && intel.spamhaus.checkIp) jobs.push(intel.spamhaus.checkIp(server.ip).then(r => { for (const c of (r && r.codes) || []) if (ZEN[c]) found.push(ZEN[c]); }).catch(() => {}));
    if (server.name && server.org && !bigBrand) {
        if (intel.spamhaus && intel.spamhaus.checkDomains) jobs.push(intel.spamhaus.checkDomains([server.org]).then(m => { const r = m.get(server.org); if (r && r.dbl) found.push(`Spamhaus DBL (${r.dbl.list})`); }).catch(() => {}));
        if (intel.feeds && intel.feeds.domainHit) jobs.push(intel.feeds.domainHit(server.name).then(n => { if (n) found.push(n); }).catch(() => {}));
    }
    // (0.6.224) Every list the address is on (ipLists), so the SSL Blacklist's is seen even when another list has it too.
    if (intel.feeds && (intel.feeds.ipLists || intel.feeds.ipHit)) jobs.push((intel.feeds.ipLists ? intel.feeds.ipLists(server.ip) : intel.feeds.ipHit(server.ip).then(n => (n ? [n] : [])))
        .then(ns => { for (const n of ns || []) if (n) found.push(n); }).catch(() => {}));
    await Promise.all(jobs);
    const lists = [...new Set(found)];
    const { isSslbl } = require('../intel/sslbl');
    const c2 = lists.filter(isSslbl), others = lists.filter(n => !isSslbl(n));
    const signs = [];
    // (0.6.224) A botnet control server (abuse.ch's SSL Blacklist: seen with a certificate botnets use) delivering mail:
    // counted, 5, as the maintainer asked ("block it"). The other lists stay measured.
    if (c2.length) signs.push({ weight: 5, kind: 'route-server-c2', text: `The server that delivered it to Gmail (${server.name || 'no name'}, ${server.ip}) is a botnet control server on ${c2.join(', ')}: it has used a certificate known to be malware's.` });
    if (others.length) signs.push({ weight: 0, kind: 'route-server-listed', text: `The server that delivered it to Gmail (${server.name || 'no name'}, ${server.ip}) is on ${others.join(', ')}. Not counted yet: being measured.` });
    return { signs, found: lists };
}

module.exports = { readRoute, routeLookups, deliveringServer, dkimSignatures, canonicalBody, reversedIp, reservedIp, isIpv4, isIpv6, ZEN };
