'use strict';
// A raw email (RFC 822, as the Gmail API returns it with format=raw) → the facts the checks and the
// model use: sender, subject, the receiving server's verification results (with a DMARC result worked out
// when Gmail wrote none for the organization's own domains: deriveDmarc, 0.6.3), links, the text a person
// sees, how the email hides text, the people in its address lines, and the attachments (their names and
// types, and the files themselves in memory for the attachment checks, 0.5.34).
const { simpleParser } = require('mailparser');
const { readHtml, headTail, middleOf } = require('./html');

const MAX_RAW = 2 * 1024 * 1024;   // headerAnomalies reads at most this much of the message (the parser reads it all)

// The receiving server's own verdict (Gmail writes "Authentication-Results: mx.google.com; …" on
// arrival). Results written by anyone else (the sender can add their own) are ignored. Returns { dmarc, spf,
// dkim, arc, headerFrom, dkimDomains, spfDomain } from the first such line, or null.
function receiverAuth(rawHead, receiverHost = 'mx.google.com') {
    const lines = String(rawHead || '').replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ').split('\n');
    for (const line of lines) {
        const m = /^authentication-results:\s*(.*)$/i.exec(line);
        if (!m) continue;
        const v = m[1];
        if (v.split(';')[0].trim().toLowerCase() !== receiverHost) continue;
        // (0.6.101) Read by structure (shared.js authResultsParts): each result is the method=result that starts a
        // ";" part, after comments and quoted strings are taken out. Before, the first "dmarc=" anywhere in the line
        // was taken, and the line echoes the envelope sender the sender chose: "smtp.mailfrom=x-dmarc=pass@…" read as
        // Gmail's DMARC pass, so a forged colleague's address counted as inside and a forged trusted sender as trusted.
        const ar = require('./spruce').load().authResultsParts(v);
        const first = (method) => ar.parts.find(x => x.method === method);
        const get = (k) => { const r = first(k); return r ? r.result : null; };
        const dm = first('dmarc'), sp = first('spf');
        const domainOf = (x) => { const d = /([A-Za-z0-9.-]+\.[A-Za-z]{2,})$/.exec(String(x || '').replace(/^.*@/, '')); return d ? d[1].toLowerCase() : null; };
        // Every domain whose DKIM signature the receiver verified (header.i=@mail.beehiiv.com or header.d=…):
        // a third party among them is the service that sent the email (0.5.19).
        const dkimDomains = [...new Set(ar.parts.filter(x => x.method === 'dkim' && x.result === 'pass').map(x => domainOf(x.props['header.i'] || x.props['header.d'])).filter(Boolean))];
        const hf = dm && dm.props['header.from'];
        // (0.6.273) The From domain's own published policy, as Gmail reports it ("dmarc=fail (p=NONE …)"): '' when not said.
        const dmarcPolicy = dm ? String((/\bp=([a-z]+)/i.exec(String(dm.comment || '')) || [])[1] || '').toLowerCase() : '';
        return { dmarc: get('dmarc'), spf: get('spf'), dkim: get('dkim'), arc: get('arc'), headerFrom: hf ? String(hf).toLowerCase() : null, dkimDomains,
            spfDomain: sp ? domainOf(sp.props['smtp.mailfrom']) : null, dmarcPolicy };
    }
    return null;
}

// (0.6.3) Gmail sometimes writes no DMARC result at all (seen on mail between two accounts of the same Google
// Workspace: "dkim=pass header.i=@…; spf=pass smtp.mailfrom=…", no "dmarc="). DMARC passes when SPF or DKIM passed
// for the From address's own domain (the same registrable domain: "aligned", RFC 7489); so, with no result written,
// it is worked out from the results Gmail did verify, and marked as worked out (derived). A result Gmail wrote is
// never changed: "dmarc=fail" stays a failure. Only for the organization's own domains (ownDomains): the only mail
// seen without one, and the only mail the result makes "inside"; other senders keep what Gmail wrote.
// (0.6.174) One "@" in an address: the domain is what follows the last one (as mail is delivered), and any "@" in a quoted
// local part ("x@maple-schools.example@y"@evil.example) is written %40. Every check reads the domain as split('@')[1], which
// took maple-schools.example from that address: the sender passed for one of your own.
function oneAt(address) {
    const a = String(address || '').toLowerCase(), i = a.lastIndexOf('@');
    return i > 0 && a.indexOf('@') !== i ? `${a.slice(0, i).replace(/@/g, '%40')}${a.slice(i)}` : a;
}
function deriveDmarc(auth, senderAddress, ownDomains = []) {
    if (!auth || auth.dmarc) return auth;
    const domain = String(senderAddress || '').toLowerCase().split('@')[1] || '';
    if (!domain || !(ownDomains || []).some(d => { d = String(d).toLowerCase(); return domain === d || domain.endsWith('.' + d); })) return auth;
    const E = require('./spruce').load();
    const org = (d) => E.registrableDomain(d) || d;
    const aligned = (d) => !!d && org(d) === org(domain);
    const by = (auth.dkim === 'pass' && (auth.dkimDomains || []).some(aligned)) ? 'DKIM' : auth.spf === 'pass' && aligned(auth.spfDomain) ? 'SPF' : '';
    return by ? Object.assign({}, auth, { dmarc: 'pass', headerFrom: domain, derived: by }) : auth;
}

function textToHtmlish(text) {
    // Plain-text emails: the text is what a person sees (cut as html.js cuts it); links are the web addresses
    // in it (at most 300).
    const found = [...String(text || '').matchAll(/\bhttps?:\/\/[^\s<>"')\]]+/gi)];
    return { visibleText: headTail(text), ...(middleOf(text) ? { middleText: middleOf(text) } : {}), hiddenText: '', quotedText: '', preheader: '', layout: [], pictures: 0, ...(found.length > 300 ? { linksTruncated: true } : {}),
             // (0.6.108) Each link read to 8,192 characters, as html.js reads an href: uncapped, one link of megabytes held
             // the link decoders for minutes.
             links: found.slice(0, 300).map(m => ({ text: m[0].slice(0, 2000), href: m[0].slice(0, 8192), hidden: false, afterGap: false })) };
}

// (0.6.200) Forwarded inside your organization: Gmail failed DMARC on this copy, but the email had passed when it first reached
// one of your mailboxes, and that mailbox's automatic forwarding (or a routing or compliance rule sending a copy) re-sent it,
// changed (a compliance rule's "[EXTERNAL] " before the subject breaks the sender's signature) and from Google's own servers
// (SPF fails). Gmail keeps the earlier result, sealed by Google (ARC: RFC 8617), and wrote arc=pass on this copy. Counted as
// confirmed only when all of these hold:
//   - Gmail's own result on this copy (receiverAuth) says dmarc not pass and arc=pass (the seals verified);
//   - the last forwarding was by one of your own domains: the topmost X-Forwarded-Encrypted, which Google adds when an account
//     forwards (everything above the last forward is written by Google; an earlier sender's copies of it are below);
//   - walking down from the instance just before this delivery, the first sealed instance is Google's own (d=google.com,
//     results by mx.google.com, exactly one seal and one result for it) and says dmarc=pass for the same From domain. A
//     Google-sealed failure, or another sealer, first: not confirmed (an outsider's forward that changed the email failed
//     DMARC when it first reached you, and that result is the one read).
// Returns auth with the earlier hop's results (dmarc, spf, dkim and their domains) and arcForward: { i, by, gmail: what Gmail
// wrote on this copy }; or auth unchanged.
function arcForwarded(auth, rawHead, senderAddress, ownDomains = []) {
    if (!auth || auth.dmarc === 'pass' || auth.arc !== 'pass' || !(ownDomains || []).length) return auth;
    const fromDomain = String(auth.headerFrom || String(senderAddress || '').split('@')[1] || '').toLowerCase();
    if (!fromDomain) return auth;
    const own = (d) => (ownDomains || []).some(o => { o = String(o).toLowerCase(); return d === o || d.endsWith('.' + o); });
    const lines = String(rawHead || '').replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ').split('\n');
    const fwd = lines.map(l => /^x-forwarded-encrypted:\s*(.*)$/i.exec(l)).find(Boolean);
    let by = fwd ? (/@([a-z0-9.-]+\.[a-z]{2,})\s*$/i.exec(fwd[1]) || [])[1] : null;
    if (by && !own(by.toLowerCase())) by = null;
    // (0.6.274) Or a mailing list that re-sends the email (Google Groups: List-Id and Sender name the list). Re-sent, the email
    // fails DMARC; the walk below still accepts only Google's own sealed result from before, saying DMARC passed for the same
    // From domain, so a list run elsewhere, or one whose earlier result failed, changes nothing.
    let list = false;
    if (!by) {
        const listId = lines.map(l => /^list-id:\s*(.*)$/i.exec(l)).find(Boolean);
        const sender = lines.map(l => /^sender:\s*(.*)$/i.exec(l)).find(Boolean);
        const sd = sender ? (/@([a-z0-9.-]+\.[a-z]{2,})\s*>?\s*$/i.exec(sender[1]) || [])[1] : null;
        if (listId && /<[^<>\s]+\.[a-z]{2,}>/i.test(listId[1]) && sd) { by = sd; list = true; }
    }
    if (!by) return auth;
    const E = require('./spruce').load();
    const tags = (v) => { const t = {}; for (const part of String(v).split(';')) { const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part); if (m && !(m[1].toLowerCase() in t)) t[m[1].toLowerCase()] = m[2]; } return t; };
    const seals = lines.map(l => /^arc-seal:\s*(.*)$/i.exec(l)).filter(Boolean).map(m => tags(m[1]));
    const results = lines.map(l => /^arc-authentication-results:\s*(.*)$/i.exec(l)).filter(Boolean).map(m => {
        const i = /^\s*i\s*=\s*(\d+)\s*;/i.exec(m[1]);
        return i ? { i: Number(i[1]), rest: m[1].slice(i[0].length) } : null;
    }).filter(Boolean);
    const top = Math.max(0, ...seals.map(t => Number(t.i) || 0));
    const domainOf = (x) => { const d = /([A-Za-z0-9.-]+\.[A-Za-z]{2,})$/.exec(String(x || '').replace(/^.*@/, '')); return d ? d[1].toLowerCase() : null; };
    for (let i = top - 1; i >= 1; i--) {
        const sealI = seals.filter(t => Number(t.i) === i), resI = results.filter(r => r.i === i);
        if (!sealI.length && !resI.length) continue;
        if (sealI.length !== 1 || resI.length !== 1 || String(sealI[0].d || '').toLowerCase() !== 'google.com') return auth;
        let ar; try { ar = E.authResultsParts(resI[0].rest); } catch (e) { return auth; }
        if (!ar || ar.broken || ar.id !== 'mx.google.com') return auth;
        const first = (k) => ar.parts.find(x => x.method === k);
        const dm = first('dmarc');
        if (!dm || dm.result !== 'pass' || String(dm.props['header.from'] || '').toLowerCase() !== fromDomain) return auth;
        const sp = first('spf');
        return Object.assign({}, auth, {
            dmarc: 'pass', spf: sp ? sp.result : null, dkim: first('dkim') ? first('dkim').result : null, headerFrom: fromDomain,
            dkimDomains: [...new Set(ar.parts.filter(x => x.method === 'dkim' && x.result === 'pass').map(x => domainOf(x.props['header.i'] || x.props['header.d'])).filter(Boolean))],
            spfDomain: sp ? domainOf(sp.props['smtp.mailfrom']) : null,
            arcForward: { i, by: by.toLowerCase(), ...(list ? { list: true } : {}), gmail: { dmarc: auth.dmarc, spf: auth.spf, dkim: auth.dkim } }
        });
    }
    return auth;
}

// (0.6.145) A DMARC pass that rests on a DKIM signature leaving out what the reader sees (text added after the signed length,
// a Subject or Reply-To it doesn't cover: route.js) doesn't confirm the sender: auth.dmarc becomes 'none' (neither passed nor
// failed, as for a "none" policy), Gmail's own result stays in gmailDmarc, and tamper names what was left out.
function routeChecked(auth, facts, ownDomains) {
    if (!auth || auth.dmarc !== 'pass') return auth;
    try {
        const r = require('./route').readRoute(Object.assign({ auth }, facts), { orgDomains: ownDomains, maxRaw: MAX_RAW });
        // (0.6.223) A Reply-To left out of the signature but in the sender's own headers: still confirmed, marked so that a
        // sender on Trusted senders is not (pipeline.js withTrustedReplyTo).
        if (!r.tamper) return r.replyToInBlock ? Object.assign({}, auth, { replyToUnsigned: true }) : auth;
        return Object.assign({}, auth, { dmarc: 'none', gmailDmarc: 'pass', tamper: r.signs.filter(x => /^dkim-/.test(x.kind)).map(x => x.kind) });
    } catch (e) { return auth; }
}

// raw: Buffer or string. Returns the facts, or throws for a message that can't be parsed at all.
// ownDomains (0.6.3): the organization's own domains, for deriveDmarc.
async function readMessage(raw, { ownDomains = [] } = {}) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw || ''), 'utf8');
    const text = buf.subarray(0, MAX_RAW).toString('utf8');
    const headEnd = text.search(/\r?\n\r?\n/);
    const rawHead = headEnd >= 0 ? text.slice(0, headEnd) : text;
    const mail = await simpleParser(buf, { skipImageLinks: true, skipTextToHtml: true, skipTextLinks: true, maxHtmlLengthToParse: 2 * 1024 * 1024 });
    const from = (mail.from && mail.from.value && mail.from.value[0]) || {};
    // (0.6.103) Quote markup sets text apart only in a reply (html.js readHtml).
    const read = mail.html ? readHtml(mail.html, { reply: !!(mail.inReplyTo || (mail.references && [].concat(mail.references).length)) }) : textToHtmlish(mail.text);
    // Plain-text part as well: some phishing puts different text there than in the HTML.
    if (mail.html && mail.text && !read.visibleText.trim()) { read.visibleText = headTail(mail.text); read.middleText = middleOf(mail.text) || undefined; }
    const to = [].concat(mail.to || []).flatMap(t => (t && t.value) || []).map(v => oneAt(v.address)).filter(Boolean);
    // The people the email names in its headers (display names and addresses), for the retraining
    // export's removal of names (src/training.js); never stored.
    const named = (field) => [].concat(field || []).flatMap(t => (t && t.value) || []).map(v => ({ name: String(v.name || ''), address: oneAt(v.address) })).filter(p => p.name || p.address);
    const people = { to: named(mail.to), cc: named(mail.cc), replyTo: named(mail.replyTo) };
    return {
        rawForHeaders: text,                                   // for headerAnomalies (headers + the start of the body)
        rawHead,
        messageIdHeader: mail.messageId || '',
        date: mail.date ? mail.date.getTime() : null,
        // (0.6.103) The subject and the sender's name read to 1,000 and 300 characters: the checks' patterns over a
        // name of tens of thousands of characters took seconds each and held up the service.
        subject: String(mail.subject || '').slice(0, 1000),
        senderName: String(from.name || '').slice(0, 300),
        senderAddress: oneAt(from.address),
        replyTo: ((mail.replyTo && mail.replyTo.value) || []).map(v => oneAt(v.address)).filter(Boolean),
        // The email(s) this one answers, by Message-ID (0.5.33: a fake reply chain names none).
        inReplyTo: mail.inReplyTo ? String(mail.inReplyTo).slice(0, 1000) : '',
        references: [].concat(mail.references || []).map(String).slice(0, 50),
        to,
        people,
        auth: routeChecked(deriveDmarc(arcForwarded(receiverAuth(rawHead), rawHead, oneAt(from.address), ownDomains), oneAt(from.address), ownDomains), { rawForHeaders: text, rawHead, senderAddress: oneAt(from.address), to }, ownDomains),
        visibleText: read.visibleText,
        hiddenText: read.hiddenText,
        middleText: read.middleText || '',   // (0.6.220) a long email's cut middle, for the keyword rules only (html.js middleOf)
        quotedText: read.quotedText,
        layout: read.layout,
        pictures: read.pictures,
        links: read.links,
        deepMarkup: !!read.deepMarkup,
        linksTruncated: !!read.linksTruncated,   // (0.6.108) some links weren't kept (html.js LINK_ROOM)
        // (Not the AMP version of the body, text/x-amp-html, that Google's share and comment notifications carry
        // beside the HTML one: it is the email itself, not a file, 0.5.22.)
        attachments: (mail.attachments || []).filter(a => !(String(a.contentType || '').toLowerCase() === 'text/x-amp-html' && !a.filename))
            .map(a => ({ name: String(a.filename || ''), type: String(a.contentType || ''), size: a.size || 0 })),
        // The files themselves, for the attachment checks (0.5.34): in memory only, never stored. Pictures
        // inside the email (inline) too: a QR code is often one of those.
        attachmentFiles: (mail.attachments || []).filter(a => !(String(a.contentType || '').toLowerCase() === 'text/x-amp-html' && !a.filename))
            .map(a => ({ name: String(a.filename || ''), type: String(a.contentType || ''), size: a.size || 0, content: a.content, inline: !!a.related || a.contentDisposition === 'inline' }))
    };
}

module.exports = { arcForwarded, oneAt, readMessage, receiverAuth, deriveDmarc, routeChecked, MAX_RAW };
