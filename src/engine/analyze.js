'use strict';
// One email → the extension's verdict (the same signals and weights: caution at 3, flagged at 5) and
// the AI model's opinion. Nothing is stored here.
//
// Offline, as in the extension: its decoders unwrap gateway and tracker links, and
// detectLinkProblem/linkProblemSeverity find look-alike domains, mismatched link text, raw IP
// addresses and the like. With ctx.intel (src/intel; network.js applies it): Cloudflare Security DNS,
// Google Safe Browsing, the phishing lists, Spamhaus, registry dates and (0.5.64) whose a sender's domain
// is. Short links are NOT looked up (no unshorten.me or similar service): a short link is judged by its own
// host and what decodes offline.
// Also here: the links and QR codes in attachments (attachments.js), platform notifications and outside shares
// (notifications.js), fake reply chains (replychain.js), a colleague's name on an outside address
// (colleagueWithTitle, colleagueInContext), the look-alike watch's domains and mail dressed up as from inside.
const spruce = require('./spruce');
const StaffNames = require('../staff-names');
const { detectLanguage } = require('./language');
const N = require('./notifications');
const { fakeReplySigns } = require('./replychain');
const { readAttachments } = require('./attachments');
const { networkChecks } = require('./network');
const { sendingService, mismatchHost } = require('./mailers');
const KT = require('./keyword-text');
const Route = require('./route');
const HeaderIntel = require('./header-intel');

// (0.6.108) As many as the HTML reader keeps (500 seen, 300 hidden or quoted), the ones a reader sees first: before, the
// first 300 in the email's order were judged, so hidden padding put the real link past the checks.
const MAX_LINKS = 800;

function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } }
function dotless(u) {
    try { const x = new URL(u); if (!x.hostname.endsWith('.')) return u; x.hostname = x.hostname.replace(/\.+$/, ''); return x.href; } catch (e) { return u; }
}
function linkDomain(E, u) { const h = hostOf(String(u || '')); return h ? (E.registrableDomain(h) || h) : ''; }

// Each link (at most MAX_LINKS) as the extension judges it offline: code-running schemes (javascript:, data:…)
// are dangerous at once; web links are unwrapped (gateways, trackers) and checked for a problem, and a page on a
// cloud-storage site is a caution. Other schemes (mailto:, tel:) are skipped. network.js may flag them further.
// (0.6.181) A one-way key for a link's page on a site where anyone can make pages (the well-known platforms, cloud storage, a
// file share): its host and path (a last "edit", "view"… taken off), or null for any other site.
const PAGE_ENDINGS = new Set(['edit', 'view', 'viewform', 'preview', 'htmlview', 'pub', 'copy', 'present']);
function openPageKey(E, url) {
    let u;
    try { u = new URL(url); } catch (e) { return null; }
    if (!/^https?:$/.test(u.protocol)) return null;
    const host = u.hostname.toLowerCase().replace(/\.+$/, ''), reg = E.registrableDomain(host) || host;
    let open = E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg);
    if (!open) { try { open = !!E.cloudStoragePage(url); } catch (e) { open = false; } }
    if (!open) return null;
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts.length && PAGE_ENDINGS.has(parts[parts.length - 1].toLowerCase())) parts.pop();
    return require('crypto').createHash('sha256').update(`spruce-page|${host}/${parts.join('/')}`).digest('hex').slice(0, 16);
}
// (0.6.177) Link schemes that open a program instead of a web page (judgeLinks).
const OS_DANGER_SCHEMES = /^(search-ms|search|ms-msdt|ms-officecmd|ms-appinstaller|ms-cxh|ms-cxh-full|ms-word|ms-excel|ms-powerpoint|ms-access|ms-visio|ms-project|ms-publisher|ms-infopath|ms-spd|ms-officeapp|jar|smb|nfs|ldap|res|its|mk|mhtml|ms-its|hcp|vnd\.ms-[a-z0-9.-]*)$/i;
const OS_EVERYDAY_SCHEMES = /^(mailto|tel|sms|callto|webcal|cid|mid|about|geo|maps|facetime|facetime-audio|skype|zoommtg|zoomus|msteams|whatsapp|tg|sip|sips|x-apple-data-detectors|itms-apps|market)$/i;
// (0.6.278) opts.lookalikeOk(host): a host on the allowed link domains, not called a brand's look-alike (shared.js).
async function judgeLinks(E, links, opts = {}) {
    const lf = () => (opts.lookalikeOk ? { lookalikeOk: opts.lookalikeOk } : {});
    const out = [];
    for (const l of links.slice(0, MAX_LINKS)) {
        // (0.6.104) A web link a browser follows however it is written ("https:evil.example/x", "https:\\evil.example"):
        // read as the browser reads it. Before, anything not written "https://" skipped the link checks.
        // (0.6.108) As a browser reads it (WHATWG URL): tabs and line breaks anywhere are dropped, and spaces and control
        // characters at either end. "ht&#9;tps://evil.example" skipped every link check, yet a browser opens it.
        let href = String(l.href || '').replace(/[\t\n\r]/g, '').replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '').slice(0, 8192);
        if (/^https?:/i.test(href) && !/^https?:\/\//i.test(href)) { try { href = new URL(href).href; } catch (e) { /* kept */ } }
        const scheme = (/^\s*([a-z][a-z0-9+.-]*):/i.exec(href) || [])[1];
        // (0.6.274) A link that does nothing ("javascript:void(0)", "javascript:;", the template placeholder many newsletters
        // carry): no code runs, nothing opens, so it isn't a dangerous link. Read as decoded; anything more is still danger.
        if (scheme && /^javascript$/i.test(scheme)) {
            let body = href.slice(href.indexOf(':') + 1);
            try { body = decodeURIComponent(body); } catch (e) { /* kept */ }
            if (/^\s*(void\s*\(\s*0\s*\)|void\s+0)?\s*;?\s*$/i.test(body)) continue;
        }
        if (scheme && /^(javascript|vbscript|data|file)$/i.test(scheme)) {
            out.push({ text: l.text, url: href.slice(0, 200), finalUrl: '', severity: 'danger', reason: `link runs code or opens hidden content (${scheme.toLowerCase()}:)` });
            continue;
        }
        // (0.6.177) A scheme that opens a program on the reader's computer skipped every check. The ones abused to run or fetch
        // files (Windows search, the support tool, Office's commands, the app installer, a network share): dangerous; any other
        // that isn't an everyday one (mail, phone, a calendar, a meeting app): a caution.
        if (scheme && OS_DANGER_SCHEMES.test(scheme)) {
            out.push({ text: l.text, url: href.slice(0, 200), finalUrl: '', severity: 'danger', reason: `link opens a program on your computer that can fetch or run files (${scheme.toLowerCase()}:)` });
            continue;
        }
        if (scheme && !/^https?$/i.test(scheme) && !OS_EVERYDAY_SCHEMES.test(scheme)) {
            out.push({ text: l.text, url: href.slice(0, 200), finalUrl: '', severity: 'caution', reason: `link opens a program on your computer, not a web page (${scheme.toLowerCase()}:)` });
            continue;
        }
        if (!/^https?:\/\//i.test(href)) continue;                         // mailto:, tel:, anchors
        // (0.6.108) A host written with a trailing dot (phish.example.) is the same site to a browser; without the dot, so the
        // lookups and the phishing lists, which key hosts without it, find it.
        href = dotless(href);
        let finalUrl = href;
        try { finalUrl = dotless((await E.unwrapNestedUrl(href, false, { redirectorSet: new Set() })).unwrappedUrl || href); } catch (e) { /* kept as it is */ }
        let reason = null;
        try { reason = E.detectLinkProblem(l.text || '', href, finalUrl, E.builtinTrackers, lf()); } catch (e) { reason = null; }
        let severity = reason ? E.linkProblemSeverity(reason) : null;
        // (0.6.103) The link's own host too, when a decoder read another destination out of it: a host shaped like a
        // redirector (go., click., l.) is the attacker's to choose, and the destination it names is only a claim.
        // Only what the host is on its own (a look-alike, an IP address, a name before "@", punycode) counts, not its text.
        if (finalUrl !== href && severity !== 'danger') {
            let own = null;
            try { own = E.detectLinkProblem('', href, href, E.builtinTrackers, lf()); } catch (e) { own = null; }
            if (own && (!reason || E.linkProblemSeverity(own) === 'danger')) { reason = own; severity = E.linkProblemSeverity(own); }
        }
        // (0.6.174) A destination read only by a generic decoder (a go., click. or ?url= host the sender chose) is a claim:
        // the link text is compared with the site the link really goes through too. Link text "www.paypal.com" on
        // https://click.evil.example/https://www.paypal.com/login passed, though the same text on evil.example is flagged.
        // A caution, not more: a newsletter's own unknown redirector names its brand's site the same way.
        if (!reason && finalUrl !== href && String(l.text || '').trim()) {
            let strict = href;
            try { strict = dotless((await E.unwrapNestedUrl(href, true, { redirectorSet: new Set() })).unwrappedUrl || href); } catch (e) { strict = href; }
            // (Not through a known email service's tracker or a well-known site's own redirector, google.com/url: those
            // do lead where they say.)
            const via = hostOf(strict), viaReg = via ? (E.registrableDomain(via) || via) : '';
            const known = !!(E.emailTrackerProvider(strict) || (E.builtinTrackers && (E.builtinTrackers.has(via) || E.builtinTrackers.has(viaReg)))
                || (E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(viaReg)));
            if (strict !== finalUrl && !known) {
                let claim = null;
                try { claim = E.detectLinkProblem(l.text || '', strict, strict, E.builtinTrackers, lf()); } catch (e) { claim = null; }
                if (claim) { reason = `${claim} (it goes through ${hostOf(strict)}, which only says it leads to ${hostOf(finalUrl)})`; severity = 'caution'; }
            }
        }
        if (!reason) { const cloud = E.cloudStoragePage(finalUrl); if (cloud) { reason = cloud.reason; severity = 'caution'; } }
        out.push({ text: l.text, url: href, finalUrl, severity, reason, hidden: !!l.hidden, quoted: l.quoted ? true : undefined, from: l.from || undefined });
    }
    return out;
}

// (0.6.221) A taken-over staff account writes to colleagues from inside, where most checks are quiet (and the AI too, unless
// "AI reads staff email" is on): Gmail confirms the sender, the name is the account's own. What it asks gives it away: a
// password, a code, a sign-in approval, new bank details, gift cards, a wire or remote access (the request check's kinds),
// with a link to a site outside the organization that isn't a well-known company's and that none of the companies with
// standing here (src/standing.js, correspondents' keys) send from. 1: with one more sign it is suspicious (3 with the
// request's own 1), never moved alone.
const INSIDE_LURE_LINKS = 10;
function insideLureSigns(E, { inside, relay, text, judged, orgDomains = [], keys = null }) {
    if (!inside || relay) return [];
    let kinds = [];
    try { kinds = E.highRiskRequestKinds(text); } catch (e) { kinds = []; }
    if (!kinds.length) return [];
    const ST = require('../standing');
    const ours = (reg) => orgDomains.some(o => reg === o || reg.endsWith(`.${o}`) || o.endsWith(`.${reg}`));
    for (const j of (judged || []).filter(x => x && !x.quoted && !x.mention).slice(0, INSIDE_LURE_LINKS)) {
        let host = '';
        try { host = new URL(j.finalUrl || j.url).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { continue; }
        const reg = E.registrableDomain(host) || host;
        if (!reg || ours(reg)) continue;
        let known = false;
        try { known = !!((E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) || (E.brandOfDomain && E.brandOfDomain(reg)) || (E.companyNameOf && E.companyNameOf(reg))); } catch (e) { known = false; }
        if (known || (keys && keys.size && keys.has(ST.keyOf(reg)))) continue;
        const what = { password: 'a password', code: 'a code', approve: 'a sign-in approval', bank: 'new bank details', giftcard: 'gift cards', wire: 'a wire transfer', remote: 'remote access' };
        return [{ weight: 1, kind: 'inside-request-outside-link', text: `From one of your own accounts, it asks for ${[...new Set(kinds.map(k => what[k.kind] || k.what))].slice(0, 2).join(' and ')} and links to ${reg}, a site outside your organization that isn't a well-known company's and that none of the companies that mail you use. A taken-over staff account phishes colleagues this way.` }];
    }
    return [];
}

// (0.6.220) The keyword rules over a long email's cut middle (html.js middleText), in pieces of MIDDLE_PIECE characters
// overlapping by 300; only signs the rest of the text didn't give. The math-letters sign isn't read there (it says nothing
// about a lure). HIDDEN_BULK: more hidden characters than this make the hidden-text-bulk note.
const MIDDLE_PIECE = 20000, MIDDLE_MAX = 200000, HIDDEN_BULK = 2000;
function middleSigns(E, middle, { subject = '', bodyText = '', allText = '' } = {}) {
    const m = String(middle || '').slice(0, MIDDLE_MAX);
    if (!m.trim()) return [];
    const keyOf = (x) => x.kind || x.text;
    const have = new Set([...E.bodyScamSigns(bodyText), ...E.highRiskRequestSigns(bodyText), ...E.selfVouchingSigns(allText)].map(keyOf));
    const out = [];
    for (let i = 0; i < m.length; i += MIDDLE_PIECE - 300) {
        const piece = KT.keywordText(E, m.slice(i, i + MIDDLE_PIECE));
        for (const x of [...E.bodyScamSigns(piece), ...E.highRiskRequestSigns(piece), ...E.selfVouchingSigns(`${subject}\n${piece}`)]) {
            if (x.kind === 'math-letters' || have.has(keyOf(x))) continue;
            have.add(keyOf(x));
            out.push(Object.assign({}, x, { text: `${x.text} (In the middle of a long email, past what the AI reads.)` }));
        }
        if (i + MIDDLE_PIECE >= m.length) break;
    }
    return out;
}

// (0.6.111) Each link not decoded offline (short links only, or all links, as the setting says), at most follower.PER_EMAIL asked about an email: its destination becomes the
// link's finalUrl (looked up by the network checks as any link's), and the link is judged again with it (a well-known site's
// name on a short link to another site). [{ from, to }] for the record's information line.
// (0.6.171) All within FOLLOW_EMAIL_MS (each link's chain stops at it): a slow server held an email's processing as long as
// it liked.
const FOLLOW_EMAIL_MS = 20000;
const SHORT_NOTE = 200;   // (0.6.221) an outside email's own text under this many characters: its attached pictures are read
function shortNoteWithPicture(facts, { inside = false, relay = false } = {}) {
    if (inside || relay) return false;
    if (String(facts.quotedText || '').replace(/\s+/g, '').length >= 60) return false;
    if (String(facts.visibleText || '').replace(/\s+/g, '').length >= SHORT_NOTE) return false;
    return (facts.attachmentFiles || []).some(a => a && !a.inline && /^image\/(png|jpe?g)/i.test(String(a.type || '')));
}
// (0.6.219) A link whose text shows another site but which goes through a mail service's click tracker (a known tracker, or
// the third party whose DKIM signature Gmail verified on the email: mailers.js) was only softened to a warning by the
// network checks, "where it leads isn't known until it's clicked": a hijacked mailing account's lure went out that way. With
// Follow links on all links, at most TRACKER_PER_EMAIL of them an email are followed (a click counted for the reader, the
// price the setting states), and the link is judged by where it ends: the site its text shows, or a dangerous one.
const TRACKER_PER_EMAIL = 2;
function trackerMismatch(E, j, facts) {
    if (!j || j.severity !== 'danger' || (j.finalUrl && j.finalUrl !== j.url)) return false;
    const h = mismatchHost(j.reason);
    let own = '';
    try { own = new URL(j.url).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { return false; }
    if (!h || h !== own) return false;
    try {
        if (E.emailTrackerProvider && E.emailTrackerProvider(j.url)) return true;
        const reg = E.registrableDomain(h);
        if (E.builtinTrackers && (E.builtinTrackers.has(h) || E.builtinTrackers.has(reg))) return true;
        return !!(facts && sendingService(h, facts, E.registrableDomain));
    } catch (e) { return false; }
}
async function followLinks(E, judged, follower, who = {}, facts = null, lookalikeOk = null) {
    const out = [];
    let tried = 0, trackers = 0;
    const until = Date.now() + FOLLOW_EMAIL_MS;
    who = Object.assign({}, who, { until });
    // (0.6.172) The links chosen first, then followed at once (one request per address), and their answers applied in the
    // email's order: one after another, five slow links took up to 20 s; at once, about one link's time.
    const chosen = [];
    for (const j of judged) {
        if (tried >= follower.PER_EMAIL) break;
        const viaTracker = follower.mode === 'all' && trackers < TRACKER_PER_EMAIL && trackerMismatch(E, j, facts);
        if ((j.severity === 'danger' && !viaTracker) || (j.finalUrl && j.finalUrl !== j.url) || !follower.eligible(j.url, j.text || '', viaTracker ? Object.assign({}, who, { tracker: true }) : who)) continue;
        tried++;
        if (viaTracker) { trackers++; j.viaTracker = true; }
        j.followTried = true;   // (0.6.161) only such a link's landing page may be read (readLandings)
        chosen.push(j);
    }
    const asked = new Map();
    const answers = await Promise.all(chosen.map((j) => {
        if (!asked.has(j.url)) asked.set(j.url, follower.follow(j.url, j.text || '', j.viaTracker ? Object.assign({}, who, { tracker: true }) : who).catch(() => null));
        return asked.get(j.url);
    }));
    for (let k = 0; k < chosen.length; k++) {
        const j = chosen[k], r = answers[k];
        // (0.6.224) The certificates the link's servers showed (Follow links), for the SSL Blacklist (network.js).
        if (r && Array.isArray(r.certs) && r.certs.length) j.followed = Object.assign({}, j.followed, { certs: r.certs.slice(0, 6) });
        if (!r || !r.final) continue;
        j.finalUrl = dotless(r.final);
        // (0.6.134) And the sites in between (a short link to a redirect site to the destination): checked against the lists
        // and Cloudflare too (network.js), and kept for the re-checks, so a list that adds one later finds the email.
        const hostOf0 = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { return ''; } };
        const ends = new Set([hostOf0(j.url), hostOf0(j.finalUrl)]);
        j.followed = Object.assign({ hops: r.hops.length, via: [...new Set((r.hops || []).map(h => String(h || '').toLowerCase().replace(/\.+$/, '')).filter(h => h && !ends.has(h)))].slice(0, 4) }, j.viaTracker ? { tracker: true } : {}, r.certs && r.certs.length ? { certs: r.certs.slice(0, 6) } : {});
        // (0.6.219) A tracker link is judged again from scratch by where it ends: its text against the destination.
        if (j.viaTracker) { j.severity = null; j.reason = null; }
        let reason = null;
        try { reason = E.detectLinkProblem(j.text || '', j.url, j.finalUrl, E.builtinTrackers, lookalikeOk ? { lookalikeOk } : {}); } catch (e) { reason = null; }
        if (reason) { const sev = E.linkProblemSeverity(reason); if (!j.severity || sev === 'danger') { j.reason = reason; j.severity = sev; } }
        if (!j.severity) { const cloud = E.cloudStoragePage(j.finalUrl); if (cloud) { j.reason = cloud.reason; j.severity = 'caution'; } }
        const host = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } };
        out.push(Object.assign({ from: host(j.url), to: host(j.finalUrl) }, r.pageSteps ? { page: true } : {}, j.viaTracker ? { tracker: true } : {}));
    }
    return out;
}

// (0.6.161) Settings → Policy → Landing page (off by default, with Follow links on; src/intel/follow.js's ctx.follow.landing,
// src/intel/landing.js): the page each followed link ends on (only links follow.js tried, or 0.6.163 refused only for their
// sign-in words, read as sign-in addresses), read once,
// never run, at most landing.PER_EMAIL an email, at once. [{ host, status, password, formElsewhere, brand, brandOwner,
// signIn, parked, redirect }] (no text of the page).
async function readLandings(judged, follower, who = {}) {
    const L = follower && follower.landing;
    if (!L) return null;
    const seen = new Set(), jobs = [];
    for (const j of judged) {
        if (jobs.length >= (L.PER_EMAIL || 3)) break;
        // (0.6.163) Or a link Follow links refused at its first step only for its sign-in words (follower.signInOnly: nothing
        // was followed): its own address, which landing.js reads as a sign-in address (no query, no token-like path).
        let own = false;
        if (!j.followTried) {
            try { own = j.severity !== 'danger' && !(j.finalUrl && j.finalUrl !== j.url) && typeof follower.signInOnly === 'function' && !!follower.signInOnly(j.url, j.text || '', who); } catch (e) { own = false; }
            if (!own) continue;
        }
        const to = own ? j.url : (j.finalUrl || j.url);
        if (seen.has(to)) continue;
        seen.add(to);
        jobs.push(L.read(to, own ? Object.assign({}, who, { text: j.text || '' }) : who).catch(() => null));
    }
    return (await Promise.all(jobs)).filter(Boolean).map(({ from, ...p }) => p);
}
// (0.6.228) The web addresses written in the email that aren't links: in its subject, its text (hidden text marked hidden),
// the attachments' text, the pictures' words and a QR code's text. Not a site already linked (a link whose text shows its own
// address), at most MENTIONS_MAX in all. [{ text, href, from, hidden? }] for judgeLinks.
function mentionLinks(facts, att, judged) {
    const M = require('./mentions');
    const skip = new Set();
    for (const j of judged || []) for (const u of [j.url, j.finalUrl]) { const h = hostOf(u); if (h) skip.add(h); }
    const out = [];
    const take = (text, from, hidden = false) => {
        for (const m of M.webAddressesIn(text, { max: M.MENTIONS_MAX - out.length, skipHosts: skip })) {
            const h = hostOf(m.href);
            if (out.length >= M.MENTIONS_MAX || skip.has(h)) continue;
            skip.add(h);
            out.push(Object.assign({ text: m.text, href: m.href, from }, hidden ? { hidden: true } : {}));
        }
    };
    take(att && att.qrText, 'a web address in a QR code\'s text');
    take(facts.subject, 'a web address in the subject');
    take([facts.visibleText, facts.middleText].filter(Boolean).join('\n'), 'a web address written in the email');
    take(att && att.attachmentText, 'a web address in an attachment');
    take(att && att.pictureText, 'a web address in a picture');
    take(facts.hiddenText, 'a web address in the email\'s hidden text', true);
    return out;
}

// (0.6.227) The QR code sign. A QR code hides its link from the reader, but the service reads it: the code itself counts only
// when where its link leads can't be determined safe.
//   - a link that leads to a Google Form asking for a password, a sign-in code, a user name and sign-in, or numbers a thief
//     uses (Landing page on: readForms): 1 (0.6.229: the form itself counts 3 in its own sign, formSigns);
//   - a dangerous link (a list, Safe Browsing, Cloudflare…; the link counts on its own as well), or one whose destination isn't
//     known to be safe: 1;
//   - every link known to be safe, or no link at all (a QR code holding text): 0, shown.
// Safe: not flagged, and leading to the organization's own domain, an allowed link domain, the verified sender's own domain
// (clean at Cloudflare), a well-known site's own page (not a page anyone can make there: a form, a shared file, a site,
// cloud storage), a Google Form read and asking for none of the above, or a site clean at Cloudflare and registered for a year
// or more (MAILER_MIN_AGE_DAYS). A public short link not followed is never known.
const QR_SAFE_DAYS = 365;
const QR_FORM_WEIGHT = 3;
function qrCodeSign(E, qrs, judged, o = {}) {
    const n = Number(qrs) || 0;
    const codes = n === 1 ? 'a QR code' : `${n} QR codes`;
    const links = judged.filter(j => /\bQR code/.test(String(j.from || '')));
    if (!links.length) return { weight: 0, text: `It has ${codes}, with no web link in ${n === 1 ? 'it' : 'them'}: not counted (a number, an address or words in ${n === 1 ? 'it are' : 'them are'} read with the email).` };
    const org = (o.orgDomains || []).map(d => String(d).toLowerCase());
    const allowed = require('../link-sites').linkSiteDomains(o.allowLinkDomains);
    const under = (h, d) => h === d || h.endsWith(`.${d}`);
    const senderReg = o.senderDomain ? E.registrableDomain(String(o.senderDomain).toLowerCase()) : '';
    const shortener = (h) => (E.publicShorteners || []).some(d => under(h, d));
    const userPage = (u) => { try { return !!E.cloudStoragePage(u) || require('./notifications').isShareLink(u) || /^https:\/\/(forms\.gle|docs\.google\.com\/forms|sites\.google\.com)\//i.test(u); } catch (e) { return true; } };
    const judge = (j) => {
        const dest = j.finalUrl || j.url, h = hostOf(dest), reg = h ? (E.registrableDomain(h) || h) : '';
        const form = (o.forms && (o.forms.get(dest) || o.forms.get(j.url))) || null;
        if (form && form.asks && form.asks.length) return { state: 'form', h, asks: form.asks };
        if (j.severity === 'danger') return { state: 'danger', h };
        if (j.severity) return { state: 'unknown', h };
        if (!h) return { state: 'unknown', h };
        if (shortener(h) && !(j.finalUrl && j.finalUrl !== j.url)) return { state: 'unknown', h, why: 'a short link that wasn\'t followed' };
        if (org.some(d => under(h, d))) return { state: 'safe', h, why: 'your own domain' };
        if (allowed.some(d => under(h, d))) return { state: 'safe', h, why: 'an allowed link domain' };
        if (form && form.asks) return { state: 'safe', h, why: 'a Google Form asking for no password or personal numbers' };
        // (0.6.231) A Google Form named as one (it read "docs.google.com (a page anyone can make there)", taken for a Google Doc), and
        // why it wasn't read.
        if (isFormUrl(dest) || isFormUrl(j.url)) return { state: 'unknown', h: isFormUrl(j.url) && hostOf(j.url) !== h ? `${hostOf(j.url)}, then ${h}` : h, form: true,
            why: o.formsOn ? 'the service couldn\'t read it (a form that needs a sign-in, for example)' : 'not read, as Settings → Policy → Landing page is off (it reads what a form asks for; it needs Follow links on)' };
        if (userPage(dest)) return { state: 'unknown', h, why: 'a page anyone can make there' };
        if (E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) return { state: 'safe', h, why: 'a well-known site' };
        if (o.verified && senderReg && reg === senderReg && j.siteClean) return { state: 'safe', h, why: 'the sender\'s own verified domain' };
        if (j.siteClean && typeof j.siteDays === 'number' && j.siteDays >= QR_SAFE_DAYS) return { state: 'safe', h, why: `clean at Cloudflare, registered ${Math.floor(j.siteDays / 365)} year${j.siteDays >= 730 ? 's' : ''} ago` };
        return { state: 'unknown', h };
    };
    const r = links.map(judge);
    const form = r.find(x => x.state === 'form');
    // (0.6.229) The form counts 3 in its own sign (formSigns), as a dangerous link counts on its own: the QR code hiding it adds 1.
    if (form) return { weight: 1, text: `It has ${codes}, whose link leads to a Google Form (${form.h}) that asks for ${form.asks.join(', ')}: a QR code hides its link from the reader until a phone opens it.` };
    const bad = r.find(x => x.state === 'danger');
    if (bad) return { weight: 1, text: `It has ${codes}, whose link (to ${bad.h}) is dangerous: a QR code hides its link from the reader until a phone opens it.` };
    const unk = r.find(x => x.state === 'unknown');
    if (unk && unk.form) return { weight: 1, text: `It has ${codes}, whose link leads to a Google Form (${unk.h}): ${unk.why}, so it isn't known to be safe. A QR code hides its link from the reader until a phone opens it.` };
    // (0.6.275) With sign-in, MFA, password, payroll or document wording, from a sender Gmail couldn't confirm or writing for the
    // first time: 3 (the quishing lure: "scan to re-enable two-factor authentication").
    if (unk && o.lure && o.fresh) return { weight: 3, qrLure: true, text: `It has ${codes}, whose link leads to ${unk.h || 'a site'}${unk.why ? ` (${unk.why})` : ''}, not known to be safe, and asks the reader to sign in, verify an account or open a document, from ${o.verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}: the QR-code phishing lure, which hides its link from the computer and sends the reader to a phone.` };
    if (unk) return { weight: 1, text: `It has ${codes}, whose link leads to ${unk.h || 'a site'}${unk.why ? ` (${unk.why})` : ''}, not known to be safe: a QR code hides its link from the reader until a phone opens it.` };
    const hosts = [...new Set(r.map(x => `${x.h} (${x.why})`))].slice(0, 2).join('; ');
    return { weight: 0, text: `It has ${codes}, whose link${r.length === 1 ? ' leads' : 's lead'} to ${hosts}: known to be safe, not counted.` };
}
// (0.6.227) The Google Forms the links lead to, read at once (at most 2 an email): Map(url → { asks }). (0.6.229) Every link and
// written web address, not only a QR code's: a QR code's first, then the email's own links, then the rest.
// (0.6.275) The wording of a QR-code lure.
const QR_LURE_WORDS = /\b(two[- ]factor|2fa|mfa|multi[- ]factor|authenticat(?:e|or|ion)|sign[ -]?in|log[ -]?in|password|verify|verification|re-?activate|re-?enable|account (?:will be )?(?:suspended|locked|disabled|deactivated)|payroll|direct deposit|w-?2|benefits|voice ?mail|shared (?:a |the )?(?:file|document)|(?:view|open|review|access) (?:the )?(?:document|file|invoice|message))\b/i;
const isFormUrl = (u) => /^https:\/\/(forms\.gle\/|docs\.google\.com\/forms\/)/i.test(String(u || ''));
async function readForms(judged, landing) {
    const out = new Map(), jobs = [];
    const rank = (j) => (/\bQR code/.test(String(j.from || '')) ? 0 : ownLink(j) ? 1 : 2);
    const isForm = (j) => [j.finalUrl, j.url].some(u => u && /^https:\/\/(forms\.gle\/|docs\.google\.com\/forms\/)/i.test(u));
    for (const j of judged.filter(isForm).sort((a, b) => rank(a) - rank(b))) {
        if (jobs.length >= 2) break;
        const url = [j.finalUrl, j.url].find(u => u && /^https:\/\/(forms\.gle\/|docs\.google\.com\/forms\/)/i.test(u));
        if (!url || out.has(url)) continue;
        out.set(url, null);
        jobs.push(landing.readForm(url).then(v => { if (v) out.set(url, v); else out.delete(url); }, () => out.delete(url)));
    }
    await Promise.all(jobs);
    return out;
}
// (0.6.229) A Google Form a link leads to that asks for a password, a sign-in code, a user name and sign-in, or numbers a thief
// uses (read with Landing page on: readForms): 3, naming how the email leads to it. The first such form only.
function formSigns(judged, forms) {
    if (!forms || !forms.size) return [];
    for (const j of judged) {
        const f = forms.get(j.finalUrl) || forms.get(j.url);
        if (!f || !f.asks || !f.asks.length) continue;
        const how = j.from ? j.from.replace(/^a /, 'through a ') : j.mention ? 'through a web address written in the email' : `through the link "${String(j.text || '').replace(/\s+/g, ' ').trim().slice(0, 50) || 'with no text'}"`;
        return [{ weight: QR_FORM_WEIGHT, kind: 'google-form-asks', text: `It leads (${how}) to a Google Form that asks for ${f.asks.join(', ')}. Real organizations don't collect these in a form (the form was read as text by the service, never filled in).` }];
    }
    return [];
}
const safeQr = (f, fallback) => { try { return f(); } catch (e) { return { weight: fallback.weight, text: fallback.text }; } };

// (0.6.161) The landing pages' signs: weight 0, measured, not counted (shown on the email, counted in Health → Model health,
// Signs on false alarms), so reviews can show whether they find phishing before they get a weight. Added after the verdict.
function landingSigns(pages) {
    const out = [];
    const pw = (pages || []).find(p => p.password && p.brand && p.brandOwner === 'no');
    if (pw) out.push({ weight: 0, kind: 'landing-password-not-brand', text: `A link leads to a page (${pw.host}) that asks for a password under ${pw.brand}'s name, but ${pw.host} isn't ${pw.brand}'s site (the page was read as text by the service, never run). Not counted yet: being measured.` });
    const fe = (pages || []).find(p => p.signIn && p.formElsewhere);
    if (fe) out.push({ weight: 0, kind: 'landing-signin-form-elsewhere', text: `A link leads to a sign-in page (${fe.host}) whose form sends what is typed to another site (the page was read as text by the service, never run). Not counted yet: being measured.` });
    // (0.6.235) A "paste this command" page (ClickFix), and a CAPTCHA in front of a page that isn't a well-known brand's own.
    const pc = (pages || []).find(p => p.pasteCommand);
    if (pc) out.push({ weight: 0, kind: 'landing-paste-command', text: `A link leads to a page (${pc.host}) that has the reader paste a command into the Run box or a command line, or copies one to the clipboard: the "paste this command" lure (ClickFix). The page was read as text by the service, never run. Not counted yet: being measured.` });
    const cp = (pages || []).find(p => p.captcha && p.brandOwner !== 'yes');
    if (cp) out.push({ weight: 0, kind: 'landing-captcha', text: `A link leads to a page (${cp.host}) behind a CAPTCHA ("verify you are human"), as phishing kits use to hide the real page from automatic checks (the page was read as text by the service, never run). Not counted yet: being measured.` });
    return out;
}

// (0.6.162) The sender's mail records (src/intel/mailrecords.js, ctx.mailRecords from pipeline.js): its domain's and the
// Reply-To domains' mail servers, and its BIMI record and DMARC policy when Gmail confirmed it. At most MAIL_RECORDS_WAIT_MS:
// unknown (null) after that or on a failure. Never decides anything (weight 0).
const MAIL_RECORDS_WAIT_MS = 4000;
function mailRecordsOf(reader, facts, verified, orgDomains) {
    const at = (a) => String(a || '').slice(String(a || '').lastIndexOf('@') + 1).toLowerCase();
    let timer;
    const late = new Promise(r => { timer = setTimeout(() => r(null), MAIL_RECORDS_WAIT_MS); });
    const look = Promise.resolve().then(() => reader.lookup({ senderDomain: at(facts.senderAddress), replyDomains: (facts.replyTo || []).map(at), verified, orgDomains })).catch(() => null);
    return Promise.race([look, late]).finally(() => clearTimeout(timer));
}

// (0.6.225) The YARA scan's finds (src/intel/yara.js) as signs: a rule naming a malware family, or ClamAV naming the file
// malware in YARAify's earlier scan of it: 5. Any other rule: shown, not counted yet (weight 0, measured).
const YARA_WAIT_MS = 8000;
// (0.6.244) Attached files that MalwareBazaar or AlienVault OTX know (hash-lookup.js arrival). files: att.sha256s ([{ name,
// sha256 }]); known: Map sha → { malwarebazaar, otx }; listed: the files already named by a downloaded list (not twice).
// MalwareBazaar's database holds files submitted as malware: 5. OTX's community reports (pulses) name a file as an
// indicator, more loosely: 4 with a malware family named, 3 otherwise.
function knownFileSigns(files, known, listed) {
    if (!known || !known.size) return [];
    const already = new Set((listed || []).map(x => x.sha256));
    const mb = [], otx = [];
    for (const f of files) {
        if (!f || already.has(f.sha256)) continue;
        const k = known.get(f.sha256);
        if (!k) continue;
        if (k.malwarebazaar && k.malwarebazaar.state === 'found') mb.push({ f, a: k.malwarebazaar });
        else if (k.otx && k.otx.state === 'found') otx.push({ f, a: k.otx });
    }
    const out = [];
    if (mb.length) {
        const { f, a } = mb[0];
        out.push({ weight: 5, kind: 'attachment-malwarebazaar', text: `The attachment ${f.name} is a file MalwareBazaar (abuse.ch) knows as malware${a.family ? `: ${a.family}` : ''}${a.firstSeen ? `, first seen ${String(a.firstSeen).slice(0, 10)}` : ''}. Only its fingerprint (the SHA-256 of its bytes) was looked up; the file was sent nowhere.${mb.length > 1 ? ` ${mb.length - 1} more attached file${mb.length > 2 ? 's are' : ' is'} known there too.` : ''}` });
    } else if (otx.length) {
        const { f, a } = otx[0];
        const fam = (a.families || []).filter(Boolean);
        out.push({ weight: fam.length ? 4 : 3, kind: 'attachment-otx', text: `The attachment ${f.name} is named in ${a.pulses === 1 ? 'a community report' : `${a.pulses} community reports`} on AlienVault OTX${fam.length ? ` as the malware ${fam.slice(0, 2).join(', ')}` : ' as a threat indicator'}. Only its fingerprint (the SHA-256 of its bytes) was looked up; the file was sent nowhere.` });
    }
    return out;
}

function yaraSigns(hits) {
    const out = [];
    const fam = [], clam = [], general = [];
    for (const h of hits || []) {
        const f = (h.matches || []).find(m => m.family);
        if (f) fam.push({ h, m: f });
        else if ((h.clamav || []).length) clam.push(h);
        else if ((h.matches || []).length) general.push(h);
    }
    if (fam.length) {
        const { h, m } = fam[0];
        out.push({ weight: 5, kind: 'attachment-yara-malware', text: `The attachment ${h.name} matches the YARA rule ${m.rule}, which names the malware family ${m.family} (YARAify's public rules, abuse.ch${m.via === 'YARAify' ? ', from YARAify\'s earlier scan of the same file' : ''}). The file was scanned inside the service; it was sent nowhere.${fam.length > 1 ? ` ${fam.length - 1} more attached file${fam.length > 2 ? 's match' : ' matches'} such a rule.` : ''}` });
    } else if (clam.length) {
        const h = clam[0];
        out.push({ weight: 5, kind: 'attachment-yaraify-known', text: `The attachment ${h.name} is a file YARAify (abuse.ch) has scanned before: ClamAV names it ${h.clamav.slice(0, 2).join(', ')}. Only its fingerprint was looked up; the file was sent nowhere.` });
    }
    if (general.length && !fam.length && !clam.length) {
        const h = general[0];
        out.push({ weight: 0, kind: 'attachment-yara-rule', text: `The attachment ${h.name} matches the YARA rule${h.matches.length > 1 ? 's' : ''} ${h.matches.slice(0, 3).map(m => m.rule).join(', ')} (YARAify's public rules, abuse.ch: a general rule, naming no malware family). Not counted yet: being measured.` });
    }
    return out;
}

// The extension's emailContentSignals: links flagged dangerous (hidden links not counted). 5 when two or more,
// or every link, are dangerous; else 3.
// (0.6.25) The links sign has one weight however many links are flagged, set by the worst of them:
//   5  a link's site is blocked or on a phishing list (j.network), or the link is evidence on its own: code to run
//      (javascript:, data:), a look-alike of a brand's domain, or a name hidden before an "@" in its address;
//   3  a link's site has a low reputation: registered in the last 90 days, or on Spamhaus's lists (j.lowRep, network.js);
//   2  links flagged only by their own text (a well-known site's name on a link to another site), nothing known
//      against their sites: newsletters and marketing mail link through other companies' domains.
// Before 0.6.25: 3 for one dangerous link, 5 for two or more or when every link was.
const OWN_EVIDENCE_RE = /^look-alike domain|username\/password|^link runs code/;
// (0.6.103) A hidden or quoted link counts only for what the lookups found (a blocked or listed site, a new domain):
// its own text isn't the email's.
// (0.6.228) Not a web address only written in the text (mention): those are checked like links, but aren't the email's links.
const ownLink = (j) => !j.hidden && !j.quoted && !j.mention;
// (0.6.280) The links the AI is told about (at most AI_LINKS), kept in the email's order: those a link check flagged
// first, then the first link to each site not yet listed, then the rest. Before, the first AI_LINKS in order: a template's
// logo, social icons and "view in browser" filled the list, and the AI never saw the link the email was about (on the
// held-out phishing given such a header, 851 of 954 caught instead of 873). An email of AI_LINKS links or fewer is told
// the same as before.
const AI_LINKS = 8;
function aiLinkChoice(list) {
    if (list.length <= AI_LINKS) return list;
    const seen = new Set();
    const rank = list.map((j) => {
        if (j.severity) return 0;
        const h = hostOf(j.finalUrl || j.url);
        if (!seen.has(h)) { seen.add(h); return 1; }
        return 2;
    });
    return list.map((j, i) => i).sort((a, b) => rank[a] - rank[b] || a - b).slice(0, AI_LINKS).sort((a, b) => a - b).map(i => list[i]);
}
function linkSignals(judged) {
    const web = judged.filter(j => ownLink(j) || (j.mention && !j.hidden) || j.network || j.lowRep);
    const danger = web.filter(j => j.severity === 'danger');
    if (!danger.length) return [];
    const bad = danger.filter(j => j.network || OWN_EVIDENCE_RE.test(String(j.reason || '')));
    const low = danger.filter(j => j.lowRep);
    const worst = bad.length ? bad : low.length ? low : danger;
    const weight = bad.length ? 5 : low.length ? 3 : 2;
    const why = [...new Set(worst.map(d => String(d.reason || '').replace(/\.$/, '')))].slice(0, 2).join('; ');
    const n = danger.length, total = web.length;
    const count = n === total ? (n === 1 ? 'Its only link is' : `All ${n} of its links are`) : `${n} of its ${total} links ${n === 1 ? 'is' : 'are'}`;
    const tail = bad.length ? '' : low.length ? ' Its site is new or has a low reputation.' : ' Nothing is known against the site (not blocked, listed or new), so it counts 2.';
    // (0.6.224) Which links: their text as the reader sees it and the site each goes to (the first two of the worst).
    const hostOf = (u) => { try { return new URL(u).hostname; } catch (e) { return ''; } };
    const named = worst.slice(0, 2).map(d => {
        const text = String(d.text || '').replace(/\s+/g, ' ').trim().slice(0, 50);
        const host = hostOf(d.finalUrl || d.url) || String(d.url || '').slice(0, 60);
        if (d.mention) return `${host} (${d.from || 'written in the email'}, not a link)`;
        return text && text.toLowerCase() !== host.toLowerCase() ? `"${text}", which goes to ${host}` : host;
    }).filter(Boolean);
    const which = named.length ? ` The link${named.length > 1 ? 's' : ''}: ${named.join('; ')}${worst.length > named.length ? `, and ${worst.length - named.length} more` : ''}.` : '';
    return [{ weight, kind: 'dangerous-links', text: `${count} flagged as dangerous${why ? ` (${why})` : ''}.${which}${tail}` }];
}

// (0.5.64) Whose the sender's domain is (src/intel/ownership.js), only when the sender's name claims a brand
// whose known domains don't include it; null otherwise, on a failure, or after OWNERSHIP_WAIT_MS.
const OWNERSHIP_WAIT_MS = 6000;
async function senderOwnership(E, facts, intel) {
    if (!intel || !intel.ownership) return null;
    const domain = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
    let claimed = null;
    try { claimed = E.displayNameBrand(facts.senderName, facts.senderAddress); } catch (e) { claimed = null; }
    if (!domain || !claimed || E.senderDomainOwnedBy(claimed, domain)) return null;
    // (0.6.177) A customer's subdomain of a shared service (x.myshopify.com): public records name the service, not the customer.
    if (E.sharedTenantHost(domain)) return null;
    let timer;
    const late = new Promise(r => { timer = setTimeout(() => r(null), OWNERSHIP_WAIT_MS); });
    try { return await Promise.race([intel.ownership.of(domain, claimed.name), late]); } catch (e) { return null; } finally { clearTimeout(timer); }
}

// Whether Gmail's own DMARC check passed for the sender's domain (the domain in From, which anyone can
// write). Only then does the address count for the allowlist or as "inside the organization". (0.6.3) For the
// organization's own domains, a pass worked out from Gmail's SPF or DKIM results when it wrote no DMARC result
// counts too (mime.js deriveDmarc).
// (0.6.51) The domain Gmail checked (header.from) is the sender's, or its organization's as DMARC itself compares them
// (relaxed alignment: Gmail can name crews.bank for mail from mail.crews.bank). Another organization's (a second From
// line written to fool the reader) is still no pass for the sender.
function sameOrgDomain(a, b) {
    const x = String(a || '').toLowerCase(), y = String(b || '').toLowerCase();
    if (!x || !y) return false;
    if (x === y) return true;
    const E = spruce.load();
    const rx = E.registrableDomain(x) || x, ry = E.registrableDomain(y) || y;
    return rx === ry;
}
// (0.6.65) The header signs Settings → Policy → Skip review reads (shared.js headerAnomalies).
const FORGED_HEADER_KINDS = new Set(['forged-message-id', 'forged-received', 'duplicate-headers']);
const SPAM_HEADER_KINDS = new Set(['spam-flag', 'placeholders', 'local-tool']);
// (0.6.91) A Message-ID Gmail wrote itself: when the sending server gives none, or one that breaks the standard (no angle
// brackets, spaces, illegal characters), Gmail's receiving servers add their own, ending in SMTPIN_ADDED_MISSING or
// SMTPIN_ADDED_BROKEN@mx.google.com. Every ordinary mail program and mailing service writes a valid one, so it points to a
// homemade script or a cheap bulk-sending tool; but scanners, copiers and old business software leave it out too. Half a
// point, from outside the organization only: never enough alone, it can only tip an email with other signs. Not given to
// the AI model (its input lists only the header checks it was trained on).
const GOOGLE_ADDED_ID = /\.smtpin_added_(missing|broken)@mx\.google\.com>?$/i;
function googleAddedIdSigns(facts, inside) {
    if (inside) return [];
    const m = GOOGLE_ADDED_ID.exec(String((facts && facts.messageIdHeader) || '').trim());
    if (!m) return [];
    const missing = m[1].toLowerCase() === 'missing';
    return [{ weight: 0.5, kind: 'google-added-message-id', text: `Gmail had to add this email's Message-ID: the program that sent it ${missing ? 'didn\'t write one' : 'wrote one that breaks the email standard'}. Ordinary mail programs and mailing services always write a valid one; homemade scripts and cheap bulk-sending tools often don't (so do some scanners and old business software).` }];
}
function senderVerified(facts) {
    const a = facts && facts.auth;
    const domain = String((facts && facts.senderAddress) || '').toLowerCase().split('@')[1] || '';
    return !!(a && a.dmarc === 'pass' && domain && (!a.headerFrom || sameOrgDomain(a.headerFrom, domain)));
}

// facts: from mime.readMessage. ctx: { mailbox (the recipient's address), orgDomains: [..], trusted: bool,
// selfNameHash: the recipient's own name's colleagueNameHash (never counted as a colleague named), shareReach:
// how many of the organization's people the same outside account shared with this hour (pipeline.js),
// firstTime: bool (first email from this address anywhere in the organization, after the learning period),
// keepAiFacts: bool (the answer also has what the model read, for the retraining export),
// colleagues: Set of colleagueNameHash values (the organization's people), or null,
// aiInside: bool (the AI model also reads mail from inside the organization; off: the rules alone do),
// intel: src/intel (null: no network checks), allowLinkDomains: the allowed link domains (network.js, 0.5.73),
// threadSize: the Gmail thread's size (replychain.js), lookalikes: Map domain → 'strong' | 'weak' (the look-alike
// watch), readAttachments: false to skip the attachments, correspondents: the Set of standing keys of the companies that
// mail you (0.6.87, src/correspondents.js) and correspondentCache: a Map of its answers per domain,
// (0.6.85, for the AI's next input format: src/context-facts.js) extraFacts: what the pipeline knew before the checks
// (Gmail's category, the unsubscribe marker, the conversation, how many of your people got it), standingDoc: the sender's
// standing record (null: none; undefined: not read), firstSeenAt: when the address first wrote to the organization,
// readPictures: also read the words in pictures (OCR; the retraining export) }
// (0.6.189) The pictures shown in an email (inline logos and banners) get a quick look for a QR code in the first pass (one
// that finds a code's corner squares is read in full, its link checked like the others); all of them are read in full, in a
// second pass whose answer is the one kept, when the email turns out suspicious or worse (a QR code's link can make it so). An email
// that is only pictures has them read in full at once, as attached files always are. ctx.allPictures: true reads them all
// in the first pass.
const PICTURES_AGAIN_SCORE = 3, PICTURES_AGAIN_AI = 0.5;
const LIMITS_OCR_FULL = require('./attachments').LIMITS.ocrPicturesFull;
// (0.6.192) The adult-picture check's line: only a picture the model is this sure of (Porn or Hentai) counts.
const ADULT_PICTURE_LINE = 0.9;
function adultPictureSigns(ap, adultText) {
    if (!ap || !(ap.score >= ADULT_PICTURE_LINE)) return [];
    const pct = Math.round(ap.score * 100);
    return adultText
        ? [{ weight: 2, kind: 'adult-picture', text: `A picture in it looks like explicit adult content (${pct}%, the adult-picture check), and its words say so too` }]
        : [{ weight: 0, kind: 'adult-picture', text: `A picture in it may be explicit adult content (${pct}%, the adult-picture check; it can be wrong, and a picture alone doesn't count)` }];
}
// (0.6.191) The body scam and high-risk request signs of the words read in pictures, those the text didn't already give.
function pictureWordSigns(E, bodyText, pictureText) {
    const words = String(pictureText || '').trim();
    if (!words) return [];
    const have = new Set([...E.bodyScamSigns(bodyText), ...E.highRiskRequestSigns(bodyText)].map(x => x.kind || x.text));
    return [...E.bodyScamSigns(words), ...E.highRiskRequestSigns(words)].filter(x => !have.has(x.kind || x.text))
        .map(x => Object.assign({}, x, { text: `${x.text} (in a picture)` }));
}
async function analyze(facts, ctx = {}) {
    if (ctx.allPictures === true || ctx.readAttachments === false) return analyzeOnce(facts, ctx);
    // (0.6.191) The full picture check (Policy → Picture checks): every picture read in full and for words, in one pass.
    if (ctx.pictureChecks === 'full') return analyzeOnce(facts, Object.assign({}, ctx, { allPictures: true }));
    const first = await analyzeOnce(facts, Object.assign({}, ctx, { allPictures: false }));
    if (!first.picturesDeferred) return first;
    const p = first.ai && typeof first.ai.probability === 'number' ? first.ai.probability : null;
    // A QR code found isn't itself a reason (its own small sign doesn't count here): its link, checked in the first pass like
    // the others, is, when it makes the email suspicious or worse.
    const score = (Number(first.score) || 0) - (first.signals || []).filter(x => x.kind === 'qr-code').reduce((a, x) => a + (x.weight || 0), 0);
    const concern = first.status === 'flagged' || score >= PICTURES_AGAIN_SCORE || (p !== null && p >= PICTURES_AGAIN_AI);
    if (!concern) return first;
    return analyzeOnce(facts, Object.assign({}, ctx, { allPictures: true }));
}
async function analyzeOnce(facts, ctx = {}) {
    const E = spruce.load();
    const mailbox = String(ctx.mailbox || '').toLowerCase();
    const senderDomain = (facts.senderAddress.split('@')[1] || '').toLowerCase();
    // (0.5.59) The organization's domain an address is in (any of them), else its first: the checks that take one
    // domain (whether the sender is outside, a colleague's name on an outside address) read every domain the
    // organization has, not only the first (mail between two of its own domains was "outside").
    const ownOf = (address) => { const d = String(address || '').toLowerCase().split('@').pop(); return (d && (ctx.orgDomains || []).find(o => E.isOwnDomain(d, o))) || (ctx.orgDomains || [])[0] || ''; };
    const org = ownOf(facts.senderAddress);
    // An address in the organization's own domains (as the extension sees it, for the model); "inside"
    // for the policy only when DMARC passed: a forged staff address is mail from outside.
    const ownAddress = !!senderDomain && (ctx.orgDomains || []).some(d => E.isOwnDomain(senderDomain, d));
    const verified = senderVerified(facts);
    const inside = ownAddress && verified;
    // A platform's notification for a person, and a share from outside (notifications.js).
    const relay = N.platformNotification(facts, ctx.orgDomains || []);
    const share = N.shareSource(facts, ctx.orgDomains || []);
    // (0.6.188) Google Drive's notice sent from the sharer's own address, proven by Gmail (notifications.js googleSentShare): the
    // brand check reads the person's name without "(via Google Drive)", which Google itself wrote; every other check is as for
    // any email from that account.
    const ownAddressShare = relay ? null : N.googleSentShare(facts);
    const brandCheckName = ownAddressShare ? (N.platformClaim(facts.senderName) || {}).name || facts.senderName : facts.senderName;
    // (0.6.188) The outside account a platform's notification names, as a sender, for the look-alike checks.
    const relayPerson = relay && relay.address && relay.inside === false
        ? Object.assign({}, facts, { senderAddress: relay.address, senderName: relay.name || '', replyTo: [] }) : null;
    // A notification's note (the sharer's own message) can be set apart as a quotation: the text checks read it.
    // (0.6.176) A conversation is real only when Gmail's thread holds an earlier message and the reader wrote in it (Gmail's SENT
    // label; unknown: the thread's size alone, as before): a sender's own earlier email made a thread of two, and In-Reply-To
    // is the sender's to write. Otherwise the quoted part ("an earlier message") is read like the rest of the email, by the
    // text checks and the AI: a lure set apart as a quotation was read by neither.
    const readerWrote = typeof ctx.readerWrote === 'boolean' ? ctx.readerWrote
        : (ctx.extraFacts && ctx.extraFacts.thread && typeof ctx.extraFacts.thread.readerWrote === 'boolean' ? ctx.extraFacts.thread.readerWrote : null);
    const realThread = Number(ctx.threadSize) >= 2 && readerWrote !== false;
    const bodyText = (relay || !realThread) && facts.quotedText ? `${facts.visibleText}\n${facts.quotedText}` : facts.visibleText;
    // (0.6.158) Adult content or sextortion in the email's words (src/adult.js), worked out once (the adult-picture check
    // reads it too).
    let adultText;
    const adultTextOf = () => (adultText !== undefined ? adultText : (adultText = safeOne(() => require('../adult').adultOf({ subject: facts.subject, text: bodyText, pictureText: att.pictureText || '', links: facts.links || [] })) || null));
    // Attachments and pictures (0.5.34): QR codes and links in them are checked like the email's own links.
    // (0.5.64) A sender's name claiming a brand whose domain list doesn't have the sender's domain ("Xoom by
    // PayPal" from mail.xoom.com): whose the domain is comes from public records (src/intel/ownership.js), as in
    // the extension; at most OWNERSHIP_WAIT_MS, else judged as before. (0.6.7) Started now, beside the other lookups
    // (it needs only the sender): it waited for them first, up to 6 s more for an email whose name claims a brand.
    const ownershipP = relay ? Promise.resolve(null) : senderOwnership(E, facts, ctx.trusted ? null : (ctx.intel || null)).catch(() => null);
    // (0.6.86) A model that reads input format 4 is given the words in the email's pictures when the email is only pictures
    // (html.js "images only", or almost no text and a picture attached): read here (OCR, src/engine/ocr.js), never stored.
    // Pictures the email only links to are never fetched (that would tell the sender it was read). A format-3 model: only
    // the retraining export reads pictures (readPictures).
    const modelFormat = (E.model && E.model.meta && E.model.meta.inputFormat) || 1;
    // (0.6.118) Not a reply that quotes its conversation ("Here are 17 photos" above an earlier message): that isn't an email
    // of pictures, and reading its photos for words gave the AI noise.
    const quotedChars = String(facts.quotedText || '').replace(/\s+/g, '').length;
    const pictureOnly = quotedChars < 60 && ((facts.layout || []).includes('images only')
        || (String(facts.visibleText || '').replace(/\s+/g, '').length < 60 && (facts.attachmentFiles || []).some(a => /^image\/(png|jpe?g)/i.test(String(a.type || '')))));
    const aiPictures = !!ctx.readPictures || (modelFormat >= 4 && pictureOnly && !(inside && !ctx.aiInside));
    // (0.6.191) The full picture check reads the words in every email's pictures (up to LIMITS.ocrPicturesFull) for the
    // checks below; the AI is still given them only where it was before (aiPictures), so its input doesn't change.
    const fullPictures = ctx.pictureChecks === 'full';
    // (0.6.221) And an outside email whose own text is short (under SHORT_NOTE characters, as callback.js's "bill only in a
    // file" sign counts it) with a picture attached: its words are read for the checks, so a bill with a number to call sent
    // as a picture under a line or two of text isn't missed. The AI is given them only where it was before (aiPictures).
    const shortNotePicture = shortNoteWithPicture(facts, { inside, relay: !!relay });
    const readPictures = aiPictures || fullPictures || shortNotePicture;
    // (0.6.225) The YARA scan of attachments (src/intel/yara.js; off by default): not for allowlisted senders' mail.
    const yaraOn = !ctx.trusted && !!(ctx.intel && ctx.intel.yara && typeof ctx.intel.yara.on === 'function' && ctx.intel.yara.on());
    const att = ctx.readAttachments === false ? { links: [], signals: [], found: [], skipped: 0 }
        : await readAttachments(facts.attachmentFiles || [], { outside: !inside, readPictures, inlinePictures: pictureOnly || ctx.allPictures !== false,
            ...(fullPictures ? { ocrMax: LIMITS_OCR_FULL } : {}), adultPictures: ctx.adultPictures === 'on', keepBytes: yaraOn }).catch(() => ({ links: [], signals: [], found: [], skipped: 0 }));
    // (0.6.106) Links in quote markup count as the email's own unless the conversation is real (Gmail's thread holds an
    // earlier message): In-Reply-To and References are the sender's to write, so a new email with a made-up one could
    // set its lure's links apart as "an earlier message", judged only by their lookups.
    const ownLinks = (facts.links || []).map(l => (l && l.quoted && !realThread ? Object.assign({}, l, { quoted: undefined }) : l))
        .map((l, i) => [l, i]).sort((a, b) => ((a[0] && (a[0].hidden || a[0].quoted)) ? 1 : 0) - ((b[0] && (b[0].hidden || b[0].quoted)) ? 1 : 0) || a[1] - b[1]).map(x => x[0]);
    // (0.6.106) The links found in attachments and pictures have room of their own: an email of MAX_LINKS links left
    // none for its QR code or attached page.
    const okLinks = require('../link-sites').linkSiteDomains(ctx.allowLinkDomains);
    const lookalikeOk = okLinks.length ? (h) => { h = String(h || '').toLowerCase().replace(/\.+$/, ''); return okLinks.some(d => h === d || h.endsWith(`.${d}`)); } : null;
    const judged = [...await judgeLinks(E, ownLinks, { lookalikeOk }), ...await judgeLinks(E, att.links, { lookalikeOk })];
    // (0.6.228) The web addresses written in the email but not linked (src/engine/mentions.js), checked like links: room of
    // their own, marked mention (not given to the AI as links, nor counted as the email's links).
    judged.push(...(await judgeLinks(E, mentionLinks(facts, att, judged), { lookalikeOk })).map(j => Object.assign(j, { mention: true })));
    // (0.6.111) Settings → Policy → Follow links (off by default; src/intel/follow.js): where a link leads, followed through its
    // redirects by the service itself, so the lookups below judge the destination. Never for Trusted senders or mail from inside.
    const followWho = { senderDomain: String(facts.senderAddress || '').split('@')[1] || '', verified, fresh: !!ctx.followFresh };
    const followed = ctx.follow && !ctx.trusted && !inside ? await followLinks(E, judged, ctx.follow, followWho, facts, lookalikeOk).catch(() => []) : [];
    // (0.6.161) Settings → Policy → Landing page: the followed links' landing pages, read beside the lookups below (weight 0).
    const landingP = ctx.follow && ctx.follow.landing && !ctx.trusted && !inside ? readLandings(judged, ctx.follow, followWho).catch(() => []) : Promise.resolve(null);
    // (0.6.227) A Google Form a link leads to (0.6.229: any link or written address, not only a QR code's): what its questions
    // ask for (Landing page on; src/intel/landing.js readForm).
    const formsOn = !!(ctx.follow && ctx.follow.landing && typeof ctx.follow.landing.readForm === 'function' && !ctx.trusted && !inside);
    const qrFormsP = formsOn ? readForms(judged, ctx.follow.landing).catch(() => new Map()) : Promise.resolve(new Map());
    // (0.6.162) The sender's mail records (src/intel/mailrecords.js): can its domain (and the Reply-To's) receive mail, and, when
    // Gmail confirmed it, its BIMI record and DMARC policy. Beside the lookups below, at most MAIL_RECORDS_WAIT_MS (weight 0).
    const mailRecordsP = ctx.mailRecords && !ctx.trusted && !inside ? mailRecordsOf(ctx.mailRecords, facts, verified, ctx.orgDomains || []) : Promise.resolve(null);
    // The network checks (they may flag links, so they come before the link signs are counted).
    // Allowlisted senders (ctx.trusted) are never moved, so their mail costs no lookups (nor the ownership one).
    // (0.6.145) How it reached Gmail (src/engine/route.js): the delivering server, signs of a re-sent or altered signed email,
    // and that server looked up in Spamhaus and the lists (beside the network checks; never for Trusted senders or inside mail).
    const route = (() => { try { return Route.readRoute(facts, { mailbox, orgDomains: ctx.orgDomains || [], maxRaw: require('./mime').MAX_RAW }); } catch (e) { return { server: null, signs: [], tamper: false }; } })();
    const routeLookP = ctx.trusted || inside || !route.server ? Promise.resolve({ signs: [], found: [] }) : Route.routeLookups(ctx.intel || null, route.server).catch(() => ({ signs: [], found: [] }));
    // (0.6.217) The attached files' fingerprints (SHA-256, attachments.js) against the known-malware list (MalwareBazaar's
    // recent files, when abuse.ch is on: src/intel/feeds.js hashHit). Local matching: nothing about the email is sent.
    // Inside mail too (a taken-over staff account forwarding malware is as dangerous); never Trusted senders.
    const hashLookP = ctx.trusted || !(att.sha256s || []).length || !ctx.intel || !ctx.intel.feeds || typeof ctx.intel.feeds.hashHit !== 'function'
        ? Promise.resolve([])
        : Promise.all(att.sha256s.map(async (a) => Object.assign({}, a, { list: await ctx.intel.feeds.hashHit(a.sha256).catch(() => null) }))).then(xs => xs.filter(x => x.list)).catch(() => []);
    // (0.6.244) Each attached file's fingerprint asked of MalwareBazaar (abuse.ch's whole database) and AlienVault OTX, when
    // their keys are saved (src/intel/hash-lookup.js arrival: answers kept in the store, a budget a minute, a few seconds'
    // wait). Only the SHA-256 is sent. Inside mail too; never Trusted senders.
    const knownP = ctx.trusted || !(att.sha256s || []).length || !ctx.intel || !ctx.intel.hashLookup || typeof ctx.intel.hashLookup.arrival !== 'function'
        ? Promise.resolve(new Map())
        : ctx.intel.hashLookup.arrival(att.sha256s.map(a => a.sha256)).catch(() => new Map());
    // (0.6.170) The district's own Lumu incidents, matched against every domain and server address in the headers
    // (src/engine/header-intel.js; inside mail too: a staff account's Reply-To sent to one is as dangerous; never Trusted senders).
    const headerLookP = ctx.trusted ? Promise.resolve({ signs: [], hits: [] }) : HeaderIntel.headerLookups(ctx.intel || null, facts, { orgDomains: ctx.orgDomains || [] }).catch(() => ({ signs: [], hits: [] }));
    const net = await networkChecks(E, ctx.trusted ? null : (ctx.intel || null), facts, judged, Object.assign({}, ctx, { orgDomains: ctx.orgDomains || [] }))
        .catch(() => ({ signals: [], checks: { failed: true } }));
    // (0.6.225) The YARA scan: the fingerprinted files with their bytes, then the bytes dropped (never kept with the record).
    const yaraItems = (att.sha256s || []).filter(a => a.buf);
    const yaraP = yaraOn && yaraItems.length ? ctx.intel.yara.scanFiles(yaraItems, { deadline: Date.now() + YARA_WAIT_MS }).catch(() => []) : Promise.resolve([]);
    const routeLook = await routeLookP;
    const headerLook = await headerLookP;
    const hashHits = await hashLookP;
    const yaraHits = await yaraP;
    const knownFiles = await knownP;
    for (const a of att.sha256s || []) delete a.buf;
    const landing = await landingP;
    // (0.6.237) The Tranco list of the most visited sites (src/intel/tranco.js), for the new-storefront sign; null without it.
    const tranco = ctx.trusted || !ctx.intel || !ctx.intel.tranco ? null : await ctx.intel.tranco.lookupFn().catch(() => null);
    const qrForms = await qrFormsP;
    // (0.6.227) The QR code sign, now that its links are judged: counted only when where a link leads isn't known to be safe.
    for (const s of att.signals) if (s.kind === 'qr-code') Object.assign(s, safeQr(() => qrCodeSign(E, att.qrs, judged, { orgDomains: ctx.orgDomains || [], allowLinkDomains: ctx.allowLinkDomains || [], senderDomain, verified, forms: qrForms, formsOn,
        lure: QR_LURE_WORDS.test(`${facts.subject}\n${bodyText}\n${String(att.attachmentText || '').slice(0, 4000)}`), fresh: !inside && (!verified || !!ctx.firstTime) }), s));
    const mailRecords = await mailRecordsP;
    const allText = `${facts.subject}\n${bodyText}\n${facts.hiddenText}`;
    // (0.6.220) The keyword rules read the text with invisible characters taken out and words mixing alphabets folded to
    // Latin (keyword-text.js); the AI's input is unchanged.
    const kwSubject = KT.keywordText(E, facts.subject), kwBody = KT.keywordText(E, bodyText), kwAll = KT.keywordText(E, allText);
    const ownership = await ownershipP;
    const safe = (f) => { try { return f() || []; } catch (e) { return []; } };
    const safeOne = (f) => { try { return f(); } catch (e) { return null; } };
    const headerSigns = safe(() => E.headerAnomalies(facts.rawForHeaders, mailbox, E.gmailReceiver));
    // (0.6.273) The sender's usual DMARC failure (src/standing.js dmarcSetupOf): p=none, signed by the same mail service on
    // HABIT.emails clean emails before. The failure then counts 1, not 3 (2 on a list or a forwarding chain).
    const dmarcSetup = inside ? null : safeOne(() => require('../standing').dmarcSetupOf(E, facts));
    const dmarcHabit = dmarcSetup ? safeOne(() => require('../standing').dmarcHabitFor(ctx.standingDoc, dmarcSetup, typeof ctx.now === 'number' ? ctx.now : Date.now())) : null;
    if (dmarcHabit) {
        for (let i = 0; i < headerSigns.length; i++) {
            const x = headerSigns[i];
            if (x && x.weight > 1 && /^It failed its sender's verification \(DMARC\), so it may not/.test(String(x.text || ''))) {
                headerSigns[i] = Object.assign({}, x, { weight: 1, dmarcHabit: true,
                    text: `${x.text} Counted lightly: its earlier mail (${dmarcHabit.n} clean emails on ${dmarcHabit.days} days) failed the same way, through the same mail service, so this is how its mail is set up, not a forgery.` });
            }
        }
    }
    const subjectScam = safe(() => E.subjectScamSigns(kwSubject));
    const signals = [
        ...headerSigns,
        // (0.6.91) Google wrote the Message-ID itself (not one of the header checks the AI reads).
        ...googleAddedIdSigns(facts, inside),
        // (0.6.94) Another staff member's name on this staff account (src/staff-names.js): the From line, or the person a
        // platform's share names when they are inside.
        ...safe(() => (relay ? StaffNames.insideNameSigns({ name: relay.name, address: relay.address }, { inside: !!relay.inside, staff: ctx.staff || null, allowed: ctx.staffNameSenders || null, share: relay.via || relay.platform })
            : StaffNames.insideNameSigns({ name: facts.senderName, address: facts.senderAddress }, { inside, staff: ctx.staff || null, allowed: ctx.staffNameSenders || null }))),
        ...safe(() => E.displayNameAnomalies(facts.senderName)),
        // (0.5.49) A sender's name naming one platform, sent from another's domain (or from no platform's).
        ...safe(() => N.platformClaimSigns(E, facts)),
        // ctx.colleagues: one-way hashes of the organization's people's names (Service.colleagueNames).
        // A platform's notification for a person (Classroom, a Drive share, DocuSign…: notifications.js) is
        // judged by the person's own address, never by the platform's (0.5.16); any other email by its own.
        // (0.6.111) A Classroom invitation from someone the district doesn't know (an outside account, or no account shown).
        ...safe(() => (relay && relay.invitation ? N.classroomInviteSigns(E, relay, { colleagues: ctx.colleagues || null, classroom: ctx.classroom || null, mailbox }) : [])),
        ...safe(() => (relay ? N.relaySigns(E, relay, ctx.colleagues || null, { isSelf: (n) => ownName(E, n, ctx) }) : E.nameAddressSigns(brandCheckName, facts.senderAddress, org, ctx.colleagues || null, ownership, { dmarc: (facts.auth && facts.auth.dmarc) || '', dmarcPassFor: facts.auth && facts.auth.dmarc === 'pass' ? (facts.auth.headerFrom || '') : '', brandSenders: ctx.brandSenders || null }))),
        // The same names in the other address lines: replies going to an outside address under a
        // colleague's name, a colleague copied in at an outside or look-alike address (0.5.14). A
        // notification's Reply-To is the person themselves.
        ...safe(() => E.colleagueLineSigns(addressLinePeople(facts), ctx.orgDomains || [], ctx.colleagues || null, (relay && relay.address) || facts.senderAddress)),
        // A colleague named in an outside share's subject or text ("Dana Madeup asked me to share…").
        ...safe(() => (share ? N.colleagueMentionSigns(E, { subject: facts.subject, text: bodyText,
            colleagues: ctx.colleagues || null, selfHash: ctx.selfNameHash || '', exclude: [relay ? relay.name : facts.senderName], orgDomains: ctx.orgDomains || [] }) : [])),
        ...(share ? N.shareLureSigns(`${kwSubject}\n${kwBody}`) : []),
        // (0.6.288) The shared document's title: pay business, and the reader's organization's name or initials on it.
        ...safe(() => (share ? N.sharePayTitleSigns(E, { subject: facts.subject, bodyText, orgDomains: ctx.orgDomains || [], sharerAddress: share.address,
            claimsOrgName: (n, o) => require('./gap-signs').claimsOrgName(n, o.map(d => E.registrableDomain(d) || d).concat(o)) }) : [])),
        ...N.massShareSigns(share ? Number(ctx.shareReach) || 0 : 0),
        ...safe(() => E.ownNameSigns(facts.senderName, facts.senderAddress, mailbox)),
        ...insideSpoofSigns(E, facts, ctx.orgDomains || [], ownAddress, verified),
        ...subjectScam,
        // (0.6.182) Not the "call if you didn't make it" sign on a verified payment-service receipt: that is its own footer.
        // (0.6.214) Nor when the subject's callback sign already counted it: one phone number to call about one
        // charge is one fact, and a genuine bank's fraud alert reads the same in both places. The subject's own
        // weight (5, or 3) stands; a callback only in the text still gets its 3.
        ...safe(() => {
            const body = E.bodyScamSigns(kwBody);
            const skipCallback = subjectScam.some(x => x.kind === 'callback-subject' || x.kind === 'callback-subject-number')
                || require('./callback').payServiceReceipt(E, { subject: kwSubject, bodyText: kwBody, senderAddress: facts.senderAddress, verified, inside, relay: !!relay });
            return skipCallback ? body.filter(x => x.kind !== 'callback-body') : body;
        }),
        // (0.6.18) A security-software bill with a number to call, from a free mail account: the callback scam.
        ...safe(() => (relay ? [] : E.freeMailBillSigns(kwSubject, kwBody, facts.senderAddress, E.isPersonalMailDomain))),
        // (0.6.111) The callback scam under other companies' names, through a payment service's note, or in a file (callback.js).
        ...safe(() => require('./callback').callbackSigns(E, { subject: kwSubject, bodyText: kwBody, attachmentText: att.attachmentText || '', pictureText: att.pictureText || '',
            senderAddress: facts.senderAddress, verified, inside, relay: !!relay })),
        // (0.6.235) Lures whose links pass every link check because the reader does the harm (lures.js): "paste this command"
        // (ClickFix), a device-code sign-in, an app-consent link. 5 (3) from outside; shown at 0 from inside.
        ...safe(() => {
            const Lu = require('./lures');
            const o = { subject: kwSubject, bodyText: kwBody, attachmentText: att.attachmentText || '', pictureText: att.pictureText || '',
                urls: (judged || []).flatMap(j => [j.url, j.finalUrl]).filter(Boolean), senderAddress: (relay && relay.address) || facts.senderAddress, verified, inside, relay: !!relay };
            return [...Lu.pasteCommandSigns(o), ...Lu.deviceCodeSigns(o), ...Lu.appConsentSigns(o)];
        }),
        // (0.6.237) Shopping and delivery scams (commerce.js), 0.5 each, from outside only: a new shop with sale wording, a
        // delivery in a carrier's name from elsewhere asking for a fee (or a package you didn't order), a made-up tracking number.
        ...safe(() => {
            const C = require('./commerce');
            const o = { subject: kwSubject, bodyText: kwBody, judged: judged || [], tranco, orgDomains: ctx.orgDomains || [],
                urls: (judged || []).filter(j => !j.hidden && !j.quoted).flatMap(j => [j.url, j.finalUrl]).filter(Boolean), senderAddress: facts.senderAddress, inside, relay: !!relay };
            return [...C.storefrontSigns(E, o), ...C.deliveryScamSigns(E, o), ...C.trackingNumberSigns(o)];
        }),
        ...safe(() => E.selfVouchingSigns(kwAll)),
        ...safe(() => E.layoutSigns(facts.layout)),
        // (0.6.115) A message cut into picture pieces with no text, and a file named after the reader (attachments.js reads the
        // pieces as one picture, so the callback and other checks see its words).
        ...safe(() => (inside || relay ? [] : pictureTrickSigns(E, facts, att, { mailbox, verified, thread: realThread }))),
        ...safe(() => E.highRiskRequestSigns(kwBody)),
        // (0.6.191) With the full picture check, the scam and request checks read the words in the pictures too (a lure written
        // as a picture); a sign the text already gave isn't given twice.
        ...safe(() => (fullPictures ? pictureWordSigns(E, kwBody, KT.keywordText(E, att.pictureText)) : [])),
        // (0.6.192) The adult-picture check (Policy → Adult pictures, off by default): a picture alone never makes an email
        // suspicious (a note, weight 0); with the words also saying adult content or sextortion (src/adult.js), it weighs.
        ...safe(() => adultPictureSigns(att.adultPicture, adultTextOf())),
        // (0.6.221) A staff account asking for a password, a code, bank details or payment, with a link to an outside site
        // nobody who mails you uses: how a taken-over staff account phishes colleagues (1).
        ...safe(() => insideLureSigns(E, { inside, relay, text: kwBody, judged, orgDomains: ctx.orgDomains || [], keys: ctx.correspondents || null })),
        // (0.6.230) The service's own fact phrases written into the sender's name or the subject, to fool the AI (ai-guard.js):
        // 5 from outside, shown at 0 from inside.
        ...safe(() => require('./ai-guard').forgedFactSigns(facts, { inside })),
        // (0.6.220) Words written to slip past filters (an invisible character inside, a look-alike letter from another
        // alphabet): measured first (0). The keyword rules above already read them plainly.
        ...safe(() => KT.disguisedWordSigns(facts.subject, bodyText)),
        // (0.6.220) A long email's middle (past the first 15,000 characters and before the last 5,000, which is all the AI and
        // the rules above read): the scam, request and self-vouching rules read it too, in pieces, up to 200,000 characters.
        // A sign the rest of the text already gave isn't given twice.
        ...safe(() => middleSigns(E, facts.middleText, { subject: facts.subject, bodyText: kwBody, allText: kwAll })),
        // (0.6.220) A lot of hidden text (display:none and the like): measured first (0).
        ...((facts.hiddenText || '').length > HIDDEN_BULK ? [{ weight: 0, kind: 'hidden-text-bulk', text: `It carries ${(facts.hiddenText || '').length >= 20000 ? '20,000 or more' : (facts.hiddenText || '').length.toLocaleString('en-US')} characters of text a reader doesn't see (hidden by its own markup), as filler to mislead filters is. Measured, not counted yet.` }] : []),
        // "RE:" from outside or a new sender, answering nothing this mailbox has (0.5.33). Not a platform's
        // notification (a share is never a reply). ctx.threadSize: the Gmail thread's size (pipeline.js).
        ...safe(() => (relay ? [] : fakeReplySigns(facts, { threadSize: ctx.threadSize == null ? null : Number(ctx.threadSize), outside: !inside, firstTime: !!ctx.firstTime, verified }))),
        // Outside, and first time: for a notification, the person's (none when the notification doesn't say who).
        ...safe(() => (relay ? (relay.address ? E.senderContextSigns(relay.address, ownOf(relay.address), !!ctx.firstTime) : []) : E.senderContextSigns(facts.senderAddress, org, !!ctx.firstTime))),
        ...linkSignals(judged),
        ...att.signals,
        ...safe(() => formSigns(judged, qrForms)),
        ...net.signals,
        ...(inside ? [] : route.signs), ...routeLook.signs, ...headerLook.signs,
        // (0.6.217) An attached file whose fingerprint (SHA-256) is on the known-malware list: the file itself is known
        // malware, whatever its name. One sign, naming up to 2 files. The matching is local: the file was sent nowhere.
        ...yaraSigns(yaraHits),
        ...(hashHits.length ? [{ weight: 5, kind: 'attachment-on-list', text: hashHits.length === 1
            ? `The attachment ${hashHits[0].name} is a file ${hashHits[0].list} knows as malware: its fingerprint (the SHA-256 of its bytes) is on the list. The file itself was sent nowhere.`
            : `The attachments ${hashHits.slice(0, 2).map(x => x.name).join(' and ')} are files ${hashHits[0].list} knows as malware: their fingerprints (the SHA-256 of their bytes) are on the list. The files themselves were sent nowhere.` }] : []),
        ...knownFileSigns(att.sha256s || [], knownFiles, hashHits),
        // A look-alike of the organization's domain that the look-alike watch found registered (0.5.36):
        // ctx.lookalikes, domain → 'strong' (new, or marked a threat) or 'weak' (there before the watch).
        ...safe(() => watchedLookalikeSigns(E, facts, judged, ctx.lookalikes)),
        // (0.6.32) The organization's own domain written inside another domain, and a hidden decoy link.
        ...safe(() => orgDomainInsideSigns(E, facts, judged, ctx.orgDomains || [])),
        ...safe(() => hiddenDecoyLinkSigns(E, judged, facts, verified)),
        // (0.6.111) Links followed (Settings → Policy → Follow links): where they led, for the reader of the record.
        ...(followed.length ? [{ weight: 0, kind: 'links-followed', text: `Link${followed.length === 1 ? '' : 's'} followed through ${followed.length === 1 ? 'its' : 'their'} redirects to see where ${followed.length === 1 ? 'it leads' : 'they lead'} (Settings → Policy → Follow links): ${followed.slice(0, 3).map(f => `${f.from} → ${f.to}`).join('; ')}. The destination was checked like any link; no page was run${followed.some(f => f.page) ? ' (a page\'s own redirect was read from its text, as 0.6.135 does with All links)' : ''}.${followed.some(f => f.tracker) ? ' A mail service\'s click tracker whose text shows another site was followed too (0.6.219), so its click was counted.' : ''}` }] : []),
        // (0.6.111) A link to a Google Apps Script web app (anyone's, on Google's own address).
        ...safe(() => appsScriptSigns(judged, ctx.orgDomains || [])),
        // (0.6.87) A look-alike of a company that mails you (src/correspondents.js): ctx.correspondents, the standing keys of
        // the companies with clean mail here. Not for a platform's notification, nor mail from inside.
        // (0.6.188) For a platform's notification, the account it names when that is outside (relayPerson): a look-alike's own
        // Workspace sharing a Drive file was let through, as Google's address was judged instead. Google names the account
        // (verified), but how old its domain is isn't looked up: at most 3, for review.
        ...safe(() => (relay ? (relayPerson ? require('../correspondents').lookalikeSigns(E, relayPerson, [], { keys: ctx.correspondents || null, orgDomains: ctx.orgDomains || [],
            senderAge: null, verified: true, cache: ctx.correspondentCache || null }) : [])
            : inside ? [] : require('../correspondents').lookalikeSigns(E, facts, judged, { keys: ctx.correspondents || null, orgDomains: ctx.orgDomains || [],
            senderAge: typeof net.senderAge === 'number' ? net.senderAge : null, verified, cache: ctx.correspondentCache || null }))),
        // (0.6.184) A school district's domain with a digit for a letter (src/school-lookalike.js): another district's name
        // borrowed for vendor-credit fraud, which neither the look-alike watch nor the companies that mail you cover.
        ...safe(() => (relay ? (relayPerson ? require('../school-lookalike').schoolLookalikeSigns(E, relayPerson, { orgDomains: ctx.orgDomains || [],
            keys: ctx.correspondents || null, senderAge: null, verified: true, bodyText }) : [])
            : inside ? [] : require('../school-lookalike').schoolLookalikeSigns(E, facts, { orgDomains: ctx.orgDomains || [],
            keys: ctx.correspondents || null, senderAge: typeof net.senderAge === 'number' ? net.senderAge : null, verified, bodyText })))
    ];
    // (0.6.220) The math-letters sign once an email: the subject's, or else the text's.
    { const m = signals.filter(x => x && x.kind === 'math-letters'); for (const x of m.slice(1)) signals.splice(signals.indexOf(x), 1); }
    // A colleague's name with a title or the organization's name added ("Misty Samplefield, Principal", "Misty
    // Samplefield - Maple Schools"), which impersonators write and the exact match misses (0.5.43).
    if (!relay) safe(() => colleagueWithTitle(E, facts, signals, ctx));
    // A colleague's name on an outside address counts only when the email claims to be from inside (0.5.43).
    safe(() => colleagueInContext(E, facts, signals, ctx, bodyText));
    if (!relay) safe(() => selfPersonalNote(E, facts, signals, ctx));
    // (0.6.19) A partner's name for a brand's program counts again when the sender's domain is new; signs that count
    // only together with others; and padded list mail, which is spam rather than phishing.
    safe(() => partnerNameInContext(signals));
    // (0.6.20) A brand's name on an established company's own domain that sends about the brand's product it runs.
    safe(() => establishedSenderInContext(E, facts, judged, signals, verified));
    // (0.6.199) Whose number a "call this number" email gives (src/engine/phones.js): a known one (a company's own support line,
    // or Settings → Sender lists → Known phone numbers: ctx.knownPhones) makes the callback signs count 0; one the FTC's Do
    // Not Call complaints named (ctx.reportedPhone, src/intel/ftc.js) adds a sign.
    safe(() => require('./phones').phoneContext(signals, { subject: facts.subject, bodyText, attachmentText: att.attachmentText || '', pictureText: att.pictureText || '',
        known: ctx.knownPhones || null, reported: ctx.reportedPhone || null, learned: ctx.learnedPhones || null, verified,
        senderDomain: ctx.learnedPhones ? require('../standing').senderDomain(E, facts, ctx.orgDomains || []) : null }));
    // (0.6.275) Signs for tricks the other checks let through (src/engine/gap-signs.js); raises a free-mail account's request.
    const gapSigns = safe(() => require('./gap-signs').gapSigns(E, facts, judged, { ctx, inside, verified, relay, bodyText: kwBody, subject: kwSubject, attachmentText: att.attachmentText || '', signals, impersonator: IMPERSONATOR_RE }));
    signals.push(...gapSigns);
    const spam = safeOne(() => signsNeedingCompany(signals, facts, inside, { verified, senderAge: net.senderAge }));
    const base = { status: ctx.trusted ? 'trusted' : 'clean', reasons: [], move: false };
    const verdict = E.applyEmailSignals(base, signals) || base;
    // (0.6.161) The landing pages' signs come after the verdict (weight 0: nothing they say judges the email).
    signals.push(...safe(() => landingSigns(landing)));
    // (0.6.162) And the sender's mail records' (bimi-vmc, sender-no-mx): weight 0, nothing they say judges the email.
    signals.push(...safe(() => require('../intel/mailrecords').mailRecordSigns(mailRecords)));
    // What confirms it from outside the email's own text: a link a security service blocks or a
    // phishing list has, a sender on a list or blocked, a brand-new look-alike sender domain, a sender or
    // reply address the look-alike watch found newly registered, or Gmail's DMARC check failing. Rules
    // (flagged) plus one of these is "strong" evidence (the brakes never hold it).
    const SENDER_CONFIRMS = new Set(['scam-sender-list', 'sender-domain-blocked', 'sender-domain-listed', 'young-lookalike-sender']);
    const WATCH_CONFIRMS = new Set(['watched-lookalike-sender', 'watched-lookalike-reply-to']);
    const confirmedBy = [
        signals.some(s => WATCH_CONFIRMS.has(s.kind)) ? 'the sender or the reply address is a newly registered look-alike of your domain' : '',
        // (0.6.87) a sender's domain registered under 180 days ago, one small change away from a company that mails you
        signals.some(s => s.kind === 'correspondent-lookalike' && s.weight >= 5 && /was registered \d+ days ago/.test(String(s.text))) ? 'the sender\'s domain is a newly registered look-alike of a company that mails you' : '',
        // (0.6.184) a sender's domain registered under 180 days ago, a school district's name with a digit for a letter
        signals.some(s => s.kind === 'school-lookalike' && /was registered \d+ days ago/.test(String(s.text))) ? 'the sender\'s domain is a newly registered school district look-alike' : '',
        judged.some(j => j.network && j.severity === 'danger') ? 'a link is blocked or on a phishing list' : '',
        // (0.6.217) an attachment's fingerprint on the known-malware list
        hashHits.length ? 'an attached file is on a malware list' : '',
        net.signals.some(s => SENDER_CONFIRMS.has(s.kind)) ? 'the sender is on a list, blocked, or a new look-alike' : '',
        facts.auth && facts.auth.dmarc === 'fail' ? 'Gmail\'s DMARC check failed' : ''
    ].filter(Boolean);

    // (0.6.121) A Google Classroom notification about someone of yours (Settings → Google Classroom: your teachers' and
    // students' groups, your allowed domains), Gmail confirming Google sent it: your organization's, for the AI ("from …
    // (your organization)", not "outside your organization", which made genuine Classroom notifications read as phishing)
    // and for the policy (the AI's score alone never moves it, as for staff mail). Every check still reads it.
    const classroomInside = !!(relay && relay.classroom && verified && N.classroomPersonInside(E, relay, ctx.classroom || null));
    // (0.6.136) Likewise a Google share or other Google notification (Drive, Docs, Sheets, Forms, Calendar) that one of your
    // own people sent: Gmail confirmed Google sent it (DMARC), and the person's account Google names in it (the Reply-To it
    // sets, or "Name (address)" in its text) is one of your domains, and in your directory when the directory is known. It
    // is a colleague's share in every way; told "a colleague's name on an outside address", the AI scored such shares 98%
    // and its score alone moved them. Every rule check still reads it (another staff member's name on the account too).
    const shareInside = !classroomInside && N.googleShareInside(relay, { verified, staff: ctx.staff || null,
        nameKnown: (nm) => !!(ctx.colleagues && ctx.colleagues.size && ctx.colleagues.has(E.colleagueNameHash(nm))) });
    const notifInside = classroomInside || shareInside;
    // (0.6.218) Inside only on what the sender can write (an address in the notification's text, or a display name: identityClaimed):
    // still inside for the policy, but the AI reads it (a forged "Name (address)" in a comment made it pass unread).
    const notifClaimed = notifInside && N.identityClaimed(relay);
    // The model reads what the extension gives it for an opened email (modelInputParts in ai.js).
    // (0.6.230) The sender's name, the subject, the links' text and the attachments' and pictures' text without the service's
    // own fact phrases ("(your organization)", "sender check: dmarc pass"…): written there, they gave the AI a second, made-up
    // set of facts (ai-guard.js). Ordinary text is given unchanged.
    // (0.6.254) Input format 5 (phish-tiny 0.33.0) does this itself (senderText in vendor/spruce/ai.js), the way the model was
    // trained: a format-5 model is given the texts as the email has them. ai-guard.js's neutralize stays for an older model.
    const G = require('./ai-guard');
    const NZ = modelFormat >= 5 ? (t) => (t == null ? '' : String(t)) : G.neutralize;
    const aiFacts = {
        subject: NZ(facts.subject), senderName: NZ(facts.senderName, { name: true }), senderAddress: facts.senderAddress,
        org: (ctx.orgDomains || []).length ? (ownAddress || notifInside ? 'inside' : 'outside') : undefined,
        auth: facts.auth ? { dmarc: facts.auth.dmarc, spf: facts.auth.spf || undefined, dkim: facts.auth.dkim || undefined } : null,
        // Input format 2 (phish-tiny 0.16.0; a format-1 model doesn't read them): what the sender checks found,
        // so the model judges the words in context. Who the sender's name claims to be and whether the domain
        // is theirs, a look-alike domain, a colleague's name on an outside address (the same checks as
        // nameAddressSigns); the Reply-To domains that aren't the sender's; the attached files' kinds (their
        // endings and types, never their names; pictures inside the email aren't attachments).
        // (0.6.88) The public records the rule checks read (ownership: the sender's domain proven the brand's company) count
        // here too: the AI was told "the domain is not Adobe's" for adobesign.com when the rules knew better.
        // (0.6.133) Not "a colleague's name but the address is outside" for a Classroom notification about one of your
        // teachers or students (classroomInside): Google writes that person's name on its own address, as it always does.
        // Told it beside "(your organization)", the AI scored a teacher's assignment 99%; without it, 43%.
        identity: safeOne(() => { const id = E.aiSenderIdentity(facts.senderName, facts.senderAddress, { own: ctx.orgDomains || [], colleagues: ctx.colleagues || null, ownership, dmarcPassFor: facts.auth && facts.auth.dmarc === 'pass' ? (facts.auth.headerFrom || '') : '', brandSenders: ctx.brandSenders || null }); return id && notifInside && id.colleague ? Object.assign({}, id, { colleague: false }) : id; }),
        replyTo: safeOne(() => E.aiReplyToDomains(facts.replyTo || [], facts.senderAddress)) || [],
        attachments: safeOne(() => E.aiAttachmentFacts((facts.attachmentFiles || facts.attachments || []).filter(a => !a.inline))) || [],
        links: aiLinkChoice(judged.filter(ownLink)).map(j => ({ text: NZ(j.text), host: hostOf(j.url), destHost: j.finalUrl && hostOf(j.finalUrl) !== hostOf(j.url) ? hostOf(j.finalUrl) : '', finding: j.severity ? j.reason : '' })),
        // (0.5.55) At most 8,000 characters: a longer text keeps its first 6,000 and its last 2,000, since the model
        // (since phish-tiny 0.20.0) reads a long email's start and its end.
        bodyText: (t => t.length > 8000 ? `${t.slice(0, 6000)}\n${t.slice(-2000)}` : t)(String(bodyText || '')),
        recipient: mailbox.split('@')[0] || '',
        layout: facts.layout || [],
        mailChecks: headerSigns.map(s => s.kind).filter(Boolean)
    };
    // (0.6.56) A Reply-To domain public records prove the sender's own company's (ownership.js sameOwner:
    // synchronyfinancial.com for synchronybank.com), from a sender Gmail confirmed: not "replies go elsewhere" for the AI;
    // one note. And a brand's name the rules accepted as that company writing about its own product
    // (establishedSenderInContext: "PayPal Credit" from the bank that issues it) isn't given to the AI as an imitation.
    if (verified && aiFacts.replyTo.length && ctx.intel && ctx.intel.ownership && ctx.intel.ownership.sameOwner) {
        const senderDom = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
        const keep = [];
        for (const d of aiFacts.replyTo.slice(0, 3)) {
            let timer;
            const late = new Promise(r => { timer = setTimeout(() => r(null), OWNERSHIP_WAIT_MS); });
            const p = await Promise.race([ctx.intel.ownership.sameOwner(senderDom, d), late]).catch(() => null).finally(() => clearTimeout(timer));
            if (p && p.state === 'owned') signals.push({ weight: 0, kind: 'same-owner-reply-to', text: `Replies go to ${d}, which belongs to the same company as the sender's domain, as public records prove (${p.how}). Not counted.` });
            else keep.push(d);
        }
        aiFacts.replyTo = keep.concat(aiFacts.replyTo.slice(3));
    }
    // (0.6.85) What the service knows beyond the email's text (src/context-facts.js): for the next input format (format 4);
    // a format-3 model doesn't read aiFacts.extra, so nothing it decides changes. The documents' and pictures' words only go
    // to the retraining export (aiFacts, with keepAiFacts); the record keeps the rest (extraFacts: labels and counts).
    const linkUrls = [...new Set(judged.flatMap(j => [j.url, j.finalUrl]).filter(Boolean))].slice(0, 80);
    // (0.6.134) The sites a followed link passed through on the way (for the re-check index: pipeline.js).
    const followedVia = [...new Set(judged.flatMap(j => (j.followed && j.followed.via) || []))].slice(0, 12);
    let historyRecord = null;   // (0.6.245) the sender's history as known now, given to the AI or not (aiFacts5.history)
    const extraFacts = safeOne(() => {
        const CF = require('../context-facts');
        // (what the caller already knew wins: the retraining export passes the facts as they were on arrival)
        const out = CF.checkFacts(E, facts, { linkUrls }, { standingDoc: ctx.standingDoc, firstSeenAt: ctx.firstSeenAt, now: ctx.now || Date.now(), senderAge: net.senderAge, historySince: ctx.historySince, gmailHistory: ctx.gmailHistory || null });
        historyRecord = out.historyRecord || null;
        for (const [k, v] of Object.entries(ctx.extraFacts || {})) if (v !== null && v !== undefined) out[k] = v;
        if (!out.route) out.route = signals.filter(x => x && /^(route-|dkim-)/.test(String(x.kind || ''))).map(x => x.kind);
        return CF.cleanContext(out);
    });
    aiFacts.extra = Object.assign({}, extraFacts || {}, ctx.keepAiFacts || modelFormat >= 4 ? { attachmentText: NZ(att.attachmentText || ''), pictureText: NZ(aiPictures ? (att.pictureTextAi != null ? att.pictureTextAi : att.pictureText) || '' : '') } : {});
    // (0.6.283) Input format 6 (phish-tiny 0.34.0) reads two facts the service has recorded since 0.6.273-0.6.275 (aiFacts5),
    // in its "found:" line (vendor/spruce/ai.js foundLine): whether a DMARC failure is the sender's usual one, and which of
    // the newer signs fired. The same values as aiFacts5 below, the ones the model was trained on; an older model never
    // gets them.
    const dmarcUsual = dmarcSetup ? !!dmarcHabit : null;
    const gapKinds = [...new Set(signals.filter(x => x && x.weight > 0 && (GAP_KINDS.has(x.kind) || x.qrLure || (x.kind === 'high-risk-request' && x.raisedFrom !== undefined))).map(x => x.qrLure ? 'qr-lure' : x.kind === 'high-risk-request' ? 'free-mail-request' : x.kind))].sort();
    if (modelFormat >= 6) {
        if (typeof dmarcUsual === 'boolean') aiFacts.extra.dmarcUsual = dmarcUsual;
        if (gapKinds.length) aiFacts.extra.gapSigns = gapKinds;
    }
    // (0.6.88) A platform's notification proven by Gmail (DMARC passing for the platform's own domain: notifications.js), whose
    // name claims the platform's company ("Adobe Acrobat Sign" from adobesign.com): the domain is that company's, for the AI.
    if (relay && aiFacts.identity && aiFacts.identity.brand && aiFacts.identity.owner !== 'yes') {
        const p = (N.PLATFORMS || []).find(x => x.name === relay.platform);
        if (p && p.owner === aiFacts.identity.brand) aiFacts.identity = Object.assign({}, aiFacts.identity, { owner: 'yes' });
    }
    if (aiFacts.identity && signals.some(s => s && s.kind === 'brand-name-likely' && s.weight === 0 && /counts as that company writing about a product it runs/.test(String(s.text || '')))) aiFacts.identity = null;
    // The model was trained on English only: on an email clearly in another language its score means little,
    // so it gives none, and says why (the rule checks above don't depend on the language).
    const language = detectLanguage(`${facts.subject}\n${facts.visibleText}`);
    let ai = null;
    if ((inside || (notifInside && !notifClaimed)) && !ctx.aiInside) {
        // Mail from inside the organization (your domains, DMARC passing) isn't read by the AI unless the
        // policy says so (AI_SCANS_INSIDE): the rules above (its links, headers and the rest) read it.
        // (0.6.124) Nor a Google Classroom notification about one of your teachers or students (classroomInside): inside
        // mail in every way. Its sign-in links and a colleague's name on Google's address read like phishing to the AI.
        // (0.6.136) Nor a Google share from one of your people (shareInside).
        ai = { probability: null, skipped: inside ? 'inside' : classroomInside ? 'classroom' : 'share', model: `${E.modelInfo.name} ${E.modelInfo.version}` };
    } else if (providerBounce(E, facts, verified)) {
        // (0.6.22) A delivery report from a mail provider's own mail system: the AI reads its failure wording as a
        // lure. The rule checks read it as usual (the returned copy's links and attachments too).
        ai = { probability: null, skipped: 'bounce', model: `${E.modelInfo.name} ${E.modelInfo.version}` };
    } else if (!language.english) {
        ai = { probability: null, skipped: 'language', language: language.name, model: `${E.modelInfo.name} ${E.modelInfo.version}` };
    } else {
        try {
            const r = await E.model.analyze(aiFacts);
            // (0.6.55) spam: P(spam), a business's bulk marketing (wanted or not) that isn't phishing; null from a model
            // without a spam answer. The policy's spam rules read it (policy.js aiSpamOf).
            ai = { probability: r.probability, spam: typeof r.spam === 'number' ? r.spam : null, reasons: r.reasons.map(x => ({ sentence: x.sentence, facts: !!x.facts })), model: `${r.model} ${r.version}` };
        } catch (e) {
            ai = { probability: null, error: String(e && e.message || e), model: `${E.modelInfo.name} ${E.modelInfo.version}` };
        }
    }
    return {
        // (0.6.189) Pictures shown in the email left unread for QR codes in this pass (analyze reads them when it matters).
        ...(att.deferred ? { picturesDeferred: att.deferred } : {}),
        status: verdict.status,
        score: typeof verdict.score === 'number' ? verdict.score : signals.reduce((a, s) => a + (s.weight || 0), 0),
        // (0.6.94) the staff account a colleague's name was used on, for Mark safe (Accounts that send under staff names)
        signals: signals.map(s => Object.assign({ weight: s.weight, kind: s.kind || null, text: s.text }, s.kind === 'inside-name-mismatch' && s.address ? { address: s.address } : {})),
        links: judged.filter(j => j.severity).slice(0, 20).map(j => ({ url: j.url.slice(0, 300), finalUrl: String(j.finalUrl || '').slice(0, 300), severity: j.severity, reason: j.reason, from: j.from || undefined })),
        linkCount: judged.length,
        // (0.6.106) The registrable domains of every link (not only the flagged ones): a campaign dismissal keeps those
        // of its copies and covers a later copy only when all of its links go to them (pipeline.js releasedCovers).
        linkDomains: [...new Set(judged.flatMap(j => [linkDomain(E, j.url), linkDomain(E, j.finalUrl || j.url)]).filter(Boolean))].slice(0, 100),
        // (0.6.181) And the pages on sites where anyone can make one (docs.google.com, a file share): a dismissal of a campaign
        // that linked one Google document covered a later copy linking any other page on google.com. One-way keys only.
        linkPages: [...new Set(judged.flatMap(j => [j.url, j.finalUrl || j.url]).map(u => openPageKey(E, u)).filter(Boolean))].slice(0, 100),
        // (0.6.108) Whether linkDomains holds every link's domain: not when links were left out (the reader's room, the
        // judging cap, more than 100 domains) or a file couldn't be read; inline pictures past the reading limit don't count, as for the training match). A dismissal never covers a copy whose list isn't whole.
        linkDomainsComplete: !facts.linksTruncated && (facts.links || []).length <= MAX_LINKS && att.links.length <= MAX_LINKS && !((att.skipped || 0) - (att.skippedPictures || 0))
            && new Set(judged.flatMap(j => [linkDomain(E, j.url), linkDomain(E, j.finalUrl || j.url)]).filter(Boolean)).size <= 100,
        // Every link's address and where it leads (in memory only): the re-check index (src/recheck.js).
        linkUrls,
        // (0.6.217) The attached files' fingerprints (in memory only): the re-check index, so a file MalwareBazaar lists
        // later finds the email it came in.
        ...((att.sha256s || []).length ? { attachmentShas: att.sha256s.map(a => a.sha256) } : {}),
        ...(followedVia.length ? { followedVia } : {}),
        // (0.6.85) The facts for the AI's next input format, never content (src/context-facts.js cleanContext).
        extraFacts: extraFacts || null,
        // What the attachment checks found (0.5.34): file names and what was in them (a host, a sign), no content.
        attachmentFindings: att.found, attachmentsSkipped: att.skipped || 0,
        checks: net.checks,
        // (0.6.145) The server that delivered it to Gmail, and the lists it is on (src/engine/route.js).
        route: route.server ? { server: route.server.name || '', ip: route.server.ip, listed: routeLook.found } : null,
        // (0.6.161) Facts recorded for a future input format (src/context-facts.js facts5Of): read by no model today.
        aiFacts5: safeOne(() => require('../context-facts').facts5Of({ landing, signals, routeServer: route.server, routeFound: routeLook.found, inside, senderMx: mailRecords && mailRecords.sender ? mailRecords.sender.mail : null,
            // (0.6.245) The sender's history when judged (given to the AI or not, and why not), and the reader's own name on it
            history: require('../context-facts').historyRecordOf(historyRecord, { inside, verified: !!(facts.auth && facts.auth.dmarc === 'pass') }),
            selfName: inside || relay ? null : signals.some(x => x && x.kind === 'self-personal'),
            // (0.6.273) The sender's usual DMARC failure: true (matched, counted lightly), false (this kind of failure, no habit yet)
            dmarcUsual,
            // (0.6.275) The newer signs that fired, by kind (with the raised free-mail request), for the next format
            gapSigns: gapKinds })),
        // (0.6.162) The sender's mail records as looked up (src/intel/mailrecords.js cleanMailRecords): domains and yes/no answers.
        mailRecords: mailRecords ? safeOne(() => require('../intel/mailrecords').cleanMailRecords(mailRecords)) : null,
        inside,
        ownAddress,
        verified,
        // (0.6.40) A platform's notification (a share, an invitation): DMARC confirms the platform, not the person behind it.
        platformNote: relay ? true : undefined,
        senderAddress: String(facts.senderAddress || '').toLowerCase().slice(0, 320),   // (0.6.108) for a campaign dismissal (releasedCovers)
        confirmedBy,
        strong: verdict.status === 'flagged' && confirmedBy.length > 0,
        classroomInside: classroomInside || undefined,
        // (0.6.136) A Google share or notification sent by one of your people: inside mail for the policy, as classroomInside.
        shareInside: shareInside || undefined,
        // (0.6.218) …and that only on what its sender can write: the AI read it (policy.js says so when it scores high)
        insideClaimed: notifClaimed || undefined,
        // (0.6.171) Verified only by a DMARC exception whose proof is a shared sending service's (anyone with an account there
        // can make it): no remembered, campaign or near-copy answer carries to it (pipeline.js), as no allowlist does.
        sharedProof: !!(facts.auth && facts.auth.dmarcException && facts.auth.dmarcException.shared) || undefined,
        // (0.6.109) From the reader's own name on a verified personal account (colleagueInContext): policy.js never moves it on
        // the checks alone.
        selfPersonal: signals.some(x => x && x.kind === 'self-personal') || undefined,
        // (0.6.59; 0.6.65 Settings → Policy → Skip review) What policy.js strictWhy reads: Gmail's DMARC result for the sender
        // ('fail'; 'missing' when Gmail checked the email but confirmed no DMARC policy; null when it passed or Gmail's check
        // isn't there), forged headers (a forged message ID, Received lines copied from other emails, From or Subject
        // repeated), spam headers (another mail system's spam flag, a bulk mailer's unfilled placeholders, a home-made mailer
        // pointing at its own computer), the sender on a threat list or blocked, and a link flagged dangerous.
        strictSigns: {
            dmarc: !facts.auth ? null : facts.auth.dmarc === 'fail' ? 'fail' : facts.auth.dmarc === 'pass' ? null : 'missing',
            forgedHeaders: [...new Set(signals.filter(s => FORGED_HEADER_KINDS.has(s.kind)).map(s => s.kind))],
            spamHeaders: [...new Set(signals.filter(s => SPAM_HEADER_KINDS.has(s.kind)).map(s => s.kind))],
            senderListed: net.signals.some(s => s.kind === 'scam-sender-list' || s.kind === 'sender-domain-blocked' || s.kind === 'sender-domain-listed'),
            dangerousLinks: judged.some(j => j.severity === 'danger')
        },
        // (0.6.19) Spam, not phishing: moved to Spam by the policy (trigger 'spam') when nothing else is wrong.
        spam: spam || undefined,
        // (0.6.158) Adult content or sextortion (src/adult.js): { kind, terms } (the rules' names, never the email's words), or
        // undefined. policy.js moves it from outside the organization, whatever the sender check says; flags it from inside.
        adult: adultTextOf() || undefined,
        ai,
        language: { code: language.code, name: language.name, english: language.english },
        // Only for the retraining export (src/training.js), which takes the people out: never stored.
        aiFacts: ctx.keepAiFacts ? aiFacts : undefined
    };
}

// (0.6.115) Two tricks of the picture-only lure (a fake invoice with a number to call):
//   - its message is many picture pieces (at least SLICE_SIGN_MIN inline pictures of one width, attachments.js sliceGroup)
//     and no text: filters that read text see nothing, and no one picture looks like a lure. 2; 3 from a personal account.
//   - a file attached under the reader's own name ("<First> <Last>.pdf", or their address's name): made for each target to
//     look addressed and expected. 3 from a personal account or a sender Gmail couldn't confirm; 1 from a company Gmail
//     confirmed (payslips and reports are named after their reader too: it counts only with other signs).
// Never for mail from inside or a platform's notification for a person.
const SLICE_SIGN_MIN = 5;
function pictureTrickSigns(E, facts, att, { mailbox = '', verified = false, thread = false } = {}) {
    const out = [];
    const domain = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
    let personal = false;
    try { personal = E.isPersonalMailDomain(domain); } catch (e) { personal = false; }
    // (0.6.118) No text at all: nothing written, nothing quoted, not an answer in a real conversation.
    const noText = !thread && String(facts.visibleText || '').replace(/\s+/g, '').length < 60 && String(facts.quotedText || '').replace(/\s+/g, '').length < 60;
    const n = Number(att && att.slices) || 0;
    if (noText && n >= SLICE_SIGN_MIN) {
        out.push({ weight: personal ? 3 : 2, kind: 'sliced-picture-body', text: `Its message is ${n} picture pieces and no text${att.pictureText ? ' (put back together and read as one picture for these checks)' : ''}: a way to keep its words away from filters that only read text. Real companies' mail isn't cut up like this.` });
    }
    const file = fileForReader(facts, mailbox);
    if (file) out.push({ weight: personal || !verified ? 3 : 1, kind: 'file-named-for-reader', text: `It attaches a file named after you (${file.slice(0, 80)})${personal ? `, from a personal account (${domain})` : !verified ? ' from a sender Gmail couldn\'t confirm' : ''}: lures are made for each target to look addressed and expected. Don't open it unless you expected it.` });
    return out;
}
// The name of an attached file (not a picture in the email) that carries the reader's name: both words of their name in
// the To line, or their address's name (5 letters or more), or ''.
function fileForReader(facts, mailbox) {
    const box = String(mailbox || '').toLowerCase();
    const local = box.split('@')[0] || '';
    const flat = (s) => String(s || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '');
    const wordsOf = (s) => String(s || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').split(/[^a-z0-9]+/).filter(Boolean);
    const to = ((facts.people && facts.people.to) || []).find(p => String(p.address || '').toLowerCase() === box);
    const nameWords = wordsOf(to && to.name).filter(w => w.length >= 3);
    for (const a of facts.attachmentFiles || []) {
        if (!a || a.inline || !a.name) continue;
        const base = String(a.name).replace(/\.[a-z0-9]{1,5}$/i, '');
        const words = wordsOf(base);
        if (nameWords.length >= 2 && nameWords.every(w => words.includes(w))) return a.name;
        if (flat(local).length >= 5 && flat(base).includes(flat(local))) return a.name;
    }
    return '';
}

// (0.6.111) Google Apps Script web apps: script.google.com/macros/s/…/exec (and /a/macros/<domain>/s/… for a Workspace
// account's), and script.googleusercontent.com/macros/echo, the address one answers from. Anyone with a Google account can
// publish one on Google's own address, so the link checks, which trust google.com, never doubted it, and phishing pages
// use them to collect passwords and form answers. 3: suspicious on its own (for review), more with any other sign. Not a
// script of the organization's own Workspace (/a/macros/<your domain>/), which only its own accounts can publish.
const APPS_SCRIPT_PATH = /^\/(?:a\/macros\/([^/]+)\/|a\/([^/]+)\/macros\/|macros\/)(?:u\/\d+\/)?s\//i;
function appsScriptOf(url, orgDomains) {
    let u;
    try { u = new URL(url); } catch (e) { return null; }
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (host === 'script.googleusercontent.com') return /^\/macros\//i.test(u.pathname) ? 'script.googleusercontent.com/macros' : null;
    if (host !== 'script.google.com') return null;
    const m = APPS_SCRIPT_PATH.exec(u.pathname);
    if (!m) return null;
    const owner = String(m[1] || m[2] || '').toLowerCase();
    if (owner && (orgDomains || []).some(o => owner === String(o).toLowerCase() || owner.endsWith(`.${String(o).toLowerCase()}`))) return null;
    return 'script.google.com/macros';
}
function appsScriptSigns(judged, orgDomains) {
    const hits = [...new Set(judged.map(j => appsScriptOf(j.finalUrl || j.url, orgDomains) || appsScriptOf(j.url, orgDomains)).filter(Boolean))];
    if (!hits.length) return [];
    return [{ weight: 3, kind: 'apps-script-link', text: `It links to a Google Apps Script web app (${hits[0]}/…): anyone with a Google account can publish one on Google's own address, and phishing pages use them to collect passwords and form answers. Open it only if you expected it from someone you know.` }];
}

// colleagueInContext: a colleague's name on an outside address (the engine's nameAddressSigns, 3) counts only
// when something in the email claims to be from inside the organization (0.5.43). People share names: a vendor's Misty
// Smith writing from her company's own address with a greeting is no impersonation. It counts when it is
// written from a personal email account, from an address imitating the organization's domain or a
// brand-new domain, with Gmail's sender check failing, with replies going elsewhere, with a title or the
// organization's name in the sender's name, or asking what an impersonator asks (a favor, a phone number,
// gift cards, payment or payroll details, codes or passwords). Otherwise it stays, with no weight, saying
// why it doesn't count. Changes signals in place.
const COLLEAGUE_SIGN = 'The sender uses the name of someone in your organization, but writes from an outside address';
const INSIDE_TITLE_RE = /\b(superintendent|principal|director|coordinator|supervisor|chief|cfo|ceo|coo|president|treasurer|business office|finance|payroll|human resources|hr|board (?:member|chair)|dean|head of|manager|administrator)\b/i;
const IMPERSONATOR_RE = /\b(are you (?:available|around|free|at your desk)|quick (?:favou?r|task|request|question)|i(?:'m| am) (?:in a meeting|on a call|in a conference|travel+ing|busy right now)|can'?t (?:talk|take (?:a )?calls?)|text me|(?:cell|mobile|personal) (?:phone )?(?:number|no\.?)|gift ?cards?|itunes cards?|google play cards?|direct deposit|payroll|bank (?:details|account|information)|wire (?:transfer|the funds)|w-?2s?|keep (?:this|it) (?:confidential|between us)|discreet)\b/i;
// colleagueWithTitle: when the exact name check found no colleague, the name before a title or the organization's
// name ("Misty Samplefield, Principal") is compared again; a colleague's adds the same sign (3), which
// colleagueInContext then weighs like any other.
function colleagueWithTitle(E, facts, signals, ctx) {
    if (!ctx.colleagues || !ctx.colleagues.size || signals.some(s => s && typeof s.text === 'string' && s.text.startsWith(COLLEAGUE_SIGN))) return;
    const name = String(facts.senderName || '').replace(/["']/g, '').trim();
    const domain = String(facts.senderAddress || '').split('@')[1] || '';
    if (!name || !domain || (ctx.orgDomains || []).some(o => E.isOwnDomain(domain.toLowerCase(), o))) return;
    // The name before " - ", " | ", " (", or before ", <a title>" (a comma alone is "Last, First").
    const parts = [name.split(/\s+[-–—|]\s+|\s*\(/)[0], name.replace(new RegExp(`,\\s*(?:${INSIDE_TITLE_RE.source.replace(/^\\b\(|\)\\b$/g, '')}).*$`, 'i'), '')]
        .map(x => x.trim()).filter(x => x && x !== name && x.split(/\s+/).length >= 2);
    if (parts.some(p => ctx.colleagues.has(E.colleagueNameHash(p)))) signals.push({ weight: 3, text: `${COLLEAGUE_SIGN} (${String(facts.senderAddress).slice(0, 120)}).` });
}
// (At most 3 of the reasons are named in the sign's text.)
// (0.6.127) The reader's own name: the whole name as the directory has it (ctx.selfNameHash), or (as staff-names.js does for
// inside mail, 0.6.114) a shorter form that keeps the given name: a middle name or a second surname left out ("Avery
// Madeup" for "Avery Testwood Madeup"). Personal accounts are often made under the shorter name.
function ownName(E, name, ctx = {}) {
    if (!name) return false;
    if (ctx.selfNameHash && E.colleagueNameHash(name) === ctx.selfNameHash) return true;
    const forms = ctx.staff && ctx.staff.own && ctx.mailbox ? ctx.staff.own.get(String(ctx.mailbox).toLowerCase()) : null;
    return !!(forms && forms.has(StaffNames.staffNameHash(name)));
}
// (0.6.127) The reader's own name on a personal account Gmail verified, replies not going elsewhere, when the colleague
// sign didn't fire (the name is only a shorter form of the directory's, which isn't counted as a colleague's): the same
// note as colleagueInContext's, so the policy's rule (never moved on the checks alone, at most left for review) applies.
function selfPersonalNote(E, facts, signals, ctx) {
    if (signals.some(s => s && /^self-personal/.test(String(s.kind || '')))) return;
    const address = String(facts.senderAddress || ''), domain = address.slice(address.lastIndexOf('@') + 1).toLowerCase();
    if (!E.isPersonalMailDomain(domain) || !ownName(E, String(facts.senderName || ''), ctx)) return;
    const auth = facts.auth || null;
    if (!auth || auth.dmarc !== 'pass') return;
    const org = (ctx.orgDomains || []).map(d => String(d).toLowerCase());
    const at = (a) => String(a || '').slice(String(a || '').lastIndexOf('@') + 1).toLowerCase();
    if ((facts.replyTo || []).some(a => at(a) && at(a) !== domain && !org.some(o => at(a) === o || at(a).endsWith(`.${o}`)))) return;
    signals.push({ kind: 'self-personal', weight: 0, text: `The sender has the reader's own name and writes from a personal email account (${address.slice(0, 120)}) that Gmail verified: people send themselves files and pictures from home, so it doesn't count. The checks alone never move such an email; at most it is left for review.` });
}
function colleagueInContext(E, facts, signals, ctx, bodyText) {
    const i = signals.findIndex(s => s && typeof s.text === 'string' && s.text.startsWith(COLLEAGUE_SIGN));
    if (i < 0) return;
    const at = (a) => String(a || '').slice(String(a || '').lastIndexOf('@') + 1).toLowerCase();
    const address = String(facts.senderAddress || ''), domain = at(address);
    const org = (ctx.orgDomains || []).map(d => String(d).toLowerCase());
    const name = String(facts.senderName || '');
    const why = [];
    if (E.isPersonalMailDomain(domain)) why.push('from a personal email account');
    // One of the organization's own domains never imitates another of them (0.5.59).
    if (!org.some(o => E.isOwnDomain(domain, o)) && org.some(o => { try { return E.ownDomainLookalike(domain, o); } catch (e) { return false; } })) why.push('from an address imitating your organization\'s domain');
    if (signals.some(s => s && ['young-sender-domain', 'young-lookalike-sender', 'zrd-sender', 'watched-lookalike-sender', 'known-lookalike-sender'].includes(s.kind))) why.push('from a brand-new or look-alike domain');
    if (facts.auth && facts.auth.dmarc === 'fail') why.push('and Gmail\'s sender check failed for it');
    const reply = (facts.replyTo || []).find(a => at(a) && at(a) !== domain && !org.some(o => at(a) === o || at(a).endsWith(`.${o}`)));
    if (reply) why.push(`with replies going to another address (${reply})`);
    // (0.6.285) The organization's name as its name, not a place's: "Maple Ranch Supply" is a shop (gap-signs.js claimsOrgName).
    const claimsOrg = require('./gap-signs').claimsOrgName(name, org.map(o => E.registrableDomain(o) || o).concat(org));
    if (INSIDE_TITLE_RE.test(name) || claimsOrg) why.push(`with a title or your organization's name in the sender's name ("${name.trim().slice(0, 60)}")`);
    let asks = false;
    try { asks = E.highRiskRequestKinds(KT.keywordText(E, bodyText)).length > 0; } catch (e) { asks = false; }
    if (asks || IMPERSONATOR_RE.test(`${facts.subject || ''}\n${bodyText || ''}`)) why.push('asking for what impersonators ask (a favor, a phone number, payment or payroll details, codes or passwords)');
    // (0.6.19) Only the domain resembling the organization's (a local group's domain with the town's name in it): it
    // counts only together with another warning sign (signsNeedingCompany).
    const lookalikeOnly = why.length === 1 && why[0] === 'from an address imitating your organization\'s domain';
    // (0.6.23) Only a personal email account (people write from their own Gmail too): 2, not 3. With a request, a
    // reply address elsewhere, a title, a failed sender check or a new or look-alike domain: 3, as before.
    const personalOnly = why.length === 1 && why[0] === 'from a personal email account';
    // (0.6.99) And a real conversation with this account: the reader wrote in this email's conversation, or someone in the
    // organization wrote to this address before (Gmail's Sent, mailbox-history.js): a student or colleague writing from
    // their own account back and forth, not an impersonator's first approach. 1. Anything more (a request, a title, a
    // reply address elsewhere…) keeps it at 3.
    const th = ctx.extraFacts && ctx.extraFacts.thread;
    const conversing = (th && th.reply && th.readerWrote === true) || !!(ctx.gmailHistory && ctx.gmailHistory.wrote);
    // (0.6.109) The reader's own name, on a personal email account Gmail verified (DMARC passed), replies not going elsewhere:
    // staff send themselves files, pictures and notes from home. Not a colleague's name being borrowed: it doesn't count, and
    // the policy never moves such an email on the checks alone (policy.js decide: suspicious at most, for review). The AI
    // still reads it, and a link on a phishing list or blocked still counts in full.
    const selfName = ownName(E, name, ctx) && E.isPersonalMailDomain(domain);
    // (0.6.110) The same, but Gmail's sender checks failed (DMARC failed, or nothing passed: not DMARC, SPF nor DKIM): someone
    // else wrote that From line. Flagged on its own (5), and moved like any flagged email.
    const auth = facts.auth || null;
    const checksFailed = !!auth && (auth.dmarc === 'fail' || (auth.dmarc !== 'pass' && auth.spf !== 'pass' && auth.dkim !== 'pass'));
    if (selfName && checksFailed) {
        signals[i] = Object.assign({}, signals[i], { kind: 'self-personal-forged', weight: 5, text: `The sender uses the reader's own name on a personal email account (${address.slice(0, 120)}), but Gmail's sender check failed for it${auth.dmarc === 'fail' ? ' (DMARC)' : ' (neither DMARC, SPF nor DKIM passed)'}: someone else wrote this From line.` });
        return;
    }
    const self = selfName && !!auth && auth.dmarc === 'pass' && !reply;
    if (self) {
        signals[i] = Object.assign({}, signals[i], { kind: 'self-personal', weight: 0, text: `The sender has the reader's own name and writes from a personal email account (${address.slice(0, 120)}) that Gmail verified: people send themselves files and pictures from home, so it doesn't count. The checks alone never move such an email; at most it is left for review.` });
        return;
    }
    signals[i] = why.length
        ? Object.assign({}, signals[i], { kind: 'sender-colleague-name', weight: personalOnly ? 0 : 2, needsCompany: lookalikeOnly || undefined, text: `The sender uses the name of someone in your organization, but writes from an outside address (${address.slice(0, 120)}), ${why.slice(0, 3).join('; ')}.${personalOnly ? ' Shown, not counted (0.6.169): on the emails admins answered it was almost always on genuine mail.' : ''}` })
        : Object.assign({}, signals[i], { kind: 'sender-name-shared', weight: 0, text: `The sender has the same name as someone in your organization, writing from ${domain}'s own address. Nothing in the email claims to be from inside your organization, so it doesn't count (people share names).` });
    if (why.length && personalOnly && conversing) signals[i] = Object.assign({}, signals[i], { text: `${signals[i].text} The reader has written back in this conversation (or your organization has written to this address before), so it counts 1.` });
}

// (0.6.32) The organization's domain written inside another domain: maple-schools-example.gmail.net-login.example, or
// maple-schools.example.evil.example, in the sender's address, a reply address or a link the reader sees. Made to
// read as the organization's own at a glance, and registered by someone else: 5, whichever it is. The forms looked for:
// the whole domain with its dots as hyphens, run together, or followed by another ending; for a domain of three or more
// parts (a school district's name.k12.state.us), also without its last part (name-k12-state).
function orgDomainForms(own) {
    const out = [];
    for (const o of own) {
        const d = String(o || '').toLowerCase();
        if (!d.includes('.')) continue;
        const forms = [d.replace(/\./g, '-'), d.replace(/\./g, '')];
        const parts = d.split('.');
        if (parts.length >= 3) { const head = parts.slice(0, -1); forms.push(head.join('-'), head.join('')); }
        out.push({ own: d, forms: forms.filter(f => f.length >= 8), dotted: `${d}.` });
    }
    return out;
}
function orgDomainInsideSigns(E, facts, judged, own) {
    const forms = orgDomainForms(own);
    if (!forms.length) return [];
    const ours = (h) => own.some(o => h === o || h.endsWith(`.${o}`));
    // A known company's own domain (a school-software tenant named after the district: district-k12.lms.example) never
    // counts; in links only the full domain followed by another ending does (no real service writes it that way).
    const known = (reg) => { try { return !!((E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) || (E.brandOfDomain && E.brandOfDomain(reg)) || (E.companyNameOf && E.companyNameOf(reg))); } catch (e) { return false; } };
    const inside = (host, { dottedOnly = false } = {}) => {
        const h = String(host || '').toLowerCase().replace(/\.$/, '');
        if (!h || ours(h)) return null;
        const reg = E.registrableDomain(h) || h;
        if (known(reg)) return null;
        for (const f of forms) {
            if (h.startsWith(f.dotted) || h.includes(`.${f.dotted}`)) return f.own;
            if (!dottedOnly && f.forms.some(x => h.split('.').some(label => label.includes(x)))) return f.own;
        }
        return null;
    };
    const domainOf = (a) => String(a || '').toLowerCase().split('@')[1] || '';
    const found = [];
    const sender = domainOf(facts.senderAddress);
    if (inside(sender)) found.push(['the sender\'s address', sender, inside(sender)]);
    for (const r of facts.replyTo || []) { const d = domainOf(r); if (d && inside(d)) { found.push(['the reply address', d, inside(d)]); break; } }
    for (const j of judged || []) {
        if (j.hidden) continue;
        // (0.6.174) The site the link goes through as well as the one a decoder read out of it (a claim the sender wrote).
        const h = [hostOf(j.url), hostOf(j.finalUrl || j.url)].find(x => x && inside(x, { dottedOnly: true }));
        if (h) { found.push(['a link', h, inside(h, { dottedOnly: true })]); break; }
    }
    if (!found.length) return [];
    const [where, host, o] = found[0];
    return [{ weight: 5, kind: 'org-domain-inside', text: `${where[0].toUpperCase()}${where.slice(1)} (${host}) writes your organization's domain (${o}) inside someone else's domain (${E.registrableDomain(host) || host}): made to look like yours at a glance.` }];
}
// (0.6.32) A hidden link with no text beside a visible link to the same site: a decoy for link scanners (they follow the
// hidden one; the reader clicks the visible one). Responsive newsletters hide whole blocks, but their links have text.
// (0.6.33) 5, flagged on its own. (0.6.34) Except to the sender's own site with Gmail's DMARC check passing: a brand's
// newsletter can hide an empty link to its own site (a cooking site's did): a note of no weight then. (0.6.41) 5 only to
// another site than the sender's.
function hiddenDecoyLinkSigns(E, judged, facts = {}, verified = false) {
    const reg = (u) => { try { const h = new URL(u).hostname.toLowerCase(); return E.registrableDomain(h) || h; } catch (e) { return ''; } };
    const web = (judged || []).filter(j => /^https?:\/\//i.test(String(j.url || '')));
    const visible = new Set(web.filter(j => ownLink(j) && String(j.text || '').trim()).map(j => reg(j.url)).filter(Boolean));
    // (0.6.177) Every decoy, not only the first: a harmless one written first (to the sender's own site) hid another's sign.
    const decoys = [], sites = new Set();
    for (const j of web) {
        if (!j.hidden || String(j.text || '').trim() || !visible.has(reg(j.url)) || sites.has(reg(j.url))) continue;
        sites.add(reg(j.url)); decoys.push(j);
        if (decoys.length >= 20) break;
    }
    let best = [];
    for (const decoy of decoys) { const s = oneDecoy(decoy); if (s.length && (!best.length || s[0].weight > best[0].weight)) best = s; }
    return best;
    function oneDecoy(decoy) {
        const site = reg(decoy.url);
        const senderDomain = String(facts.senderAddress || '').toLowerCase().split('@')[1] || '';
        const senderReg = E.registrableDomain(senderDomain) || senderDomain;
        // (0.6.41) The full 5 only for a link to another site than the sender's. To the sender's own site: nothing when
        // Gmail's DMARC check passed for the sender's organization (Gmail can name the organization's domain, header.from
        // bookshop.example for mail from e.bookshop.example), else 2 (the failed sender check counts
        // on its own).
        if (site && site === senderReg) {
            const a = facts.auth || {};
            const hf = String(a.headerFrom || '').toLowerCase();
            const orgPass = verified || (a.dmarc === 'pass' && !!hf && (E.registrableDomain(hf) || hf) === senderReg);
            return orgPass ? [{ weight: 0, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site} beside the visible one; that is the sender's own site and Gmail verified the sender, so it isn't counted (newsletters do this).` }]
                : [{ weight: 2, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site} beside the visible one. That is the site the sender's address names, but Gmail couldn't confirm the sender, so it counts a little.` }];
        }
        // (0.6.82) A mailing service's own click tracker (Brevo's sendibm1.com, Klaviyo's…): the service wraps every link of the
        // email through it, the hidden one too, so the hidden link is its tracking, not a decoy. Nothing when Gmail confirmed the
        // sender, else 2 (anyone can send through a mailing service). Before, a district's verified newsletter sent with Brevo
        // was moved as phishing on this alone (5, with "first email" and "from outside").
        let tracker = null;
        try { tracker = E.emailTrackerProvider ? E.emailTrackerProvider(decoy.url) : null; } catch (e) { tracker = null; }
        if (tracker) {
            return verified ? [{ weight: 0, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site}, the click tracking of the mailing service it was sent with (${tracker}); Gmail verified the sender, so it isn't counted.` }]
                : [{ weight: 2, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site}, a mailing service's click tracking (${tracker}); Gmail couldn't confirm the sender, so it counts a little.` }];
        }
        // (0.6.125) Every visible link of the email goes to that same site, and the lookups vouch for it (network.js j.siteAge:
        // clean at Cloudflare Security, not blocked, listed or reported, registered at least 180 days ago): the platform the
        // email was sent with, wrapping every link through its own click tracking (a college's admissions CRM), not a decoy
        // beside a real link. Nothing when Gmail confirmed the sender, else 2. A decoy's point is a hidden link to somewhere
        // else than the reader's; a new or unchecked site still counts 5.
        const visibleOwn = web.filter(j => ownLink(j) && String(j.text || '').trim());
        if (typeof decoy.siteAge === 'number' && visibleOwn.length && visibleOwn.every(j => reg(j.url) === site)) {
            const years = decoy.siteAge >= 730 ? `${Math.floor(decoy.siteAge / 365)} years` : `${decoy.siteAge} days`;
            return verified ? [{ weight: 0, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site}, the site every link of the email goes through (a sending platform's click tracking: registered ${years} ago, not blocked or listed); Gmail verified the sender, so it isn't counted.` }]
                : [{ weight: 2, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site}, the site every link of the email goes through (registered ${years} ago, not blocked or listed); Gmail couldn't confirm the sender, so it counts a little.` }];
        }
        return [{ weight: 1, kind: 'hidden-decoy-link', text: `It hides an invisible, empty link to ${site} beside the visible one, to another site than the sender's: a trick to fool link scanners, but mailing services do it too, so it counts a little (0.6.169: on the emails admins answered it was almost always on genuine mail).` }];
    }
}

// (0.6.19) Signs that count only together with another warning sign. Each alone, with only "it comes from outside"
// and "the first email from this sender" beside it, made ordinary mail suspicious:
//   - hidden-filler: text far below the message after a blank space; newsletters and marketing mail do it too;
//   - a colleague's name on an outside address whose only reason is that the domain resembles the organization's
//     (a local group's domain with the town's name in it: drugfreemaple.example for maple-schools.example);
//   - a colleague copied in at an outside or resembling address.
// Then they keep their text, with no weight, saying why. Hidden filler in list or marketing mail (a List-Unsubscribe or
// List-Id header, Precedence: bulk, or an unsubscribe link) with nothing else wrong is spam, not phishing: returned as
// { why } for the policy, which moves it to Spam (trigger 'spam'); never mail from inside the organization.
// (0.6.27) Nor from an established sender: Gmail verified it (DMARC passed) and its domain is at least a year old
// (ESTABLISHED_SENDER_DAYS; an unknown age doesn't count). Real newsletters pad their emails too, and spam rarely
// comes from a long-held domain that passes the sender check; the email is then left alone, saying why.
const NEEDS_COMPANY = new Set(['hidden-filler', 'colleague-copied-lookalike', 'colleague-copied-outside']);
const CONTEXT_ONLY = new Set(['outside-org', 'first-time']);
// (0.6.275) The signs recorded for the AI's next input format (aiFacts5.gapSigns).
const GAP_KINDS = new Set(['user-page-lure', 'sender-pattern-break', 'link-carries-reader', 'reply-to-personal', 'role-name-outside', 'rtlo-filename', 'calendar-links',
    'it-notice-outside', 'job-scam', 'unverified-urgent-ask', 'qr-lure']);
const ALONE_NOTE = ' Alone it isn\'t counted: nothing else in the email is suspicious.';
const ESTABLISHED_SENDER_DAYS = 365;
const ESTABLISHED_NOTE = ' Not moved as spam either: Gmail verified the sender, and its domain is more than a year old (newsletters do this too).';
function bulkMail(facts) {
    const raw = String(facts.rawForHeaders || '');
    const head = raw.split(/\r?\n\r?\n/)[0] || '';
    if (/^(list-unsubscribe|list-id)[ \t]*:/im.test(head) || /^precedence[ \t]*:[ \t]*(bulk|list)\b/im.test(head)) return true;
    return /\bunsubscribe\b|\bopt[- ]out\b|\bemail preferences\b/i.test(String(facts.visibleText || '').slice(-4000));
}
function signsNeedingCompany(signals, facts, inside, sender = {}) {
    const needs = (s) => !!s && (NEEDS_COMPANY.has(s.kind) || !!s.needsCompany);
    // (0.6.169) Hidden filler counts no points any more, but alone in list or marketing mail it is still spam (below).
    const held = signals.map((s, i) => [s, i]).filter(([s]) => needs(s) && ((s.weight || 0) > 0 || s.kind === 'hidden-filler'));
    if (!held.length) return null;
    if (signals.some(s => s && !needs(s) && !CONTEXT_ONLY.has(s.kind) && (s.weight || 0) > 0)) return null;
    for (const [s, i] of held) signals[i] = Object.assign({}, s, { weight: 0, text: (s.weight || 0) > 0 ? `${s.text}${ALONE_NOTE}` : s.text });
    if (!inside && held.some(([s]) => s.kind === 'hidden-filler') && bulkMail(facts)) {
        if (sender.verified && typeof sender.senderAge === 'number' && sender.senderAge >= ESTABLISHED_SENDER_DAYS) {
            const k = signals.findIndex(s => s && s.kind === 'hidden-filler');
            if (k >= 0) signals[k] = Object.assign({}, signals[k], { text: `${signals[k].text}${ESTABLISHED_NOTE}` });
            return null;
        }
        return { why: 'list or marketing mail that hides a block of unrelated text below the message (a spam trick), with nothing else suspicious' };
    }
    return null;
}
// (0.6.19) A brand's program run by a partner (the engine's brand-partner-name, no weight) whose domain is new or on a
// list: an imitation after all; it counts as the brand's name on another address (5).
const YOUNG_OR_LISTED = new Set(['young-sender-domain', 'young-lookalike-sender', 'zrd-sender', 'sender-domain-listed', 'sender-domain-blocked', 'sender-domain-reported', 'scam-sender-list']);
function partnerNameInContext(signals) {
    const i = signals.findIndex(s => s && s.kind === 'brand-partner-name');
    if (i < 0 || !signals.some(s => s && YOUNG_OR_LISTED.has(s.kind))) return;
    signals[i] = Object.assign({}, signals[i], { weight: 5, text: signals[i].text.replace(/, not ([^.]+) itself\.$/, ', but the sender\'s domain is new or listed, so it counts as $1\'s name on another address.') });
}

// (0.6.20) A brand's name from a domain whose public records show an established company (a corporate registrar
// and one more link: ownership.js 'likely') that isn't the brand's own: the company that runs a product carrying the
// brand's name (a bank issuing a card in the brand's name, "Brand Credit" from the bank's mail domain). Not counted
// when Gmail's DMARC check passed for that domain, every link the reader sees goes back to the sender's own domain,
// no link is flagged, and the domain isn't new or on a list: whoever it is, it is the company writing from and
// linking to its own long-held domain, not someone borrowing the brand to send the reader elsewhere.
function establishedSenderInContext(E, facts, judged, signals, verified) {
    const i = signals.findIndex(s => s && s.kind === 'brand-name-likely');
    if (i < 0) return;
    // (0.6.46) Its domain new or on a list: the full caution again (3), whatever the sender check says.
    if (signals.some(s => s && YOUNG_OR_LISTED.has(s.kind))) { if (signals[i].weight < 3) signals[i] = Object.assign({}, signals[i], { weight: 3 }); return; }
    if (!verified) return;
    const regOf = (h) => { const x = String(h || '').toLowerCase(); try { return E.registrableDomain(x) || x; } catch (e) { return x; } };
    const sender = regOf(String(facts.senderAddress || '').split('@').pop());
    const hostOf = (u) => { try { return new URL(u).hostname; } catch (e) { return ''; } };
    const web = (judged || []).filter(j => ownLink(j) && /^https?:/i.test(String(j.finalUrl || j.url || '')));
    if (!sender || web.some(j => j.severity || regOf(hostOf(j.finalUrl || j.url)) !== sender || regOf(hostOf(j.url)) !== sender)) return;
    const s = signals[i];
    signals[i] = Object.assign({}, s, { weight: 0, text: s.text.replace(/\. Make sure it's really who you expect\.$/, `. It passed its sender check and every link goes back to ${sender}, so it counts as that company writing about a product it runs, not an imitation.`) });
}

// (0.6.22) A delivery report ("Delivery Status Notification (Failure)", "Undeliverable") from a big mail provider's
// own mail system: its mailer-daemon or postmaster address at the provider's domain, Gmail's DMARC check passing for
// that domain, and the email a delivery report as mail systems write them (Content-Type multipart/report;
// report-type=delivery-status, RFC 3464). The AI doesn't score it: it reads "failure", "couldn't be delivered" and a
// returned message as a lure. The rule checks still read it, the returned copy included.
const BOUNCE_PROVIDERS = new Set(['google.com', 'googlemail.com', 'gmail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'aol.com', 'icloud.com', 'me.com']);
function providerBounce(E, facts, verified) {
    if (!verified) return false;
    const address = String(facts.senderAddress || '').toLowerCase();
    const local = address.split('@')[0], domain = address.split('@').pop();
    let reg = domain;
    try { reg = E.registrableDomain(domain) || domain; } catch (e) { reg = domain; }
    if (!/^(mailer-daemon|postmaster)$/.test(local) || !BOUNCE_PROVIDERS.has(reg)) return false;
    // (0.6.274) Google's own notice that an admin quarantine held a message ("Message Quarantine Notification" from Google's
    // mailer-daemon, DMARC passing): its "message blocked" wording read as a lure to the AI (92%). Only Google writes it.
    if ((reg === 'googlemail.com' || reg === 'google.com') && /^\s*message quarantine notification\s*$/i.test(String(facts.subject || ''))) return true;
    const head = String(facts.rawHead || '').replace(/\r?\n[ \t]+/g, ' ');
    const type = (/^content-type:\s*([^\r\n]*)/mi.exec(head) || [])[1] || '';
    return /^\s*multipart\/report\b/i.test(type) && /report-type\s*=\s*"?delivery-status\b/i.test(type);
}

// Mail from, replying to, or linking to a domain the look-alike watch found (src/lookalike.js): new or
// marked a threat (strong): the sender 5, the reply address 5, a link 4; there before the watch began and
// not reviewed (weak): 3, 3, 2. The organization's own domains never count.
function watchedLookalikeSigns(E, facts, judged, lookalikes) {
    if (!lookalikes || !lookalikes.size) return [];
    const regOf = (h) => { const x = String(h || '').toLowerCase(); try { return E.registrableDomain(x) || x; } catch (e) { return x; } };
    const at = (a) => String(a || '').slice(String(a || '').lastIndexOf('@') + 1).toLowerCase();
    const out = [];
    const sender = regOf(at(facts.senderAddress));
    const sw = lookalikes.get(sender);
    if (sw) out.push(sw === 'strong'
        ? { weight: 5, kind: 'watched-lookalike-sender', text: `The sender's domain ${sender} imitates your organization's, and was registered recently (the look-alike watch found it; Settings → Look-alikes).` }
        : { weight: 3, kind: 'known-lookalike-sender', text: `The sender's domain ${sender} imitates your organization's (the look-alike watch lists it; it was there before the watch began).` });
    const reply = (facts.replyTo || []).map(a => regOf(at(a))).find(d => d && d !== sender && lookalikes.get(d));
    if (reply) out.push(lookalikes.get(reply) === 'strong'
        ? { weight: 5, kind: 'watched-lookalike-reply-to', text: `Replies go to ${reply}, a recently registered imitation of your organization's domain (the look-alike watch found it).` }
        : { weight: 3, kind: 'known-lookalike-reply-to', text: `Replies go to ${reply}, an imitation of your organization's domain (the look-alike watch lists it).` });
    // (0.6.174) Either site: the one the link goes through, or the one a decoder read out of it.
    const link = (judged || []).flatMap(j => [regOf(hostOf(j.url)), regOf(hostOf(j.finalUrl || j.url))]).find(d => d && d !== sender && lookalikes.get(d));
    if (link) out.push(lookalikes.get(link) === 'strong'
        ? { weight: 4, kind: 'watched-lookalike-link', text: `A link goes to ${link}, a recently registered imitation of your organization's domain (the look-alike watch found it).` }
        : { weight: 2, kind: 'known-lookalike-link', text: `A link goes to ${link}, an imitation of your organization's domain (the look-alike watch lists it).` });
    return out;
}

// The people in an email's Reply-To, Cc and To lines (name and address each, as the mail parser read
// them, a list person by person), for colleagueLineSigns.
function addressLinePeople(facts) {
    const p = facts.people || {};
    const line = (name, list) => (list || []).slice(0, 30).map(x => ({ line: name, name: x.name, address: x.address }));
    return [...line('reply-to', p.replyTo), ...line('cc', p.cc), ...line('to', p.to)];
}

// Signs of mail dressed up as coming from inside the organization:
//   - its From address is in your domains, but Gmail's DMARC check failed for it: someone else wrote it
//     (the DMARC failure is a sign of its own too; this one says it imitates a colleague's address): 2;
//   - the sender's name shows an address of yours ("it@maple-schools.example" <x@elsewhere.example>) on an outside
//     address: 3.
// Mail from inside that passed DMARC gets neither.
function insideSpoofSigns(E, facts, orgDomains, ownAddress, verified) {
    if (!orgDomains.length) return [];
    const out = [];
    const isOwn = (d) => orgDomains.some(o => E.isOwnDomain(String(d || '').toLowerCase(), o));
    if (ownAddress && !verified && facts.auth && facts.auth.dmarc === 'fail') {
        out.push({ weight: 2, kind: 'spoofed-inside', text: `It claims to come from inside your organization (${facts.senderAddress}), but Gmail's sender check (DMARC) failed: it wasn't sent by your domain.` });
    }
    const named = (String(facts.senderName || '').match(/[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g) || []).filter(a => isOwn(a.split('@')[1]));
    if (named.length && !ownAddress) {
        out.push({ weight: 3, kind: 'inside-name-outside-address', text: `The sender's name shows an address of your organization (${named[0].toLowerCase()}), but it comes from outside (${facts.senderAddress}).` });
    }
    return out;
}

// What the model read of an email (analyze's aiFacts), sentence by sentence (Model.reading).
async function aiReading(aiFacts, max = 40) {
    return spruce.load().model.reading(aiFacts, max);
}

module.exports = { knownFileSigns, landingSigns, shortNoteWithPicture, openPageKey, analyze, aiReading, followLinks, judgeLinks, linkSignals, appsScriptOf, senderVerified, sameOrgDomain, googleAddedIdSigns, platformNotification: N.platformNotification, shareSource: N.shareSource };
