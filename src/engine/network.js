'use strict';
// The checks that need the network (src/intel), applied to one email's links and sender:
//   - Cloudflare Security DNS: link hosts (where the link goes, and its own host) and the sender's domain;
//   - Google Safe Browsing, only when turned on (SAFE_BROWSING=true; off by default): the links (no "#…";
//     one-time links without their query);
//   - the phishing lists: link addresses and sites, the sender's domain and address. The organization's
//     own domains are matched by exact address only, never as a whole site or domain (as the
//     extension's senderDomainShared: one listing of a hacked school site must not flag all staff mail);
//   - registry dates: up to LINK_AGE_LOOKUPS unfamiliar link domains, and the sender's (registrable) domain;
//   - Spamhaus's DBL and ZRD (0.5.37; off by default): the sender's domain and link sites, at most 6 an email.
// (0.5.73) An allowed link domain (Settings → Sender lists, ctx.allowLinkDomains, and its subdomains): a listing of its
// whole domain (a newsletter's click tracker listed by mistake) is a note of no weight, a listing of the exact
// page still flags the link. (0.6.246) So does a listing of another of its subdomains (phish.vendor.example): only the
// allowed domain itself and its www. are passed over (before, any of its subdomains' listings was). Cloudflare, Safe Browsing, Spamhaus and where a link leads are checked as before.
// A link any of them flags becomes "dangerous" (analyze.js linkSignals, the extension's dangerous-links
// sign, then counts it); the sender's findings and the site ages become signs of their own. A lookup that
// fails or is slow leaves things "not checked".
// One exception (0.5.18), the reputation check: a link whose text shows another site (open.spotify.com)
// but which goes through the mail service that sent the email (mailers.js: the third party whose DKIM
// signature the receiver verified, such as beehiiv for link.mail.beehiiv.com; no list) becomes a warning
// instead of a danger, when Cloudflare and the phishing lists checked the service's domain and found
// nothing (nor did Safe Browsing, when on), and its registry date isn't recent. A lookup that didn't
// answer leaves it dangerous, as before.
const LINK_AGE_LOOKUPS = 6;   // (0.6.175) was 3: three padding links to old sites took every lookup
// (0.6.175) Among domains ranked the same, the order is this process's own (a keyed hash), not the email's: a sender can't
// put the lookups' limits on harmless links by writing them first.
const TIE_KEY = require('crypto').randomBytes(16);
const tieOf = (d) => require('crypto').createHmac('sha256', TIE_KEY).update(String(d)).digest().readUInt32BE(0);
// (0.6.17) How long the proof that a link's domain is the sender's own company may take (cached 30 days after).
const OWN_LINK_WAIT_MS = 6000;
const OWN_LOOKUPS_MAX = 8, OWN_LOOKUPS_MS = 12000;   // (0.6.108) per email (networkChecks proofOnce)
const YOUNG_SENDER_DAYS = 30, LOOKALIKE_YOUNG_DAYS = 90;

// (0.6.108) Without a trailing dot (phish.example. is the same site): the lookups key their answers without it.
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { return ''; } };
// (0.6.125) A link flagged only because its domain's name is one letter from a protected brand's (shared.js lookalikeOf's
// "is one letter away from"): the host, else ''. Look-alike characters, a brand's name before another domain and a brand's
// name with sign-in words are other findings, never settled by age.
const typoLookalikeHost = (reason) => (/^look-alike domain: (\S+) is one letter away from \S+$/.exec(String(reason || '')) || [])[1] || '';
// An established domain: registered at least this long ago. Look-alikes made for phishing are usually days or weeks old,
// and Cloudflare Security blocks the ones that have been used.
const ESTABLISHED_TYPO_DAYS = 730;
// (0.6.128) A registrar transfer this recent (when the registry reports one) leaves an established one-letter domain flagged.
const TRANSFER_RECENT_DAYS = 90;
// (0.6.126) A link about signing in or paying, read from its own text and address: such a link to a one-letter domain stays
// dangerous however old the domain is.
const CREDENTIAL_LINK_RE = /\b(sign[\s_-]?in|log[\s_-]?in|log[\s_-]?on|password|passcode|verify|verification|authenticat|mfa|2fa|unlock|reactivate|suspended|pay[\s_-]?now|payment|billing|wallet)/i;
const { sendingService, mismatchHost, companyWordOf, MAILER_MIN_AGE_DAYS } = require('./mailers');
// (0.6.25) A link site registered in the last 90 days has a low reputation (the engine's LINK_RECENT_DAYS).
const LOW_REPUTATION_DAYS = 90;
const { isShareLink } = require('./notifications');

// judged: the links as analyze.judgeLinks made them (mutated: severity, reason and network of flagged links,
// mailer of softened ones). Returns { signals: [...], checks: { … } } for the record (checks null without intel).
// (0.6.103) A known click-tracking or redirect service's domain (the engine's builtinTrackers): its age says nothing.
function trackerReg(E, reg) {
    try { const set = E.builtinTrackers; return !!set && (typeof set.has === 'function' ? set.has(reg) : [].concat(set).includes(reg)); } catch (e) { return false; }
}
async function networkChecks(E, intel, facts, judged, ctx) {
    const checks = { cloudflare: 0, safeBrowsing: 0, lists: false, ages: 0, notChecked: 0 };
    if (!intel) return { signals: [], checks: null };
    const org = (ctx.orgDomains || []).map(d => d.toLowerCase());
    const ours = (h) => org.some(d => h === d || h.endsWith('.' + d));
    const senderDomain = (facts.senderAddress.split('@')[1] || '').toLowerCase().replace(/\.+$/, '');
    const personal = senderDomain && E.isPersonalMailDomain(senderDomain);
    // (0.6.103) Hidden and quoted links are looked up too (a listed site or a new domain counts wherever the link is: a
    // parent's font-size:0 or a sender-written quote used to hide a link from every lookup); the email's own links first.
    const own = (j) => !j.hidden && !j.quoted;
    // (0.6.175) The 120 links looked up: one per site first (the site a link goes through and the one it leads to), the
    // email's own links before hidden and quoted ones, then the rest. Before, the first 120 in the email's order: 120
    // copies of one harmless link before the phishing one left it unasked.
    const all = judged.filter(j => /^https?:\/\//i.test(j.url)).sort((a, b) => Number(own(b)) - Number(own(a)));
    const siteKey = (j) => `${E.registrableDomain(hostOf(j.url)) || hostOf(j.url)}|${E.registrableDomain(hostOf(j.finalUrl || j.url)) || ''}`;
    const firstOfSite = new Set(), picked = [];
    for (const j of all) { const k = siteKey(j); if (!firstOfSite.has(k)) { firstOfSite.add(k); picked.push(j); } }
    const web = picked.slice(0, 120);
    if (web.length < 120) for (const j of all) { if (web.length >= 120) break; if (!web.includes(j)) web.push(j); }
    if (all.length > web.length) checks.linksNotLookedUp = all.length - web.length;
    const linkHosts = new Set();
    for (const j of web) for (const h of [hostOf(j.url), hostOf(j.finalUrl)]) if (h && !ours(h)) linkHosts.add(h);
    // (0.6.134) The sites a followed link passed through on the way to its destination (analyze.js followLinks: via).
    const viaOf = (j) => ((j.followed && j.followed.via) || []).filter(h => h && !ours(h));
    for (const j of web) for (const h of viaOf(j)) linkHosts.add(h);
    // (0.6.108) The sender's domain (and its organization's domain) first: Cloudflare is asked about the first 50 hosts
    // (threats.js), and 50 link hosts, hidden ones included, used to leave the sender's domain unasked.
    const senderReg = senderDomain && !personal && !ours(senderDomain) ? E.registrableDomain(senderDomain) : '';
    // (0.6.175) Cloudflare is asked about 50 hosts: after the sender's, one host per site first (the flagged links' sites
    // before the others), then the rest. Before, in the email's order: 50 harmless hosts written first used them all.
    const flaggedHost = new Set(web.filter(j => j.severity).flatMap(j => [hostOf(j.url), hostOf(j.finalUrl)]));
    const hostReg = (h) => E.registrableDomain(h) || h;
    const linkList = [...linkHosts].sort((a, b) => Number(flaggedHost.has(b)) - Number(flaggedHost.has(a)));
    const seenReg = new Set(), oneEach = [], others = [];
    for (const h of linkList) (seenReg.has(hostReg(h)) ? others : oneEach).push(h), seenReg.add(hostReg(h));
    const hosts = [...new Set([senderReg ? senderDomain : '', senderReg && senderReg !== senderDomain ? senderReg : '', ...oneEach, ...others].filter(Boolean))];
    if (hosts.length > 50) checks.cloudflareHostsSkipped = hosts.length - 50;

    // Site ages: unfamiliar link domains (not a protected brand's, ours or a personal mail service),
    // the ones about signing in or paying first; and the sender's domain.
    const signInOf = new Map();
    for (const j of web) {
        // (0.6.103) And the link's own domain when a decoder read another destination out of it (a host shaped like a
        // redirector is the sender's to choose): its age and reputation count too.
        for (const u of [j.finalUrl || j.url, j.finalUrl && j.finalUrl !== j.url ? j.url : null]) {
            const reg = u && E.registrableDomain(hostOf(u));
            if (!reg || ours(reg) || E.PROTECTED_DOMAINS.has(reg) || E.isPersonalMailDomain(reg) || (u === j.url && u !== (j.finalUrl || j.url) && trackerReg(E, reg))) continue;
            signInOf.set(reg, !!signInOf.get(reg) || E.SIGNIN_INTENT_RE.test(`${j.text || ''} ${j.finalUrl || j.url}`));
        }
    }
    // (A mail service's domain behind a "text shows another site" link first: its age is part of its reputation.)
    const mailerReg = new Set(web.map(j => mismatchHost(j.reason)).filter(h => h && sendingService(h, facts, E.registrableDomain)).map(h => E.registrableDomain(h)));
    // (0.6.19) And a domain behind a well-known brand's text: its age decides whether it is another established company's.
    const brandReg = new Set(web.filter(j => /\(a well-known brand\)/.test(String(j.reason || ''))).map(j => mismatchHost(j.reason)).filter(Boolean).map(h => E.registrableDomain(h)));
    const ownReg = new Set(web.filter(own).map(j => E.registrableDomain(hostOf(j.finalUrl || j.url))));
    // (0.6.125) And a link domain only one letter from a brand's (targetq.example beside target.com): its age decides whether
    // it is a look-alike or another established company's name.
    const typoReg = new Set(web.map(j => typoLookalikeHost(j.reason)).filter(Boolean).map(h => E.registrableDomain(h)).filter(Boolean));
    // (0.6.125) And the site of a hidden, empty link beside visible ones to it (analyze.js hiddenDecoyLinkSigns): its age
    // tells a sending platform's click tracking from a decoy.
    const visibleReg = new Set(web.filter(j => own(j) && String(j.text || '').trim()).map(j => E.registrableDomain(hostOf(j.url))).filter(Boolean));
    const decoyReg = new Set(web.filter(j => j.hidden && !String(j.text || '').trim()).map(j => E.registrableDomain(hostOf(j.url))).filter(d => d && visibleReg.has(d)));
    // (0.6.134) Where a followed link ends is asked of Spamhaus first among the link sites: it is where the reader lands.
    const followedReg = new Set(web.filter(j => j.followed && j.finalUrl).map(j => E.registrableDomain(hostOf(j.finalUrl))).filter(Boolean));
    // (0.6.227) A QR code's link site first of all: its age decides whether a QR code counts (analyze.js qrCodeSign).
    const qrReg = new Set(web.filter(j => /\bQR code/.test(String(j.from || ''))).map(j => E.registrableDomain(hostOf(j.finalUrl || j.url))).filter(Boolean));
    const rank = (d) => (qrReg.has(d) ? 16 : 0) + (followedReg.has(d) ? 8 : 0) + (ownReg.has(d) ? 4 : 0) + (mailerReg.has(d) || brandReg.has(d) || typoReg.has(d) || decoyReg.has(d) ? 2 : 0) + (signInOf.get(d) ? 1 : 0);
    const ageDomains = [...signInOf.keys()].sort((a, b) => rank(b) - rank(a) || tieOf(a) - tieOf(b)).slice(0, LINK_AGE_LOOKUPS);
    // (0.5.62) The organization's domain behind a sender's subdomain is looked up too (in hosts, above): newsletters and
    // no-reply addresses often send from a name with no DNS records of its own (news.tv-station.example), and then the
    // organization's domain is what can be judged.
    const sites = (ctx.allowLinkDomains || []).map(require('../link-sites').linkSite).filter(x => x.domain);
    const allowed = sites.map(x => x.domain);
    const allowedLink = (h) => !!h && allowed.some(d => h === d || h.endsWith('.' + d));
    // (0.6.246) For an allowed link domain, only a listing of the domain itself, its www. or a domain above it is passed
    // over: a list naming another of its subdomains (phish.vendor.example) or the exact page still flags the link, unless
    // the entry is *.vendor.example ("Also pass over listings of its subdomains"). Your own domains: exact pages only.
    const allowedName = (name) => sites.some(({ domain: d, subdomains }) => name === d || name === `www.${d}` || d.endsWith(`.${name}`) || (subdomains && name.endsWith(`.${d}`)));
    const listHit = (u) => { const h = hostOf(u); return intel.feeds.urlHit(u, ours(h) ? { exactOnly: true } : allowedLink(h) ? { skipName: allowedName } : {}).catch(() => null); };
    // (0.6.133) A short link the service followed (Follow links) is judged by where it ends: a list naming the short-link
    // service's whole domain (dub.sh, used for good and bad files alike) no longer flags every link through it; a list entry
    // for that exact short link still does. Not followed (the setting off, a failure): its domain counts, as before.
    const shortener = (h) => !!h && (E.publicShorteners || []).some(d => h === d || h.endsWith(`.${d}`));
    const followedShort = (j) => !!(j.finalUrl && j.finalUrl !== j.url && shortener(hostOf(j.url)));
    // (0.6.134) A site on the way: its whole domain listed counts (a short-link service's doesn't, as above).
    const viaHit = async (j) => { for (const h of viaOf(j)) { if (shortener(h)) continue; const hit = await listHit(`https://${h}/`); if (hit) { j.listedVia = h; return hit; } } return null; };
    const originHit = (j) => followedShort(j) ? intel.feeds.urlHit(j.url, { exactOnly: true }).catch(() => null) : listHit(j.url);
    // (What a list says of an allowed link domain's whole domain, for the note.)
    const allowedHits = intel.feeds ? Promise.all([...new Set(web.flatMap(j => [j.url, j.finalUrl]).filter(u => u && allowedLink(hostOf(u))))]
        .map(async u => ({ host: hostOf(u), list: await intel.feeds.urlHit(u).catch(() => null) }))) : Promise.resolve([]);
    // Spamhaus's DBL and ZRD (0.5.37; off by default): the sender's domain first, then the link sites (full
    // host names), the ones about signing in or paying first, at most 6 (src/intel/spamhaus.js; nothing when off).
    const shHosts = [...new Set(web.flatMap(j => [hostOf(j.finalUrl || j.url), hostOf(j.url)]).filter(h => h && signInOf.has(E.registrableDomain(h))))]
        .sort((a, b) => rank(E.registrableDomain(b)) - rank(E.registrableDomain(a)));
    const shDomains = [senderReg ? senderDomain : '', ...shHosts].filter(Boolean);

    const [hostResults, urlResults, ages, senderAge, senderOnList, senderDomainListed, linkListed, shResults, allowedListed] = await Promise.all([
        intel.threats ? intel.threats.checkHosts(hosts) : new Map(),
        intel.threats && (!intel.threats.enabled || intel.threats.enabled.safeBrowsing) ? intel.threats.checkUrls(web.map(j => ({ url: j.finalUrl && j.finalUrl !== j.url ? j.finalUrl : j.url, text: j.text })).concat(web.filter(j => j.finalUrl && j.finalUrl !== j.url).map(j => ({ url: j.url, text: j.text }))), { staleOk: !!ctx.staleOk }) : new Map(),
        intel.rdap ? Promise.all(ageDomains.map(async d => ({ domain: d, days: await intel.rdap.ageDays(d).catch(() => null), signIn: signInOf.get(d) }))) : [],
        intel.rdap && senderReg ? intel.rdap.ageDays(senderReg).catch(() => null) : null,
        intel.feeds && facts.senderAddress ? intel.feeds.addressHit(facts.senderAddress).catch(() => null) : null,
        intel.feeds && senderDomain && !personal && !ours(senderDomain) ? intel.feeds.domainHit(senderDomain).catch(() => null) : null,
        intel.feeds ? Promise.all(web.map(async j => [j, (await listHit(j.finalUrl || j.url)) || (j.finalUrl && j.finalUrl !== j.url ? await originHit(j) : null) || (await viaHit(j))])) : [],
        intel.spamhaus && shDomains.length ? intel.spamhaus.checkDomains(shDomains, { staleOk: !!ctx.staleOk, priority: senderReg ? 1 : 0 }).catch(() => new Map()) : new Map(),
        allowedHits
    ]);
    checks.lists = !!intel.feeds;
    // (0.6.224) abuse.ch's SSL Blacklist: a site (a link's, or the sender's domain's) whose address is a botnet control
    // server's, as the site check found it (Cloudflare's answer), or a link whose server showed a certificate botnets use,
    // when Follow links connected to it (follow.js). Either makes the link dangerous (5); the sender's domain, a sign of 5.
    const { isSslbl } = require('../intel/sslbl');
    const c2Of = new Map();
    if (intel.feeds && intel.feeds.ipLists) {
        await Promise.all([...hostResults.entries()].map(async ([h, r]) => {
            for (const ip of (r && r.ips) || []) {
                const name = ((await intel.feeds.ipLists(ip).catch(() => [])) || []).find(isSslbl);
                if (name) { c2Of.set(h, { ip, name }); return; }
            }
        }));
    }
    const certOf = new Map();
    if (intel.feeds && intel.feeds.certHit) {
        await Promise.all(web.map(async j => {
            for (const c of (j.followed && j.followed.certs) || []) {
                const name = await intel.feeds.certHit(c.sha1).catch(() => null);
                if (name) { certOf.set(j, { host: c.host, name }); return; }
            }
        }));
    }
    if (shResults.size) checks.spamhaus = shResults.size;
    const shOf = (u) => { const h = hostOf(u); return h ? shResults.get(h) : null; };

    // Links: the first finding that flags one makes it dangerous. A community report (a list whose confidence
    // is 'report', such as TweetFeed: 0.5.21) only marks it for caution, and counts as a sign below.
    const isReport = (name) => !!(intel.feeds && typeof intel.feeds.confidenceOf === 'function' && intel.feeds.confidenceOf(name) === 'report');
    const reported = [];
    for (const j of web) {
        const found = [];
        for (const h of [hostOf(j.finalUrl), followedShort(j) ? '' : hostOf(j.url), ...viaOf(j).filter(x => !shortener(x))]) { const r = h && hostResults.get(h); if (r && r.verdict === 'unsafe') found.push(`${r.reason} (${h})`); }
        for (const u of [j.finalUrl, j.url]) { const r = u && urlResults.get(u); if (r && r.verdict === 'unsafe') found.push(r.reason); }
        const listed = (linkListed.find(([x]) => x === j) || [])[1];
        const on = j.listedVia ? ` (${j.listedVia}, a site the link passes through on the way)` : '';
        if (listed && !isReport(listed)) found.push(`listed as phishing by ${listed}${on}`);
        const sh = shOf(j.finalUrl || j.url) || (followedShort(j) ? null : shOf(j.url));
        if (sh && sh.dbl && sh.dbl.severity === 'danger') found.push(`listed by Spamhaus's Domain Blocklist (${sh.dbl.list})`);
        const cert = certOf.get(j);
        if (cert) found.unshift(`its site (${cert.host}) showed a certificate botnet control servers use (${cert.name})`);
        for (const h of [hostOf(j.finalUrl), followedShort(j) ? '' : hostOf(j.url)]) { const c = h && c2Of.get(h); if (c) { found.unshift(`its site (${h}) is at a botnet control server's address, ${c.ip} (${c.name})`); break; } }
        if (found.length) { j.severity = 'danger'; j.reason = found[0]; j.network = true; }
        else if (listed) {
            reported.push({ j, by: listed });
            if (j.severity !== 'danger') { j.severity = 'caution'; j.reason = `reported as phishing or malware by ${listed}${on}${j.reason ? `; ${j.reason}` : ''}`; j.network = true; }
        }
    }
    // The reputation check (0.5.18): a mismatched link through the service that sent the email, which the
    // lookups checked and found nothing against, and whose domain isn't new: a warning (caution), not a danger.
    const ageOf = new Map(ages.map(a => [a.domain, a.days]));
    // (0.6.227) What the lookups said of each link's destination, for the QR code sign (analyze.js qrCodeSign): its site
    // clean at Cloudflare, and its domain's age in days (null: not looked up or not given).
    for (const j of web) {
        const fh = hostOf(j.finalUrl || j.url), r = fh && hostResults.get(fh), days = fh ? ageOf.get(E.registrableDomain(fh)) : undefined;
        j.siteClean = !!(r && r.verdict === 'clean');
        j.siteDays = typeof days === 'number' ? days : null;
    }
    const softened = [];
    for (const j of web) {
        if (j.severity !== 'danger' || j.network) continue;
        const host = mismatchHost(j.reason);
        const service = host && sendingService(host, facts, E.registrableDomain);
        if (!service) continue;
        const mailer = service.domain;
        const cf = hostResults.get(host), days = ageOf.get(E.registrableDomain(host));
        if (!cf || cf.verdict !== 'clean' || !intel.feeds || (typeof days === 'number' && days < MAILER_MIN_AGE_DAYS)) continue;
        // (0.6.177) An age the registry didn't give no longer passes, except for a known email service's own tracker: a sender's
        // own new domain signs its mail too, and an unanswered age lookup made it "the mail service that sent this email".
        if (typeof days !== 'number') {
            let known = false;
            try { known = !!E.emailTrackerProvider(`https://${host}/`) || !!(E.builtinTrackers && (E.builtinTrackers.has(host) || E.builtinTrackers.has(mailer))); } catch (e) { known = false; }
            if (!known) continue;
        }
        const age = typeof days === 'number' ? `, registered ${days >= 730 ? `${Math.floor(days / 365)} years` : `${days} days`} ago` : '';
        j.severity = 'caution';
        j.reason = `${j.reason}, the click tracker of ${mailer}, the mail service that sent this email (its signature checked by Gmail; not blocked or listed as phishing${age}); where it leads isn't known until it's clicked`;
        j.mailer = mailer;
        softened.push({ mailer, host, text: (/^link text shows (\S+)/.exec(j.reason) || [])[1] || '' });
    }
    // (0.6.17) A link whose text shows another site but which goes to the sender's own domain, when that domain is
    // proven to be the company it is named after (email-lakeviewhotels.example, registered to Lakeview Hotels Group through a
    // corporate registrar; src/intel/ownership.js ofCompany) and Gmail's DMARC check passed for it, and nothing is found
    // against it: the company's own tracker, also behind a partner's text (a co-branded card), not a disguise. Not
    // dangerous; one note, no weight. A look-alike (email-paypa1.example) can't have that proof: it stays dangerous.
    const signals = [];
    const owned = [];
    const fromVerified = !!(facts.auth && facts.auth.dmarc === 'pass') && !!senderReg && E.registrableDomain(String(facts.auth.headerFrom || senderDomain).toLowerCase()) === senderReg;
    const ownCandidates = fromVerified && intel.ownership && intel.ownership.ofCompany ? web.filter(j => (j.severity === 'danger' || j.severity === 'caution') && !j.network && !j.mailer) : [];
    const proofs = new Map();
    // (0.6.108) The ownership lookups of one email: at most OWN_LOOKUPS_MAX distinct ones, all within OWN_LOOKUPS_MS. Each
    // was awaited in turn for up to OWN_LINK_WAIT_MS, and 120 made-up link texts held a worker slot for minutes. One past
    // the bound proves nothing (the link stays flagged).
    const ownDeadline = Date.now() + OWN_LOOKUPS_MS;
    const proofOnce = (key, start) => {
        if (!proofs.has(key)) {
            const wait = Math.min(OWN_LINK_WAIT_MS, ownDeadline - Date.now());
            if (proofs.size >= OWN_LOOKUPS_MAX || wait <= 0) return Promise.resolve(null);
            let timer;
            const late = new Promise(r => { timer = setTimeout(() => r(null), wait); });
            proofs.set(key, Promise.race([Promise.resolve().then(start), late]).catch(() => null).finally(() => clearTimeout(timer)));
        }
        return proofs.get(key);
    };
    for (const j of ownCandidates) {
        const host = mismatchHost(j.reason);
        const reg = host && E.registrableDomain(host);
        if (!reg || reg !== senderReg) continue;
        const cf = hostResults.get(host);
        if (!cf || cf.verdict !== 'clean') continue;
        const company = companyWordOf(reg);
        if (!company) continue;
        const text0 = (/^link text shows (\S+)/.exec(j.reason) || [])[1] || '';
        const textReg0 = E.registrableDomain(text0.toLowerCase());
        const homes = [textReg0 && textReg0.split('.')[0] === company ? textReg0 : '', `${company}.com`].filter(Boolean);
        const proof = await proofOnce(reg, () => intel.ownership.ofCompany(reg, company, homes));
        if (!proof || proof.state !== 'owned') continue;
        owned.push({ host, reg, how: proof.how, text: (/^link text shows (\S+)/.exec(j.reason) || [])[1] || '' });
        j.severity = null;
        j.reason = `${j.reason}: the sender's own domain, proven to be ${company[0].toUpperCase()}${company.slice(1)}'s (${proof.how}); not counted`;
        j.ownBrand = reg;
    }
    // (0.6.19) A link whose text shows a well-known brand (paypal.com) but which goes to another established company's
    // own domain (a hotel chain's click tracker, in a co-branded offer): one brand's text on another brand's site,
    // not a disguise. Counted only when the email's sender passed Gmail's DMARC check, and the destination: is
    // proven by public records to be the company it is named after (ofCompany, as above), is clean at Cloudflare, is
    // at least MAILER_MIN_AGE_DAYS old, and is no platform where anyone can put a page (a file share, cloud storage,
    // a big platform of the protected list). Then it isn't dangerous: one note, no weight.
    const brandToBrand = [];
    const brandCandidates = fromVerified && intel.ownership && intel.ownership.ofCompany ? web.filter(j => j.severity === 'danger' && !j.network && !j.mailer && !j.ownBrand && /\(a well-known brand\)/.test(String(j.reason || ''))) : [];
    for (const j of brandCandidates) {
        const host = mismatchHost(j.reason);
        const reg = host && E.registrableDomain(host);
        if (!reg || reg === senderReg || E.isPersonalMailDomain(reg) || (E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg))) continue;
        let hosted = false;
        try { hosted = !!E.cloudStoragePage(j.finalUrl || j.url) || isShareLink(j.finalUrl || j.url); } catch (e) { hosted = true; }
        if (hosted) continue;
        const cf = hostResults.get(host), days = ageOf.get(reg);
        if (!cf || cf.verdict !== 'clean' || typeof days !== 'number' || days < MAILER_MIN_AGE_DAYS) continue;
        const company = companyWordOf(reg);
        if (!company) continue;
        const proof = await proofOnce(reg, () => intel.ownership.ofCompany(reg, company, [`${company}.com`]));
        if (!proof || proof.state !== 'owned') continue;
        const text = (/^link text shows (\S+)/.exec(j.reason) || [])[1] || '';
        brandToBrand.push({ reg, how: proof.how, text });
        j.severity = null;
        j.reason = `${j.reason}: another established company's own domain, proven to be ${company[0].toUpperCase()}${company.slice(1)}'s (${proof.how}); not counted`;
        j.brandToBrand = reg;
    }
    // (0.6.46) A link whose text shows one domain and which goes to another, where one of them is a well-known brand's own
    // (0.6.48: or neither, both proven the sender's company's) and public records prove the other is that brand's too (the ownership lookup, kept 60 days): the same company's
    // two domains (quickbooks.com text on an intuit.com link), not a disguise. Not counted; one note. No list by hand.
    const sameCompany = [];
    const sameCandidates = intel.ownership && intel.ownership.of ? web.filter(j => (j.severity === 'danger' || j.severity === 'caution') && !j.network && !j.mailer && !j.ownBrand && !j.brandToBrand) : [];
    for (const j of sameCandidates) {
        const host = mismatchHost(j.reason);
        const text = ((/^link text shows (\S+)/.exec(j.reason) || [])[1] || '').toLowerCase();
        const destReg = host && E.registrableDomain(host), textReg = text && E.registrableDomain(text);
        if (!destReg || !textReg || destReg === textReg) continue;
        const destBrand = E.brandOfDomain(destReg), textBrand = E.brandOfDomain(textReg);
        if (destBrand && textBrand) continue;           // both known: the link check already compared them
        // (0.6.48) One side a known company's: the other proven its. Neither: both proven the sender's company's (the
        // company its address or its name is), the common case of a company's own mail (outlook.com text, office.com link).
        const senderBrand = (() => { try { return E.brandOfDomain(senderReg) || ((E.displayNameBrand(facts.senderName, facts.senderAddress) || {}).name) || null; } catch (e) { return null; } })();
        const brand = destBrand || textBrand || senderBrand;
        if (!brand || !(E.SENDER_NAME_BRANDS || []).some(b => b.name === brand)) continue;
        // (0.6.177) The company taken from the sender (neither side a known company's): only for a sender Gmail confirmed (DMARC),
        // since the name and the address are the sender's to write.
        if (!destBrand && !textBrand && !fromVerified) continue;
        const toProve = [textReg, destReg].filter(d => E.brandOfDomain(d) !== brand);
        const ask = (d) => proofOnce(`${d}|${brand}`, () => intel.ownership.of(d, brand, { link: true }));
        const answers = await Promise.all(toProve.map(ask));
        // (0.6.48) Likely (a corporate registrar plus a link to the company) is enough for a link: not for a sender's name.
        // (0.6.177) And only from a sender Gmail confirmed (DMARC): otherwise only a proof ('owned') counts.
        if (!answers.length || answers.some(p => !p || (p.state !== 'owned' && !(p.state === 'likely' && fromVerified)))) continue;
        const proof = answers.find(p => p.state === 'owned') || answers[0];
        sameCompany.push({ text, dest: destReg, brand, how: proof.how });
        j.severity = null;
        j.reason = `${j.reason}: both ${brand}'s, as public records prove (${proof.how}); not counted`;
        j.sameCompany = brand;
    }
    // (0.6.56) A link whose text shows one domain and which goes to another, where one of the two is the sender's own domain
    // (Gmail confirmed the sender, DMARC), no brand table knows the company, and public records prove both domains the
    // same company's, whichever company it is (ownership.js sameOwner: optumrx.com text on an optum.com link, both
    // registered to their parent through a corporate registrar). Not a disguise: not counted; one note. Not for a site
    // where anyone can put a page, and not when the destination isn't clean at Cloudflare.
    const sameOwner = [];
    const ownerCandidates = fromVerified && intel.ownership && intel.ownership.sameOwner ? web.filter(j => (j.severity === 'danger' || j.severity === 'caution') && !j.network && !j.mailer && !j.ownBrand && !j.brandToBrand && !j.sameCompany) : [];
    for (const j of ownerCandidates) {
        const host = mismatchHost(j.reason);
        const text = ((/^link text shows (\S+)/.exec(j.reason) || [])[1] || '').toLowerCase();
        const destReg = host && E.registrableDomain(host), textReg = text && E.registrableDomain(text);
        if (!destReg || !textReg || destReg === textReg || (destReg !== senderReg && textReg !== senderReg)) continue;
        let hosted = false;
        try { hosted = !!E.cloudStoragePage(j.finalUrl || j.url) || isShareLink(j.finalUrl || j.url); } catch (e) { hosted = true; }
        const cf = hostResults.get(host);
        if (hosted || !cf || cf.verdict !== 'clean') continue;
        const key = `same|${[destReg, textReg].sort().join('|')}`;
        const proof = await proofOnce(key, () => intel.ownership.sameOwner(textReg, destReg));
        if (!proof || proof.state !== 'owned') continue;
        sameOwner.push({ text, dest: destReg, how: proof.how });
        j.severity = null;
        j.reason = `${j.reason}: both the same company's, as public records prove (${proof.how}); not counted`;
        j.sameOwner = true;
    }
    if (sameOwner.length) {
        const c = sameOwner[0], n = sameOwner.length;
        signals.push({ weight: 0, kind: 'same-owner-link', text: `${n === 1 ? `A link shows ${c.text} but goes` : `${n} links show one site but go`} to ${c.dest}: both belong to the same company, as public records prove (${c.how}). Not counted.` });
    }
    if (sameCompany.length) {
        const c = sameCompany[0], n = sameCompany.length;
        signals.push({ weight: 0, kind: 'same-company-link', text: `${n === 1 ? `A link shows ${c.text} but goes` : `${n} links show one site but go`} to ${c.dest}: both are ${c.brand}'s, as public records prove (${c.how}). Not counted.` });
    }
    if (brandToBrand.length) {
        const b = brandToBrand[0], n = brandToBrand.length;
        signals.push({ weight: 0, kind: 'brand-to-brand-link', text: `${n === 1 ? `A link shows ${b.text} but goes` : `${n} links show a well-known brand but go`} to ${b.reg}, an established company's own domain (${b.how}; not blocked, not new), and Gmail's DMARC check passed for the sender: one company's offer on another's site, not a disguise. Not counted.` });
    }
    if (owned.length) {
        const o = owned[0], n = owned.length;
        signals.push({ weight: 0, kind: 'own-brand-link', text: `${n === 1 ? `A link shows ${o.text} but goes` : `${n} links show another site but go`} to the sender's own domain, ${o.reg}, which public records prove is the company it is named after (${o.how}), and Gmail's DMARC check passed for it: ${n === 1 ? 'its' : 'their'} text doesn't disguise where ${n === 1 ? 'it goes' : 'they go'}. Not counted.` });
    }
    for (const r of hostResults.values()) { if (r.verdict === 'unknown') checks.notChecked++; else if (r.by === 'Cloudflare Security' || r.by === 'Cloudflare') checks.cloudflare++; }
    for (const r of urlResults.values()) { if (r.verdict === 'unknown') checks.notChecked++; else checks.safeBrowsing++; }

    if (softened.length) {
        const s = softened[0], n = softened.length;
        signals.push({ weight: 1, kind: 'mailer-link', text: `${n === 1 ? `A link shows ${s.text} but goes` : `${n} links show another site but go`} through the click tracker of ${s.mailer} (${s.host}), the mail service that sent this email, with a clean reputation: where ${n === 1 ? 'it leads' : 'they lead'} isn't known until clicked. A warning: it takes other signs to move the email.` });
    }
    // (0.5.73) Listings of an allowed link domain's whole domain: not counted, said once.
    const passed = allowedListed.filter(x => x.list && !web.some(j => j.network && [hostOf(j.url), hostOf(j.finalUrl)].includes(x.host)));
    if (passed.length) {
        const hosts = [...new Set(passed.map(x => x.host))], lists = [...new Set(passed.map(x => x.list))];
        signals.push({ weight: 0, kind: 'allowed-link-domain', text: `${hosts.length === 1 ? `A link's site (${hosts[0]}) is` : `Links' sites (${hosts.slice(0, 3).join(', ')}) are`} on ${lists.join(' and ')}, but ${hosts.length === 1 ? 'it is an allowed link domain' : 'they are allowed link domains'} (Settings → Sender lists): a listing of the whole domain isn't counted. The other link checks still apply.` });
    }
    if (senderOnList) signals.push({ weight: 5, kind: 'scam-sender-list', text: `The sender's address is on a list of known scam senders (${senderOnList}).` });
    // Spamhaus (0.5.37): the sender's domain on the DBL (phishing, malware, botnet control: 5; low reputation: 2;
    // a legitimate site abused: 1), or first seen in the last 24 hours (ZRD: 3); a link site on the DBL as an
    // abused site for phishing, malware or botnet control (3), for spam or other abuse (2), or brand new (ZRD: 2).
    // (A link site listed for phishing, malware or botnet control made its link dangerous above.)
    const shSender = senderReg ? shResults.get(senderDomain) : null;
    if (shSender && shSender.dbl && shSender.dbl.severity === 'danger') signals.push({ weight: 5, kind: 'sender-domain-listed', text: `The sender's domain ${senderDomain} is on Spamhaus's Domain Blocklist (${shSender.dbl.list}).` });
    else if (shSender && shSender.dbl) signals.push({ weight: shSender.dbl.severity === 'spam' ? 2 : 1, kind: 'sender-domain-spam', text: `The sender's domain ${senderDomain} is on Spamhaus's Domain Blocklist (${shSender.dbl.list}).` });
    if (shSender && typeof shSender.zrdHours === 'number') signals.push({ weight: 3, kind: 'zrd-sender', text: `The sender's domain ${senderDomain} was first seen on the internet ${shSender.zrdHours <= 2 ? 'less than 2' : `about ${shSender.zrdHours}`} hours ago (Spamhaus's Zero Reputation Domains): phishing often comes from brand-new domains.` });
    const shLinks = [...shResults.entries()].filter(([d]) => d !== senderDomain);
    const shAbused = shLinks.find(([, r]) => r.dbl && r.dbl.severity === 'abused' && /phishing|malware|botnet/.test(r.dbl.list));
    if (shAbused) signals.push({ weight: 3, kind: 'spamhaus-abused-link', text: `A link goes to ${shAbused[0]}, ${shAbused[1].dbl.list}, says Spamhaus's Domain Blocklist.` });
    const shSpam = shLinks.find(([, r]) => r.dbl && (r.dbl.severity === 'spam' || (r.dbl.severity === 'abused' && !/phishing|malware|botnet/.test(r.dbl.list))));
    if (shSpam) signals.push({ weight: 2, kind: 'spamhaus-spam-link', text: `A link goes to ${shSpam[0]}, on Spamhaus's Domain Blocklist (${shSpam[1].dbl.list}).` });
    const shNew = shLinks.find(([, r]) => typeof r.zrdHours === 'number');
    if (shNew) signals.push({ weight: 2, kind: 'zrd-link', text: `A link goes to ${shNew[0]}, first seen on the internet ${shNew[1].zrdHours <= 2 ? 'less than 2' : `about ${shNew[1].zrdHours}`} hours ago (Spamhaus's Zero Reputation Domains).` });
    // The sender's domain: blocked by Cloudflare (5), else reported by a community list (2) or on a phishing
    // list (5).
    const sd = hostResults.get(senderDomain);
    if (sd && sd.verdict === 'unsafe') signals.push({ weight: 5, kind: 'sender-domain-blocked', text: `The sender's domain ${senderDomain} is blocked by Cloudflare Security as malware or phishing.` });
    else if (senderDomainListed && isReport(senderDomainListed)) signals.push({ weight: 2, kind: 'sender-domain-reported', text: `The sender's domain ${senderDomain} was reported as phishing or malware by ${senderDomainListed} (community reports).` });
    else if (senderDomainListed) signals.push({ weight: 5, kind: 'sender-domain-listed', text: `The sender's domain ${senderDomain} is listed as phishing by ${senderDomainListed}.` });
    // (0.6.224) The sender's domain (or its organization's) at a botnet control server's address (the SSL Blacklist).
    const sc2 = c2Of.get(senderDomain) || (senderReg ? c2Of.get(senderReg) : null);
    if (sc2) signals.push({ weight: 5, kind: 'sender-domain-c2', text: `The sender's domain ${senderDomain} is at a botnet control server's address, ${sc2.ip} (${sc2.name}: a server seen with a certificate known to be malware's).` });
    if (reported.length) {
        const r = reported[0], host = hostOf(r.j.finalUrl || r.j.url);
        signals.push({ weight: 2, kind: 'reported-link', text: `${reported.length === 1 ? `A link's site (${host}) was` : `${reported.length} links' sites were`} reported as phishing or malware by ${r.by} in the last 30 days (community reports: a sign, not proof).` });
    }
    else if (sd && sd.verdict === 'nonexistent') {
        // (0.5.62) A subdomain with no DNS records of its own is not a made-up address when its organization's domain
        // exists (judged by that domain instead), nor when Gmail verified the sender (DMARC passed). Only a domain
        // whose organization's domain doesn't exist either is made up.
        const parent = senderReg && senderReg !== senderDomain ? hostResults.get(senderReg) : null;
        const verified = !!(facts.auth && facts.auth.dmarc === 'pass');
        if (parent && parent.verdict === 'unsafe') signals.push({ weight: 5, kind: 'sender-domain-blocked', text: `The sender's domain ${senderDomain} has no DNS records of its own, and its organization's domain ${senderReg} is blocked by Cloudflare Security as malware or phishing.` });
        else if (parent && parent.verdict !== 'nonexistent') signals.push({ weight: 0, kind: 'sender-subdomain-unlisted', text: `The sender's domain ${senderDomain} has no DNS records of its own, which is common for newsletter and no-reply addresses; its organization's domain ${senderReg} exists${parent.verdict === 'clean' ? ' and isn\'t blocked' : ''}, so it is judged by that domain.` });
        else if (verified) signals.push({ weight: 0, kind: 'sender-subdomain-unlisted', text: `The sender's domain ${senderDomain} has no DNS records the checks could find, but Gmail verified the sender (DMARC passed), so the address isn't made up.` });
        else signals.push({ weight: 3, kind: 'sender-domain-missing', text: `The sender's domain ${senderDomain} doesn't exist${senderReg && senderReg !== senderDomain ? `, nor does its organization's domain ${senderReg}` : ''}, so the address is made up.` });
    }
    // The sender's domain's age: under LOOKALIKE_YOUNG_DAYS and a look-alike of a brand, 5; under
    // YOUNG_SENDER_DAYS, 2.
    if (typeof senderAge === 'number') {
        checks.ages++;
        let look = null;
        try { look = E.lookalikeOf(senderDomain); } catch (e) { look = null; }
        if (look && senderAge < LOOKALIKE_YOUNG_DAYS) signals.push({ weight: 5, kind: 'young-lookalike-sender', text: `The sender's domain ${senderReg} ${look}, and was registered only ${senderAge} day${senderAge === 1 ? '' : 's'} ago: a look-alike address.` });
        else if (senderAge < YOUNG_SENDER_DAYS) signals.push({ weight: 2, kind: 'young-sender-domain', text: `The sender's domain ${senderReg} was registered only ${senderAge} day${senderAge === 1 ? '' : 's'} ago. Phishing often comes from brand-new domains.` });
    }
    // Link sites' ages (the engine's linkAgeSigns): a young site counts more when the email or the link is about
    // signing in or paying, or the sender is new or didn't pass DMARC (weakAuth).
    const known = ages.filter(a => typeof a.days === 'number');
    checks.ages += known.length;
    if (known.length) {
        let emailAsks = false;
        try { emailAsks = E.highRiskRequestKinds(facts.visibleText).length > 0 || E.SIGNIN_INTENT_RE.test(facts.subject || ''); } catch (e) { emailAsks = false; }
        const weakAuth = !!ctx.firstTime || !facts.auth || facts.auth.dmarc !== 'pass';
        try { signals.push(...E.linkAgeSigns(known, { emailAsks, weakAuth })); } catch (e) { /* no sign */ }
    }
    // (0.6.25) A link flagged only by its own text (a well-known site's name on a link to another site) counts fully
    // when its site has a low reputation: registered in the last LOW_REPUTATION_DAYS days, or on Spamhaus's lists
    // (DBL or ZRD). Marked here for analyze.js linkSignals; known bad links (blocked, listed) are j.network already.
    for (const j of web) {
        if (j.severity !== 'danger' || j.network) continue;
        const host = mismatchHost(j.reason) || hostOf(j.finalUrl || j.url);
        const days = host ? ageOf.get(E.registrableDomain(host)) : null;
        const sh = shOf(j.finalUrl || j.url) || (followedShort(j) ? null : shOf(j.url));
        if ((typeof days === 'number' && days >= 0 && days < LOW_REPUTATION_DAYS) || (sh && (sh.dbl || typeof sh.zrdHours === 'number'))) j.lowRep = true;
    }
    // (0.6.125) A site the lookups vouch for: every link to it checked clean by Cloudflare Security, none blocked or listed
    // (j.network) or reported, not on Spamhaus's lists, and registered at least MAILER_MIN_AGE_DAYS ago. Marked on its
    // links (j.siteAge, days) for the look-alike settlement below and analyze.js hiddenDecoyLinkSigns.
    const siteAgeOf = new Map();
    for (const reg of new Set(web.flatMap(j => [hostOf(j.url), hostOf(j.finalUrl)]).filter(Boolean).map(h => E.registrableDomain(h)).filter(Boolean))) {
        const days = ageOf.get(reg);
        if (typeof days !== 'number' || days < MAILER_MIN_AGE_DAYS) continue;
        const to = web.filter(j => [j.url, j.finalUrl].some(u => u && E.registrableDomain(hostOf(u)) === reg));
        const hosts = [...new Set(to.flatMap(j => [hostOf(j.url), hostOf(j.finalUrl)]).filter(h => h && E.registrableDomain(h) === reg))];
        if (to.some(j => j.network || j.lowRep || reported.some(r => r.j === j))) continue;
        if (!hosts.length || hosts.some(h => { const r = hostResults.get(h); return !r || r.verdict !== 'clean' || (shResults.get(h) && (shResults.get(h).dbl || typeof shResults.get(h).zrdHours === 'number')); })) continue;
        siteAgeOf.set(reg, days);
    }
    for (const j of web) { const d = siteAgeOf.get(E.registrableDomain(hostOf(j.url))); if (typeof d === 'number') j.siteAge = d; }
    // (0.6.125) A link flagged only because its domain is one letter from a protected brand's (api.targetq.example beside
    // target.com): decided by the lookups, not by the spelling alone. Another established company whose name happens to be
    // one letter off (a college admissions platform beside a store) is not a look-alike when: its site is vouched for
    // (above) and registered at least ESTABLISHED_TYPO_DAYS ago, Gmail's DMARC check passed for the sender, the link isn't
    // about signing in or paying, and the sender's name doesn't claim the brand the domain resembles. Then not counted;
    // one note. A new one-letter domain, or any of those missing, stays dangerous.
    const typoSettled = [];
    let typoUnvouched = 0;
    let claimedBrand = '';
    try { claimedBrand = String(((E.displayNameBrand(facts.senderName, facts.senderAddress) || {}).name) || '').toLowerCase().replace(/[^a-z0-9]/g, ''); } catch (e) { claimedBrand = ''; }
    for (const j of web) {
        if (j.severity !== 'danger' || j.network) continue;
        const host = typoLookalikeHost(j.reason);
        const reg = host && E.registrableDomain(host);
        if (!reg) continue;
        const days = siteAgeOf.get(reg), known = ageOf.get(reg);
        const brand = (/is one letter away from (\S+)$/.exec(j.reason) || [])[1] || '';
        const brandLabel = brand.split('.')[0].replace(/[^a-z0-9]/g, '');
        // (0.6.126) Whether THIS link is about signing in or paying: its own text and address (not the query string, where
        // a platform's tracking writes anything), with the credential words only. 0.6.125 asked it of the whole domain with
        // the wider site-age words ("update", "account", "secure", "confirm"), so one footer link ("Update your
        // preferences") kept every link of the email flagged.
        let path = '';
        try { const u = new URL(j.finalUrl || j.url); path = `${u.hostname}${u.pathname}`; } catch (e) { path = ''; }
        // (0.6.128) Which lookup is missing, when one is: no age (the registry didn't answer, or has no RDAP), or no answer
        // from Cloudflare Security for a host of the site. Only then is the email checked again later (checks.typoUnvouched).
        const siteHosts = [...new Set(web.flatMap(x => [hostOf(x.url), hostOf(x.finalUrl)]).filter(h => h && E.registrableDomain(h) === reg))];
        const against = web.some(x => [x.url, x.finalUrl].some(u => u && E.registrableDomain(hostOf(u)) === reg) && (x.network || reported.some(r => r.j === x)))
            || siteHosts.some(h => { const r = hostResults.get(h); return r && r.verdict === 'unsafe'; });
        const unanswered = !against && (typeof known !== 'number' || siteHosts.some(h => { const r = hostResults.get(h); return !r || r.verdict === 'unknown'; }));
        // (0.6.128) The email itself naming the brand the domain resembles: its domain ("target.com") anywhere, or its name
        // as a capitalized word in the subject or visible text ("Your Target order"; not "our target audience", not
        // "TargetX"). An imitation's lure, whatever the domain's age.
        const brandName = brandLabel ? brandLabel[0].toUpperCase() + brandLabel.slice(1) : '';
        const shownText = `${facts.subject || ''}\n${facts.visibleText || ''}`;
        const namesBrand = !!brandLabel && (shownText.toLowerCase().includes(brand.toLowerCase()) || new RegExp(`(^|[^\\p{L}\\p{N}])${brandName}(?![\\p{L}\\p{N}])`, 'u').test(shownText));
        // (0.6.128) A registrar transfer in the last TRANSFER_RECENT_DAYS (when the registry reports one): an old domain
        // can be bought, and its age then says nothing about who has it now.
        const moved = typeof days === 'number' && intel.rdap && intel.rdap.transferDays ? await intel.rdap.transferDays(reg).catch(() => null) : null;
        const why = !fromVerified ? 'Gmail couldn\'t confirm the sender'
            : typeof known === 'number' && known < ESTABLISHED_TYPO_DAYS ? `${reg} was registered only ${known} days ago${known >= MAILER_MIN_AGE_DAYS ? ' (under two years)' : ''}`
            : j.lowRep ? 'its site is on Spamhaus\'s lists'
            : against ? `a link to ${reg} is blocked, listed or reported`
            : typeof days !== 'number' ? `the lookups couldn't vouch for ${reg} (${typeof known !== 'number' ? 'its registry didn\'t give its age' : 'Cloudflare Security didn\'t answer for it'}); checked again later`
            : typeof moved === 'number' && moved < TRANSFER_RECENT_DAYS ? `${reg} changed registrar ${moved} day${moved === 1 ? '' : 's'} ago (its age says nothing about who has it now)`
            : CREDENTIAL_LINK_RE.test(`${j.text || ''} ${path}`) ? 'the link is about signing in or paying'
            : ((claimedBrand && brandLabel === claimedBrand) || (brandLabel && new RegExp(`\\b${brandLabel}\\b`, 'i').test(String(facts.senderName || '')))) ? `the sender's name claims ${brand}`
            : namesBrand ? `the email names ${brandName} (${brand})`
            : '';
        if (why && fromVerified && unanswered && typeof days !== 'number' && intel.rdap && intel.threats) typoUnvouched++;   // (lookups turned off: nothing to wait for)
        if (why) { j.reason = `${j.reason} (not settled by the lookups: ${why})`; continue; }
        typoSettled.push({ reg, brand, days, own: own(j) });
        j.severity = null;
        // (0.6.126) Said as the lookups found it: the spelling check's "look-alike domain" isn't repeated once they settle it.
        j.reason = `${host}: an established site (registered ${Math.floor(days / 365)} years ago, not blocked or listed); its name is one letter from ${brand}, but it isn't a look-alike. Not counted`;
        j.typoSettled = reg;
    }
    if (typoUnvouched) checks.typoUnvouched = typoUnvouched;
    if (typoSettled.length) {
        const t = typoSettled[0], n = typoSettled.filter(x => x.own).length || typoSettled.length, regs = [...new Set(typoSettled.map(x => x.reg))];
        signals.push({ weight: 0, kind: 'established-typo-link', text: `${regs.join(', ')} (${n === 1 ? '1 link' : `${n} links`}): an established site, registered ${Math.floor(t.days / 365)} years ago, not blocked by Cloudflare Security or on a phishing list, nothing about signing in, and Gmail's DMARC check passed for the sender. Its name is one letter from ${t.brand}, but it isn't a look-alike. Not counted.` });
    }
    // (0.6.27) The sender's domain's age (days, or null when unknown), for analyze.js's spam exception.
    return { signals, checks, senderAge: typeof senderAge === 'number' ? senderAge : null };
}

module.exports = { networkChecks, LINK_AGE_LOOKUPS };
