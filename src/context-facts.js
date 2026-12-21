'use strict';
// (0.6.85) What the service knows about an email beyond its own text, gathered for the AI's next input format (format 4,
// phish-tiny's next model): Gmail's category, bulk-mail markers, the sender's history with the organization (with what
// differs this time), the conversation it belongs to, how many of your people got it, and how old the sender's domain is.
// None of it is content: labels, counts and yes/no answers, kept on an email's record (rec.aiContext) and given to the
// retraining export, so the next model learns from them. The current model (format 3) doesn't read them: no verdict
// changes until a format-4 model is synced.
//
// Every fact is null when unknown, so a model reads "unknown" rather than a guess.
const ST = require('./standing');
const MH = require('./mailbox-history');
const { sendingService } = require('./engine/mailers');
const { oneClickSigned, headerValues } = require('./promotional');

const DAY = 24 * 60 * 60 * 1000;

// Gmail's category of the message (its tabs): primary, updates, promotions, social or forums; null when Gmail put none.
const CATEGORIES = { CATEGORY_PERSONAL: 'primary', CATEGORY_UPDATES: 'updates', CATEGORY_PROMOTIONS: 'promotions', CATEGORY_SOCIAL: 'social', CATEGORY_FORUMS: 'forums' };
function categoryOf(labelIds) {
    for (const l of labelIds || []) if (CATEGORIES[l]) return CATEGORIES[l];
    return null;
}

// The unsubscribe marker bulk mail carries: 'one-click signed' (both headers, signed by the sender's own organization:
// promotional.js oneClickSigned), 'listed' (a List-Unsubscribe header only), or null (none).
function unsubscribeOf(facts) {
    try { if (oneClickSigned(facts)) return 'one-click signed'; } catch (e) { /* no headers */ }
    const H = headerValues(facts && facts.rawForHeaders);
    return (H['list-unsubscribe'] || []).length ? 'listed' : null;
}

// The mailing service that sent it for the sender: a link through a known mailing service's tracker (its name), or a
// third party whose DKIM signature Gmail verified (its domain); null when the sender sent it itself (or nothing says).
function mailerOf(E, facts, linkUrls) {
    for (const u of linkUrls || []) {
        let p = null;
        try { p = E.emailTrackerProvider(u); } catch (e) { p = null; }
        if (p && p !== 'an email provider') return String(p).slice(0, 60);
    }
    const reg = (d) => { try { return E.registrableDomain(String(d || '').toLowerCase()) || ''; } catch (e) { return ''; } };
    for (const d of ((facts && facts.auth && facts.auth.dkimDomains) || [])) {
        const s = sendingService(d, facts, reg);
        if (s) return s.domain;
    }
    return null;
}

// The sender's history with the organization, from its standing record (src/standing.js: clean mail Gmail confirmed,
// counted while Settings → Policy → Sender standing isn't off) and when the address was first seen writing to anyone:
//   { first: true }                                    the address's first email to the organization (today);
//   { days, emails, activeDays, safe, phish, breaks }  a sender with clean mail before; breaks: what differs this time
//                                                      ('dkim', 'via', 'reply', 'links', 'attach': standing.js);
//   { days: n, emails: 0 }                             seen before, but no clean, confirmed mail counted;
//   null                                               unknown (no sender domain, or not read).
// Two-sided on purpose: a regular sender writing the way it always does, and one writing differently (a new link site, a
// new Reply-To), which is how a known sender's account taken over looks.
function historyOf(doc, prof, now, firstSeenAt) {
    const seenDays = typeof firstSeenAt === 'number' ? Math.max(0, Math.floor((now - firstSeenAt) / DAY)) : null;
    if (!doc || !doc.count) {
        if (seenDays === null) return doc === undefined ? null : { days: null, emails: 0 };
        return now - firstSeenAt < DAY ? { first: true } : { days: seenDays, emails: 0 };
    }
    const p = doc.prof || {};
    const breaks = ST.PARTS.filter(k => ((prof && prof[k]) || []).some(v => !(p[k] || []).includes(v)));
    if (prof && prof.attach && !p.attach) breaks.push('attach');
    return {
        days: Math.max(0, Math.floor((now - (doc.first || now)) / DAY)),
        emails: doc.count || 0,
        activeDays: doc.days || 0,
        safe: !!(doc.safe && doc.safe.at > (doc.phishAt || 0)),
        phish: !!doc.phishAt,
        breaks
    };
}

// The conversation: { reply, size, readerWrote }. reply: the subject and headers say it answers an earlier email; size: the
// emails the conversation holds in this mailbox (null when not read); readerWrote: the reader sent one of them (a real
// answer to their own email), null when unknown. A "RE:" answering nothing in the mailbox is a fake reply chain.
function threadOf(facts, info) {
    const reply = /^\s*(re|aw|sv|antw)\s*:/i.test(String((facts && facts.subject) || '')) && !!((facts && facts.inReplyTo) || ((facts && facts.references) || []).length);
    if (!reply) return { reply: false, size: null, readerWrote: null };
    const size = info && typeof info.size === 'number' ? info.size : typeof info === 'number' ? info : null;
    return { reply: true, size, readerWrote: info && typeof info.readerWrote === 'boolean' ? info.readerWrote : null };
}

// The facts known before the checks run (the pipeline's part); analyze adds the sender's domain age and the history
// (which needs the email's links), then hands the lot to the model as aiFacts.extra.
function arrivalFacts({ labelIds, facts, threadInfo = null, recipients = null }) {
    return {
        category: categoryOf(labelIds),
        unsubscribe: unsubscribeOf(facts),
        thread: threadOf(facts, threadInfo),
        recipients: typeof recipients === 'number' ? recipients : null
    };
}

// What analyze adds: the mailing service, the history and the domain's age (days; null when the registry didn't say).
// (0.6.96) historySince: the end of the service's learning period (its install plus FIRST_SEEN_LEARNING_DAYS). A sender the
// service first saw before then may have written for years before it was installed: its history here is only as old as
// the install, so the AI isn't given one (no history, as for mail of no known sender), the way the rules don't count a
// first email then. A sender first seen after it has its history.
function checkFacts(E, facts, result, { standingDoc, firstSeenAt, now, senderAge, historySince = null, gmailHistory = null }) {
    let history = null;
    const firstKnown = Math.min(...[standingDoc && standingDoc.first, firstSeenAt].filter(x => typeof x === 'number'), Infinity);
    const tooEarly = typeof historySince === 'number' && (now < historySince || (isFinite(firstKnown) ? firstKnown < historySince : false));
    if (!tooEarly && (standingDoc !== undefined || typeof firstSeenAt === 'number')) {
        const prof = (() => { try { return ST.profileOf(E, facts, result); } catch (e) { return null; } })();
        history = historyOf(standingDoc, prof, now, firstSeenAt);
    }
    // (0.6.98) Gmail's own history of the sender (mailbox-history.js), where the service's is missing, too new to tell, or
    // says "first": the mailbox goes back further than the service. (0.6.285) Only when Gmail can tell: an answer that says
    // nothing (a mailbox too new for "nothing found" to mean anything) left the AI no history at all where the service's
    // own said "first email from this sender" (new to the whole organization, after the learning period).
    let own = history;
    const fromGmail = gmailHistory && (!history || history.first) ? MH.historyFromGmail(gmailHistory) : null;
    if (fromGmail) history = fromGmail;
    // (0.6.245) What the service knew of the sender when it judged, whether or not the AI was given it (historyRecordOf).
    let recorded = own;
    if (!recorded && tooEarly && standingDoc !== undefined) {
        const prof = (() => { try { return ST.profileOf(E, facts, result); } catch (e) { return null; } })();
        recorded = historyOf(standingDoc, prof, now, firstSeenAt);
    }
    // (0.6.285) A sender first seen in the learning period, Gmail confirmed (DMARC), whose mailbox history couldn't be had (the
    // lookup timed out or failed): the service's own record, which counts since the install only, so it is a lower bound
    // ("known for 3 months" of a sender of many years), never "first" (in the learning period, every sender is new to it).
    // Only for a confirmed sender, as Gmail's: a forged address never borrows the real sender's record. Before, the AI got
    // no history at all.
    const confirmed = !!(facts && facts.auth && facts.auth.dmarc === 'pass');
    if (!history && tooEarly && confirmed && recorded && !recorded.first && !(gmailHistory && MH.historyFromGmail(gmailHistory))) { history = recorded; own = recorded; }
    return {
        mailer: mailerOf(E, facts, result.linkUrls),
        history,
        senderAgeDays: typeof senderAge === 'number' && isFinite(senderAge) ? Math.max(0, Math.round(senderAge)) : null,
        historyRecord: {
            given: history || null, source: !history ? null : history === own ? 'service' : 'gmail',
            service: recorded || null, sinceInstall: !!(tooEarly && recorded),
            gmail: gmailHistory ? MH.historyFromGmail(gmailHistory) : null,
            readerWrote: gmailHistory && typeof gmailHistory.wrote === 'boolean' ? gmailHistory.wrote : null
        }
    };
}

// (0.6.245) The sender's history as the service knew it when it judged the email, for the record and the retraining export
// (aiFacts5.history), so that a later model can learn from real histories. Recorded whether or not the AI was given it:
//   given        the history the AI read (or null), and its source ('service': the service's own records; 'gmail': the
//                reader's mailbox, mailbox-history.js);
//   service      the service's own history of the sender, also when the AI wasn't given it because the sender was first
//                seen in the learning period (sinceInstall: then it is only as old as the install);
//   gmail        what the reader's mailbox said, when it was asked; readerWrote: the reader has written to the sender;
//   missing      why the AI was given no history: 'inside' (mail from your own people), 'no-sender' (no sender address
//                the service tracks: a relay, a notification), 'unverified' (Gmail didn't confirm the sender, so neither
//                its records nor the mailbox are asked), 'learning' (first seen in the learning period, mailbox not asked),
//                'unknown' otherwise.
// A history is a fact like any other, never a verdict: an account taken over writes from the same long, clean history
// (the training pairs such twins on purpose: TinyPhishLLM_Private_Training's make-dataset.js --known-pairs).
// Never content: counts, days and yes/no answers.
const HISTORY_MISSING = ['inside', 'no-sender', 'unverified', 'learning', 'unknown'];
function historyRecordOf(rec, { inside = false, verified = true } = {}) {
    const r = rec || {};
    let missing = null;
    if (!r.given) missing = inside ? 'inside' : r.gmail ? 'unknown'
        : !r.service ? (verified ? 'no-sender' : 'unverified')
        : r.sinceInstall ? (verified ? 'learning' : 'unverified') : 'unknown';
    return Object.assign({}, r, { missing });
}
function cleanHistory(h) {
    if (!h || typeof h !== 'object') return null;
    const num = (v) => (typeof v === 'number' && isFinite(v) ? Math.max(0, Math.round(v)) : null);
    if (h.first) return { first: true };
    return {
        days: num(h.days), emails: num(h.emails) || 0,
        ...(h.activeDays !== undefined ? { activeDays: num(h.activeDays) } : {}),
        ...(h.safe ? { safe: true } : {}), ...(h.phish ? { phish: true } : {}),
        ...(Array.isArray(h.breaks) ? { breaks: h.breaks.filter(b => ['dkim', 'via', 'reply', 'links', 'attach'].includes(b)) } : {})
    };
}
function cleanHistoryRecord(x) {
    if (!x || typeof x !== 'object') return null;
    return {
        given: cleanHistory(x.given), source: ['service', 'gmail'].includes(x.source) ? x.source : null,
        service: cleanHistory(x.service), sinceInstall: x.sinceInstall === true,
        gmail: cleanHistory(x.gmail), readerWrote: typeof x.readerWrote === 'boolean' ? x.readerWrote : null,
        missing: HISTORY_MISSING.includes(x.missing) ? x.missing : null
    };
}

// For the record and the export: only the known keys, each a label, a number, a yes/no or a short list (never content).
function cleanContext(x) {
    if (!x || typeof x !== 'object') return null;
    const num = (v) => (typeof v === 'number' && isFinite(v) ? Math.max(0, Math.round(v)) : null);
    const lab = (v, max = 60) => (typeof v === 'string' && v ? v.replace(/[^\w .@:+-]/g, '').slice(0, max) : null);
    const h = x.history;
    const t = x.thread;
    return {
        category: Object.values(CATEGORIES).includes(x.category) ? x.category : null,
        unsubscribe: ['one-click signed', 'listed'].includes(x.unsubscribe) ? x.unsubscribe : null,
        mailer: lab(x.mailer),
        history: !h ? null : h.first ? { first: true } : {
            days: num(h.days), emails: num(h.emails) || 0,
            ...(h.activeDays !== undefined ? { activeDays: num(h.activeDays) } : {}),
            ...(h.safe ? { safe: true } : {}), ...(h.phish ? { phish: true } : {}),
            ...(Array.isArray(h.breaks) ? { breaks: h.breaks.filter(b => ['dkim', 'via', 'reply', 'links', 'attach'].includes(b)) } : {})
        },
        thread: !t ? null : { reply: !!t.reply, size: num(t.size), readerWrote: typeof t.readerWrote === 'boolean' ? t.readerWrote : null },
        recipients: num(x.recipients),
        senderAgeDays: num(x.senderAgeDays),
        // (0.6.145) What the route checks found (src/engine/route.js), by kind, for a later input format: kept by the retraining
        // export, read by no model yet.
        ...(Array.isArray(x.route) && x.route.some(k => ROUTE_KINDS.includes(k)) ? { route: [...new Set(x.route.filter(k => ROUTE_KINDS.includes(k)))] } : {})
    };
}
const ROUTE_KINDS = ['route-unrelated-server', 'route-resent-copy', 'route-old-signature', 'route-server-listed', 'dkim-appended', 'dkim-unsigned-header'];

// (0.6.161) Facts recorded for a future input format (format 5), read by no model today: the model's input (vendor/spruce/ai.js
// modelInputParts, format 4) is unchanged, and changes only with a new model. Kept on an email's record (rec.aiFacts5) as they
// were on arrival, and given to the retraining export, so a later model can learn from them. Never content: yes/no answers,
// a brand's name, hosts and domains already in the record, an HTTP status. Each part is null when unknown or not looked at.
//   landing       [{ host, status, password, formElsewhere, brand, brandOwner, signIn, parked, redirect }] (0.6.163: and on the
//                 record only, redirectHost and signInWordsException when so), the pages the
//                 first links led to (src/intel/landing.js, Settings → Policy → Landing page), at most LANDING_FACTS; null
//                 when no page was read (the setting off, mail from inside or Trusted senders, nothing to read);
//   route         { unrelatedServer, resentCopy, oldSignature, serverListed, listedTrainable } (src/engine/route.js, 0.6.145):
//                 the delivering server isn't the sender's nor in its SPF, a signed email re-sent to others (DKIM replay),
//                 a signature days old, the server on a list (listedTrainable: on a list whose terms allow training, so not
//                 only Spamhaus, abuse.ch or Lumu); null when Gmail's record of it wasn't read, or for mail from inside;
//   linkSitesNew  [{ site, first }], the email's first LINK_SITES link sites (registrable domains; never your own, a big
//                 brand's or a free-mail service's): first, no earlier email to the organization in the re-check window
//                 (RECHECK_DAYS) had it (pipeline.js linkSitesNew, from the re-check index); null when unknown (re-checking
//                 off, or not looked up);
//   senderMx      (0.6.162) whether the sender's domain can receive mail: mail servers (MX), or an address (A/AAAA) as the
//                 implicit MX; false for a null MX, none, or a domain that doesn't exist (src/intel/mailrecords.js); null when
//                 not looked up (mail from inside, Trusted senders) or the lookup failed.
const LANDING_FACTS = 3, LINK_SITES = 5;
const NO_TRAINING_LISTS = /URLhaus|ThreatFox|abuse\.ch|Spamhaus|Lumu/i;
function facts5Of({ landing = null, signals = [], routeServer = null, routeFound = [], inside = false, senderMx = null, history = null, selfName = null, dmarcUsual = null, gapSigns = null } = {}) {
    const kinds = new Set((signals || []).map(s => s && s.kind).filter(Boolean));
    const found = Array.isArray(routeFound) ? routeFound : [];
    return cleanFacts5({
        landing: Array.isArray(landing) ? landing : null,
        route: inside || !routeServer ? null : {
            unrelatedServer: kinds.has('route-unrelated-server'), resentCopy: kinds.has('route-resent-copy'), oldSignature: kinds.has('route-old-signature'),
            serverListed: found.length > 0, listedTrainable: found.some(n => !NO_TRAINING_LISTS.test(String(n || '')))
        },
        linkSitesNew: null,
        senderMx: inside || typeof senderMx !== 'boolean' ? null : senderMx,
        history, selfName, dmarcUsual, gapSigns
    });
}
// Only the known keys, each of its kind. forExport: as the retraining export gives them (sites and hosts with the organization's
// domains replaced by mapHost; a listed server only when a list that allows training has it, else unknown).
function cleanFacts5(x, { forExport = false, mapHost = (h) => h } = {}) {
    if (!x || typeof x !== 'object') return null;
    const yes = (v) => v === true;
    const host = (v) => (typeof v === 'string' && /^[a-z0-9.-]{1,253}$/i.test(v) ? mapHost(v.toLowerCase()) : '');
    const landing = Array.isArray(x.landing) ? x.landing.filter(p => p && typeof p === 'object' && host(p.host)).slice(0, LANDING_FACTS).map(p => ({
        host: host(p.host), status: Number.isInteger(p.status) && p.status >= 0 && p.status < 1000 ? p.status : 0,
        password: yes(p.password), formElsewhere: yes(p.formElsewhere),
        brand: typeof p.brand === 'string' ? p.brand.replace(/[^\w .&'-]/g, '').slice(0, 40) : '',
        brandOwner: ['yes', 'no', 'unsure'].includes(p.brandOwner) && p.brand ? p.brandOwner : '',
        signIn: yes(p.signIn), parked: yes(p.parked), redirect: yes(p.redirect),
        // (0.6.163) On the record only (the email's page), not in the export: the redirect's target host (never followed), and
        // that the page was read as a sign-in address (its query left out: src/intel/landing.js).
        ...(!forExport && p.redirect === true && host(p.redirectHost) ? { redirectHost: host(p.redirectHost) } : {}),
        ...(!forExport && p.signInWordsException === true ? { signInWordsException: true } : {})
    })) : null;
    const r = x.route && typeof x.route === 'object' ? x.route : null;
    const route = r ? {
        unrelatedServer: yes(r.unrelatedServer), resentCopy: yes(r.resentCopy), oldSignature: yes(r.oldSignature),
        serverListed: forExport ? (yes(r.listedTrainable) ? true : yes(r.serverListed) ? null : false) : yes(r.serverListed),
        ...(forExport ? {} : { listedTrainable: yes(r.listedTrainable) })
    } : null;
    const linkSitesNew = Array.isArray(x.linkSitesNew) ? x.linkSitesNew.filter(s => s && host(s.site) && typeof s.first === 'boolean').slice(0, LINK_SITES).map(s => ({ site: host(s.site), first: s.first })) : null;
    return { landing, route, linkSitesNew, senderMx: typeof x.senderMx === 'boolean' ? x.senderMx : null,
        // (0.6.245) The sender's history as known when judged (historyRecordOf), and whether the sender's name is the reader's
        // own (a verified personal account under the reader's name: analyze.js self-personal; null when not looked at).
        history: cleanHistoryRecord(x.history), selfName: typeof x.selfName === 'boolean' ? x.selfName : null,
        // (0.6.273) The sender's usual DMARC failure (src/standing.js): true, false, or null (not that kind of failure).
        dmarcUsual: typeof x.dmarcUsual === 'boolean' ? x.dmarcUsual : null,
        // (0.6.275) The newer rule signs that fired, by kind (src/engine/gap-signs.js and others), or null when none.
        gapSigns: Array.isArray(x.gapSigns) && x.gapSigns.length ? x.gapSigns.filter(k => typeof k === 'string' && /^[a-z-]{3,40}$/.test(k)).slice(0, 12) : null };
}

module.exports = { CATEGORIES, categoryOf, unsubscribeOf, mailerOf, historyOf, threadOf, arrivalFacts, checkFacts, cleanContext, facts5Of, cleanFacts5, historyRecordOf, cleanHistoryRecord, HISTORY_MISSING, LANDING_FACTS, LINK_SITES };
