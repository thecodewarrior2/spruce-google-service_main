'use strict';
// (0.6.275) Signs for tricks the other checks let through, found by measuring the checks on a district's own mail and on
// published phishing, and by comparing them with what phishing looked like in 2025-2026:
//   user-page-lure        a link to a page anyone can put up (a site builder, cloud storage, a form service), from a sender
//                         Gmail didn't confirm or writing for the first time, with document or sign-in wording;
//   high-risk-request     (raised) money, bank details, payroll or a password asked for from a free-mail account, not
//                         as a reply to the reader;
//   sender-pattern-break  a sender with standing writing unlike its usual mail (a new Reply-To, a link site it never used,
//                         another signing domain) and asking for something or linking to a page anyone can put up: how a
//                         vendor's or a neighbouring district's account taken over looks;
//   link-carries-reader   a link with the reader's own address in it (plain, %-encoded or base64): phishing kits fill in
//                         the sign-in page with it (Tycoon 2FA, EvilProxy). Not a mailing service's tracker, an
//                         unsubscribe link, nor the confirmed sender's own site;
//   reply-to-personal     a company's address whose replies go to a free-mail account, with a request;
//   role-name-outside     "Payroll Department", "IT Help Desk", "Superintendent" or the organization's own name as the
//                         sender's name on a free-mail account or a sender Gmail didn't confirm;
//   (0.6.275) it-notice-outside   an IT notice (voicemail, fax, mailbox full, password expiring, MFA to set up again, a
//                         document shared or waiting for a signature) from outside, linking away from the sender's own site,
//                         from a sender Gmail couldn't confirm, writing for the first time or on free mail;
//   job-scam              a job offer with weekly pay, a move to WhatsApp, Telegram or text, or a check to cash (the scams
//                         sent to students and staff from taken-over school accounts);
//   unverified-urgent-ask an email Gmail couldn't confirm (DMARC missing or failed) pressing for an account or payment
//                         action now: 1, enough to tip an email that has something else.
// (0.6.284) Four more, from checking the service against the kinds of phishing seen in 2025-2026 (made-up emails of each):
//   scareware             "your computer is infected", "viruses detected", "your protection expired" with a link, from a
//                         sender writing for the first time, unconfirmed or on free mail; 3 when it also asks to renew, pay
//                         or call;
//   role-name-outside     (widened) the organization's own name ("Maple Schools Payroll") on a confirmed outside domain
//                         writing for the first time, with a link or a request: a cloned internal notice;
//   calendar-links        a calendar invitation's links to another site than the sender's, with sign-in, document or
//                         account words, from a sender writing for the first time, unconfirmed or on free mail (the name was
//                         in the AI's format 6 since 0.6.283, but nothing gave it);
//   macro-lure            a document with macros whose email or file says to enable editing, content or macros, from a
//                         sender writing for the first time, unconfirmed or on free mail.
// (0.6.290) From replaying published phishing collections (a researcher's archive, a honeypot's) against the district's own mailbox:
//   it-notice-outside     (widened) also "upgrade your mail quota", an email account's deactivation or shutdown, "mail
//                         delivery failed", "contact the IT service desk", "someone has your password", an unusual sign-in;
//                         and the same notices in Spanish, Portuguese, French, German, Russian and Chinese. Not "account will
//                         be deleted", "call the service desk", "migration" or "message blocked": vendors write those too;
//   foreign-account-lure  an account, membership or payment problem in Spanish, Portuguese, French, German or Italian
//                         (suspended, payment refused, a fine or tax debt, details to confirm), linking elsewhere, not a
//                         reply, from a sender writing for the first time, unconfirmed or on free mail: the AI misses these;
//   address-in-subject    the reader's own address in the subject, from an unconfirmed sender or free mail, not a reply
//                         ("Your mailbox kim@… expires today"): confirmed vendors do it too, so only then.
// The three are not given to the AI's input (format 6 has no words for the new two; it-notice-outside keeps its own).
// (0.6.291) From a district's reported email (a paid firm's "SAM renewal" notice, scored safe):
//   gov-registration-fee  a renewal or expiry notice for a registration the government keeps for free (SAM.gov's entity
//                         registration with its UEI and CAGE code, Grants.gov, a state's annual report or certificate of
//                         status, labor-law posters), from a sender that isn't a .gov or .mil address, not a reply, linking
//                         elsewhere, and either saying it isn't the government ("an independent firm", a fee: 4) or
//                         addressing the reader's own registration with no link to a .gov site (3). Not given to the AI.
// scareware and macro-lure are not given to the AI (its format 6 has no words for them); calendar-links and role-name-outside are.
// Each is recorded for the AI's next input format (aiFacts5.gapSigns): the current model's input is unchanged.
const ST = require('../standing');

// Sites where anyone can put up a page (src/pipeline.js refuses them as allowed link domains too).
const OPEN_HOSTING = new Set(['github.io', 'gitlab.io', 'blogspot.com', 'wordpress.com', 'wixsite.com', 'weebly.com', 'squarespace.com', 'square.site',
    'godaddysites.com', 'webflow.io', 'netlify.app', 'vercel.app', 'herokuapp.com', 'glitch.me', 'onrender.com', 'workers.dev', 'pages.dev', 'web.app',
    'firebaseapp.com', 'r2.dev', 'notion.site', 'gitbook.io', 'framer.app', 'carrd.co', 'mystrikingly.com', 'jimdosite.com', 'surge.sh', 'replit.app',
    'repl.co', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'azurewebsites.net', 'cloudfront.net', 'amplifyapp.com', 'appspot.com', 'blob.core.windows.net',
    'typeform.com', 'jotform.com', 'formstack.com', 'wufoo.com', 'canva.site', 'my.canva.site', 'linktr.ee', 'ipfs.io', 'dweb.link']);
// Pages on big platforms anyone can make: Google Sites and Forms, Microsoft Forms, published Google Docs.
const USER_PAGE_PATHS = [
    (h, p) => h === 'sites.google.com',
    (h, p) => h === 'docs.google.com' && /^\/(forms\/|document\/d\/e\/|presentation\/d\/e\/|drawings\/)/.test(p),
    (h, p) => h === 'forms.gle',
    (h, p) => h === 'forms.office.com' || h === 'forms.microsoft.com'
];
const LURE_WORDS = /\b(sign[ -]?in|log[ -]?in|verify|verification|password|credentials?|(?:view|open|review|access|download)(?:\s+the)?\s+(?:document|file|attachment|invoice|statement|proposal|agreement|contract|message|pdf)|shared (?:a |the )?(?:file|document|folder)|secure (?:message|document|file)|voice ?mail|e-?sign(?:ature)?|docusign|invoice|remittance|payment (?:details|advice)|direct deposit|payroll|w-?2|benefits enrollment|mailbox (?:is )?full|storage (?:is )?full|account (?:will be )?(?:suspended|deactivated|closed))\b/i;
// (0.6.285) The organization's own name in a sender's name. The first word of its domain alone isn't its name: it is often a
// town's or a county's ("maple" of maple-schools.example), which a local shop, ranch or bank carries too ("Maple Ranch
// Supply"). It counts only when used as the organization's name: followed by a school-system word ("Maple Schools", "Maple
// County Schools", "Maple School District", "Maple ISD") or a department's ("Maple Payroll", "Maple HR", "Maple IT"), or
// as "School District of Maple". A domain of several words ("maple-schools") is the whole name and counts by itself.
// orgDomains: the organization's domains; the words are those of each domain's first label (at least 4 letters), "-" and
// "_" read as spaces.
const ORG_SYSTEM_WORDS = '(?:(?:county|city|area|public|unified|independent|consolidated|community|regional|parish|township|union)\\s+)*'
    + '(?:schools?|school\\s+(?:district|system|board)|district|schools?\\s+district|isd|usd|cusd|board\\s+of\\s+education|academy|education|'
    + 'payroll|hr|human\\s+resources|benefits|finance|business\\s+office|accounts?\\s+payable|accounting|it|technology|tech|help\\s?desk|service\\s?desk|'
    + 'superintendent|administration|admin|staff|employees?|notifications?|alerts?|security)\\b';
function orgNameWords(orgDomains) {
    return [...new Set((orgDomains || []).map(d => String(d).toLowerCase().split('.')[0].replace(/[-_]+/g, ' ').trim()).filter(n => n.replace(/\s+/g, '').length >= 4))];
}
function claimsOrgName(name, orgDomains) {
    const lower = String(name || '').toLowerCase().replace(/["']/g, '').replace(/[-_]+/g, ' ').replace(/\s+/g, ' ').trim();
    if (!lower) return false;
    return orgNameWords(orgDomains).some(n => {
        const w = n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+');
        // A domain of several words ("maple-schools") is the organization's whole name: it counts by itself.
        if (n.includes(' ') && new RegExp(`(?:^|\\W)${w}(?:\\W|$)`, 'i').test(lower)) return true;
        return new RegExp(`(?:^|\\W)${w}\\s+${ORG_SYSTEM_WORDS}`, 'i').test(lower)
            || new RegExp(`\\b(?:schools?|school\\s+district|district|board\\s+of\\s+education)\\s+of\\s+(?:the\\s+)?${w}(?:\\W|$)`, 'i').test(lower);
    });
}
const ROLE_NAME = /^\s*(?:the\s+)?(?:payroll|human resources|hr|benefits|finance|accounts payable|accounting|it|technology|tech|information technology|help ?desk|service ?desk|it support|tech support)(?:\s+(?:department|dept\.?|office|team|services|support|help ?desk|service ?desk|admin(?:istrator)?|notifications?))*\s*$|^\s*(?:the\s+)?(?:office of the\s+)?superintendent(?:'s office)?\s*$|^\s*(?:district|school)\s+(?:payroll|hr|it|technology|administration|admin)\b/i;
const IT_NOTICE = /\b(voice ?mail (?:message|received|waiting)|new voice ?mail|missed (?:call|voice ?mail)|(?:incoming|new) fax|fax (?:message|received|document)|mailbox (?:is )?(?:full|almost full|over (?:its )?quota)|storage (?:is )?(?:full|almost full)|(?:over|exceeded) (?:your |the )?(?:storage |mailbox )?quota|password (?:will )?expir(?:es|ing|ed|y)|(?:keep|retain) (?:your |the )?(?:current |same )?password|(?:re-?enroll|re-?register|set up|reset|update)(?: your)? (?:mfa|2fa|two[- ]factor|multi[- ]factor|authenticator)|(?:mfa|2fa|two[- ]factor|multi[- ]factor) (?:will be )?(?:expir|disabled|reset|re-?enroll|update)|shared (?:a |the )?(?:document|file|folder) with you|documents? (?:pending|awaiting|waiting for) (?:your )?(?:signature|review|approval)|(?:pending|undelivered|held|quarantined) (?:messages?|emails?)|release (?:your )?(?:pending |held )?(?:messages?|emails?)|(?:e-?mail|mail ?box|mail) quota|upgrade (?:your |their |the )?(?:e-?mail |mail ?box |mail |account )?(?:quota|storage|mail ?box)|(?:e-?mail|mail ?box|webmail) (?:account )?(?:deactivation|shut ?down)|(?:mail ?box|e-?mail account)\b[^.\n]{0,30}\b(?:will|would|shall) be (?:shut ?down|deactivated|terminated|closed|disabled|deleted|suspended)|mail delivery (?:failed|failure)|(?:contact|call) (?:the |our )?it (?:service ?desk|help ?desk)|someone (?:has|knows|used) your password|unusual (?:sign-?in|login) (?:activity|attempt))\b/i;
// (0.6.290) The same notices in Spanish, Portuguese, French, German, Russian and Chinese (no \b: it is ASCII-only).
const IT_NOTICE_INTL = /(desactivaci[oó]n de (?:su |tu |la )?(?:correo|cuenta)|buz[oó]n (?:de correo )?(?:est[aá] )?(?:lleno|excedido)|cuota de (?:correo|buz[oó]n)|mensajes? (?:bloqueados?|retenidos?|en cuarentena)|caixa (?:de correio|postal) (?:est[aá] )?(?:cheia|lotada)|mensagens? (?:bloqueadas?|retidas?|em quarentena)|messages? (?:bloqu[ée]s?|mis en quarantaine)|e-?mails? mis en quarantaine|bo[iî]te (?:aux lettres|mail|de r[ée]ception) (?:est )?(?:pleine|satur[ée]e)|quota de (?:messagerie|stockage)|postfach (?:ist )?(?:voll|deaktiviert|gesperrt)|(?:blockierte|zur[üu]ckgehaltene) (?:nachrichten|e-?mails)|почтов\S* ящик|未送达的邮件|邮箱(?:已满|将|过期|升级|验证)|电子邮件.{0,6}(?:风险|过期|升级|验证))/i;
const JOB_WORDS = /\b(job offer|(?:remote|part[- ]time|online|flexible) (?:job|work|position|role|opportunit(?:y|ies))|personal assistant|(?:secret|mystery) shopper|(?:we are |now |currently )?hiring|work from home|position (?:is )?(?:available|open)|job (?:opportunity|opening|position)|(?:earn|pay(?:ing)?|salary of)\s*\$\s?\d{2,4}(?:\.\d\d)?\s*(?:per|a|\/)\s*(?:week|wk|hour|hr|day))\b/i;
const WEEKLY_PAY = /\$\s?\d{2,4}(?:,\d{3})?(?:\.\d\d)?\s*(?:per|a|\/|each)\s*(?:week|wk)\b|\bweekly (?:pay|salary|wage)/i;
const OFF_CHANNEL = /\b(whats ?app|telegram|signal app|text (?:me|my cell|my number)|(?:cell|mobile|personal) (?:phone )?(?:number|no\.?)|google voice|reach me (?:at|on))\b/i;
const CHECK_SCAM = /\b(?:cash(?:ier'?s)? (?:a |the )?che(?:ck|que)|mobile deposit|deposit (?:the |this )?che(?:ck|que)|send (?:you )?a che(?:ck|que)|purchase (?:the |some )?(?:equipment|supplies|gift cards?)|gift cards?|bitcoin|zelle (?:the |me )?)\b/i;
const URGENT = /\b(urgent(?:ly)?|immediately|within (?:24|48|12) hours|act now|right away|as soon as possible|asap|final (?:notice|warning|reminder)|(?:expires?|expiring|suspended|deactivated|terminated|locked) (?:today|soon|now|within)|last (?:chance|warning)|failure to (?:comply|respond|act))\b/i;
// (0.6.290) An account, membership or payment notice in Spanish, Portuguese, French, German or Italian: suspended, payment
// refused, a fine or tax debt to settle, details to update.
const ACCOUNT_LURE_INTL = /((?:tu|su) (?:cuenta|membres[ií]a|suscripci[oó]n|servicio) (?:ha sido |ser[aá] |est[aá] |se encuentra |puede ser |podr[aá] ser |fue )?(?:temporalmente )?(?:suspendid[ao]|bloquead[ao]|desactivad[ao]|cancelad[ao]|restringid[ao])|(?:cuenta|membres[ií]a) (?:en suspensi[oó]n|desactivada|suspendida|bloqueada)|(?:cobro|pago|mensualidad) (?:mensual )?(?:ha sido |fue )?(?:rechazad[ao]|denegad[ao])|problema (?:de|en el|con (?:el|tu|su)) (?:pago|cobro)|error de pago|(?:multa|infracci[oó]n) (?:de tr[aá]fico )?(?:no pagada|pendiente|registrada)|obligaciones tributarias?|(?:volver a )?activar (?:tu|su) cuenta|(?:verifi(?:que|ca)|actualic?(?:e|a)|confirm(?:e|a)) (?:sus|tus|su|tu) (?:datos|informaci[oó]n|cuenta)|(?:sua|seu) (?:conta|assinatura|cadastro|cart[aã]o) (?:foi |ser[aá] |est[aá] )?(?:suspens[ao]|bloquead[ao]|desativad[ao])|pagamento (?:foi )?(?:recusado|negado)|atualize (?:seus|os seus) dados|(?:compte|abonnement) (?:a [ée]t[ée] |est |sera )?(?:suspendu|bloqu[ée]|d[ée]sactiv[ée]|restreint)|compte suspect|paiement (?:a [ée]t[ée] )?(?:refus[ée]|rejet[ée])|(?:mettre [àa] jour|v[ée]rifier|confirmer) (?:vos|votre) (?:informations|coordonn[ée]es|compte)|(?:ihr|dein) (?:konto|abonnement|zugang) (?:wurde |wird |ist )?(?:gesperrt|eingeschr[äa]nkt|deaktiviert|gek[üu]ndigt)|(?:[üu]berpr[üu]fen|best[äa]tigen|aktualisieren) sie (?:ihre|ihr) (?:konto|daten|informationen|kontoinformationen)|zahlung (?:wurde )?(?:abgelehnt|fehlgeschlagen)|wir ben[öo]tigen (?:noch )?(?:einige )?informationen|(?:il tuo|il suo) (?:account|conto|abbonamento) (?:[èe] stato |sar[àa] )?(?:sospeso|bloccato|disattivato))/i;
// (0.6.291) A registration the government keeps for free (SAM.gov's entity registration with its UEI and CAGE code,
// Grants.gov, a state's annual report or certificate of status, the labor-law posters), and its renewal or expiry.
const GOV_REGISTRATION = /\b(SAM\.gov|SAM (?:registration|renewal|account|entity|profile)|System for Award Management|(?:UEI|CAGE)(?: code| number| ID)?|Grants\.gov (?:registration|account)|annual (?:report|statement of information) (?:filing|is due|due|requirement)|certificate of (?:good standing|status|existence)|labor law posters?|(?:federal|state) (?:and (?:federal|state) )?(?:labor|employment) (?:law )?posters?)\b/i;
const REGISTRATION_DUE = /\b(renew(?:al|ing)?|expir(?:e|es|ed|ing|ation)|lapse[ds]?|deactivat(?:e|ed|ion)|inactive|re-?activat(?:e|ion)|annual (?:renewal|registration|update)|past due|due (?:date|now|by|soon))\b/i;
const YOUR_REGISTRATION = /\byour (?:SAM|registration|entity|UEI|CAGE|annual report|business registration|company'?s? registration|(?:labor law |workplace |compliance )?posters?|organization'?s? registration)\b/i;
// What a paid registration service writes to stay lawful: it isn't the government.
const NOT_THE_GOVERNMENT = /\b(independent (?:firm|company|third[- ]party|service|organization)|third[- ]party (?:service|firm|registration|provider|company)|not (?:affiliated|associated|endorsed|connected) with (?:the |any )?(?:U\.?S\.? |federal |state )?(?:government|agency|SAM|GSA|department)|not a government agency|(?:we|our firm|our company) (?:facilitate|assist|help)s? (?:with )?(?:the )?(?:process|businesses|registrants|organizations)|(?:processing|service|filing|consulting) fee)\b/i;
const ACCOUNT_ASK = /\b((?:verify|confirm|update|validate|re-?activate|unlock|restore) (?:your |the )?(?:account|payment|billing|password|credentials|information|details|email|mailbox|identity)|payment (?:is )?(?:overdue|past due|failed|declined)|invoice (?:is )?(?:overdue|past due)|(?:account|mailbox) (?:has been |will be )?(?:suspended|locked|disabled|deactivated|terminated))\b/i;
// (0.6.284) Scareware's words, and the purchase or call it presses for.
const SCARE = /\b((?:\d+|several|multiple) (?:viruses|threats|trojans|infections|malware (?:files|items)) (?:were |have been )?(?:detected|found)|(?:virus(?:es)?|malware|trojans?|spyware|threats?) (?:were |was |has been |have been )?detected on your (?:computer|device|pc|laptop|phone|mac|system)|your (?:computer|device|pc|laptop|phone|mac|system) (?:is|has been|may be) (?:infected|hacked|compromised|at risk)|your (?:antivirus|anti-virus|virus protection|security protection|security subscription|protection|norton|mcafee) (?:subscription |plan |license )?(?:has )?(?:expired|expires today|is expiring|will expire)|(?:files|photos) (?:will be|are being) (?:damaged|deleted|lost|encrypted))\b/i;
const SCARE_ASK = /\b(renew|subscription|license|call (?:us|our|the|now|support|toll)|support (?:line|number)|toll[- ]free|pay (?:now|today)|order now|activate (?:your )?protection|purchase)\b/i;
// (0.6.284) A document's request to let its macros run.
const ENABLE_MACROS = /\b(enable (?:editing|content|macros?)|enable (?:editing|content) (?:and|&|then) (?:enable )?(?:editing|content)|click (?:on )?["“']?enable|allow (?:the )?macros?|macros? (?:must|need to) be enabled|protected view)\b/i;
// Meeting and scheduling services, and the help pages their invitations link to (Webex's are on cisco.com).
const MEETING_HOSTS = /(^|\.)(zoom\.us|zoom\.com|teams\.microsoft\.com|teams\.live\.com|meet\.google\.com|webex\.com|cisco\.com|support\.google\.com|support\.microsoft\.com|gotomeeting\.com|goto\.com|calendly\.com|calendar\.google\.com|outlook\.office(?:365)?\.com)$/i;
const MEETING_PASSWORD = /\b(?:(?:meeting|event|webinar|session|attendee|access|numeric|video|phone|audio)\s+)?(?:password|passcode|pass code|pin)\s*(?:\([^)]{0,30}\)\s*)?[:=#]\s*\S+/gi;
const UNSUBSCRIBE_PATH = /unsub|opt-?out|optout|preferences|manage[-_]?(?:subscription|email|preferences)|email-?settings|subscription/i;

const regOf = (E, h) => { const x = String(h || '').toLowerCase().replace(/\.$/, ''); try { return E.registrableDomain(x) || x; } catch (e) { return x; } };
const urlOf = (u) => { try { return new URL(u); } catch (e) { return null; } };
const domOf = (a) => String(a || '').toLowerCase().split('@').pop();
const ownLink = (j) => j && !j.hidden && !j.quoted && !j.mention;

// The page anyone can put up a link goes to (its host), or ''.
function userPageOf(E, url) {
    const u = urlOf(url);
    if (!u || !/^https?:$/.test(u.protocol)) return '';
    const h = u.hostname.toLowerCase(), reg = regOf(E, h);
    if (OPEN_HOSTING.has(h) || OPEN_HOSTING.has(reg)) return h;
    if (USER_PAGE_PATHS.some(f => f(h, u.pathname))) return h;
    try { if (E.cloudStoragePage(u.href)) return h; } catch (e) { /* not one */ }
    return '';
}

// Whether a link's address holds the reader's address (plain, %-encoded, base64 in any of its three alignments).
function carriesAddress(url, address) {
    const a = String(address || '').toLowerCase();
    if (!a || !a.includes('@')) return false;
    let s = String(url || '');
    for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(s); if (d === s) break; s = d; } catch (e) { break; } }
    if (s.toLowerCase().includes(a)) return true;
    // base64 (and base64url) of the address, wherever it starts: the middle of each alignment's encoding is stable.
    for (let k = 0; k < 3; k++) {
        const enc = Buffer.from('xx'.slice(0, k) + a).toString('base64').replace(/=+$/, '');
        const mid = enc.slice(k ? 4 : 0, enc.length - 4);
        if (mid.length < 8) continue;
        const url64 = mid.replace(/\+/g, '-').replace(/\//g, '_');
        if (s.includes(mid) || s.includes(url64)) return true;
    }
    return false;
}

// o: { ctx, inside, verified, relay, bodyText, subject, signals (to adjust), impersonator (RegExp) }. Returns signs to add.
function gapSigns(E, facts, judged, o) {
    const { ctx = {}, inside, verified, relay, bodyText = '', subject = '', attachmentText = '', signals = [], impersonator = null } = o;
    if (inside || relay) return [];
    const out = [];
    const sender = String(facts.senderAddress || '').toLowerCase();
    const senderReg = regOf(E, domOf(sender));
    const personal = (() => { try { return E.isPersonalMailDomain(domOf(sender)); } catch (e) { return false; } })();
    const text = `${subject}\n${bodyText}\n${String(attachmentText).slice(0, 4000)}`;
    const realReply = !!(facts.inReplyTo || (facts.references || []).length) && !(ctx.threadSize === 1);
    const asks = signals.some(x => x && x.kind === 'high-risk-request') || (impersonator ? impersonator.test(text) : false);
    const links = (judged || []).filter(ownLink);

    // user-page-lure
    const pages = [...new Set(links.map(j => userPageOf(E, j.finalUrl || j.url) || userPageOf(E, j.url)).filter(h => h && regOf(E, h) !== senderReg))];
    const fresh = !verified || !!ctx.firstTime;
    const lureWords = LURE_WORDS.test(text) || links.some(j => LURE_WORDS.test(String(j.text || '')));
    // A sharing service's own notice (share-lure) already counts the shared page: the same trick isn't counted twice.
    const shareNotice = signals.some(x => x && x.kind === 'share-lure');
    if (pages.length && fresh && lureWords && !shareNotice) {
        // A sender with no DMARC record whose mail server SPF confirmed (some school districts publish none): 2, as for a
        // confirmed first-time sender; a failed or missing check otherwise: 3.
        const a = facts.auth || {};
        const spfOnly = !verified && (!a.dmarc || a.dmarc === 'none') && a.spf === 'pass';
        out.push({ weight: verified || spfOnly ? 2 : 3, kind: 'user-page-lure', text: `It links to a page anyone can put up (${pages.slice(0, 2).join(', ')}) and talks about ${/password|sign[ -]?in|log[ -]?in|verify|credential/i.test(text) ? 'signing in' : 'a document or a payment'}, from ${verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}: how phishing pages are hosted, out of reach of the lists of bad sites.` });
    }

    // high-risk-request from a free-mail account, not a reply: raised from 1 to 3
    if (personal && !realReply) {
        for (let i = 0; i < signals.length; i++) {
            const x = signals[i];
            if (x && x.kind === 'high-risk-request' && x.weight < 3) {
                signals[i] = Object.assign({}, x, { weight: 3, raisedFrom: x.weight, text: `${x.text} It comes from a free-mail account and doesn't answer anything the reader wrote, as payroll, gift-card and bank-change fraud does.` });
            }
        }
    }

    // sender-pattern-break
    if (verified && ctx.standingDoc && !personal) {
        const linkUrls = [...new Set(links.flatMap(j => [j.url, j.finalUrl]).filter(Boolean))];
        let s = null;
        try { s = ST.standingFor(ctx.standingDoc, ST.profileOf(E, facts, { linkUrls }), typeof ctx.now === 'number' ? ctx.now : Date.now()); } catch (e) { s = null; }
        const young = signals.some(x => x && /^young-link/.test(String(x.kind || '')) && x.weight > 0);
        if (s && s.kind && s.breaks && s.breaks.length && (asks || pages.length || young)) {
            const words = { dkim: 'another signing domain', via: 'another mail service', reply: 'a new Reply-To', links: 'links to a site it hasn\'t used', attach: 'an attachment it doesn\'t usually send' };
            out.push({ weight: 2, kind: 'sender-pattern-break', text: `A sender that mails you regularly, but this email differs from its usual mail (${s.breaks.map(b => words[b]).filter(Boolean).join(', ')}) and ${asks ? 'asks for something' : pages.length ? 'links to a page anyone can put up' : 'links to a new site'}: how a vendor's account taken over looks.` });
        }
    }

    // link-carries-reader
    const reader = String(ctx.mailbox || '').toLowerCase();
    if (reader) {
        const hit = links.find(j => {
            const u = String(j.url || '');
            const host = (urlOf(u) || {}).hostname || '';
            if (!host) return false;
            try { if (E.emailTrackerProvider(u)) return false; } catch (e) { /* no */ }
            if (verified && regOf(E, host) === senderReg) return false;
            if (ST.sharedSending(regOf(E, host))) return false;
            if (UNSUBSCRIBE_PATH.test(u)) return false;
            return carriesAddress(u, reader) || (j.finalUrl && carriesAddress(j.finalUrl, reader));
        });
        if (hit) {
            const host = ((urlOf(hit.url) || {}).hostname || '').toLowerCase();
            out.push({ weight: verified ? 1 : 3, kind: 'link-carries-reader', text: `A link (to ${host}) carries the reader's own email address${verified ? '' : ', from a sender Gmail couldn\'t confirm'}: phishing kits use it to fill in a fake sign-in page.` });
        }
    }

    // reply-to-personal
    if (!personal && sender) {
        const pr = (facts.replyTo || []).map(a => String(a || '').toLowerCase()).find(a => a && a !== sender && (() => { try { return E.isPersonalMailDomain(domOf(a)); } catch (e) { return false; } })());
        if (pr && asks && !signals.some(x => x && x.kind === 'colleague-reply-to')) {
            out.push({ weight: 3, kind: 'reply-to-personal', text: `It comes from ${domOf(sender)}, but replies go to a free-mail account (${domOf(pr)}), and it asks for something: a real company answers from its own address.` });
        }
    }

    // role-name-outside
    const name = String(facts.senderName || '').replace(/["']/g, '').trim();
    // (0.6.285) As the organization's name, not a place's (claimsOrgName): "Maple Ranch Supply" is a shop.
    const claimsOrg = claimsOrgName(name, ctx.orgDomains);
    const offSite = links.some(j => { const h = (urlOf(j.finalUrl || j.url) || {}).hostname; return h && regOf(E, h) !== senderReg; });
    // (0.6.284) The organization's own name on a confirmed outside domain writing for the first time, with a link or a request.
    const clone = claimsOrg && verified && !personal && !!ctx.firstTime && (links.length > 0 || asks || ACCOUNT_ASK.test(text));
    if (name && ((personal || !verified) && (ROLE_NAME.test(name) || claimsOrg) || clone)) {
        out.push({ weight: 2, kind: 'role-name-outside', text: `The sender calls itself "${name.slice(0, 60)}"${claimsOrg ? ', your organization\'s name,' : ', a department\'s name,'} but writes from ${personal ? 'a free-mail account' : verified ? `${domOf(sender)}, an outside domain writing for the first time` : 'an address Gmail couldn\'t confirm'}: your own departments write from your domain.` });
    }
    // (0.6.275) it-notice-outside
    const itNotice = IT_NOTICE.exec(text) || IT_NOTICE_INTL.exec(text);
    if (itNotice && offSite && (!verified || personal || !!ctx.firstTime)) {
        out.push({ weight: 2, kind: 'it-notice-outside', text: `It is written as an IT notice (${itNotice[0].slice(0, 40)}) but comes from outside, from ${personal ? 'a free-mail account' : verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}, and links elsewhere: your own IT and Google send these from their own addresses.` });
    }
    // (0.6.275) job-scam
    const job = JOB_WORDS.test(text) || WEEKLY_PAY.test(text);
    const jobHow = [WEEKLY_PAY.test(text) && 'weekly pay', OFF_CHANNEL.test(text) && 'a move to WhatsApp, Telegram or text', CHECK_SCAM.test(text) && 'a check, gift cards or purchases', personal && 'a free-mail account'].filter(Boolean);
    if (job && jobHow.length >= 2 && (personal || !verified || !!ctx.firstTime || OFF_CHANNEL.test(text))) {
        out.push({ weight: jobHow.length >= 3 ? 3 : 2, kind: 'job-scam', text: `It offers a job with ${jobHow.join(', ')}: the job and check scam sent to students and staff, often from taken-over school accounts.` });
    }
    // (0.6.284) scareware
    const freshOrFree = !verified || personal || !!ctx.firstTime;
    if (SCARE.test(text) && links.length && freshOrFree) {
        const ask = SCARE_ASK.test(text) || links.some(j => SCARE_ASK.test(String(j.text || '')));
        out.push({ weight: ask ? 3 : 2, kind: 'scareware', text: `It warns that the reader's computer or protection is in danger ("${(SCARE.exec(text) || [''])[0].slice(0, 50)}")${ask ? ' and presses to renew, pay or call' : ''}, from ${personal ? 'a free-mail account' : verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}: real security software warns on the computer itself, not by email.` });
    }
    // (0.6.284) calendar-links: an invitation's own links (its description, location, URL) to another site, with lure words
    const inviteLinks = (judged || []).filter(j => /^the invitation /.test(String(j.from || '')));
    const awayInvite = inviteLinks.filter(j => { const h = ((urlOf(j.finalUrl || j.url) || {}).hostname || '').toLowerCase(); return h && regOf(E, h) !== senderReg && !MEETING_HOSTS.test(h); });
    // A meeting's own password or passcode ("Meeting password: 4hT7", Webex and Zoom invitations), and the lines that carry the
    // meeting service's own links ("use the login site to view host information: https://….webex.com/…"), aren't a sign-in lure.
    const meetingLine = (line) => (line.match(/https?:\/\/[^\s"'<>]+/gi) || []).some(u => MEETING_HOSTS.test(((urlOf(u) || {}).hostname || '').toLowerCase()));
    const inviteText = String(attachmentText).split(/\n/).filter(line => !meetingLine(line)).join('\n').replace(MEETING_PASSWORD, ' ');
    if (awayInvite.length && freshOrFree && (LURE_WORDS.test(inviteText) || ACCOUNT_ASK.test(inviteText) || awayInvite.some(j => LURE_WORDS.test(String(j.text || ''))))) {
        const host = ((urlOf(awayInvite[0].finalUrl || awayInvite[0].url) || {}).hostname || '').toLowerCase();
        out.push({ weight: 2, kind: 'calendar-links', text: `A calendar invitation links to ${host} with sign-in, document or account words, from ${personal ? 'a free-mail account' : verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}: invitations are a way to put a phishing link in the calendar, past the email's own checks.` });
    }
    // (0.6.284) macro-lure
    if (signals.some(x => x && x.kind === 'macro-document' && x.weight > 0) && ENABLE_MACROS.test(text) && freshOrFree) {
        out.push({ weight: 2, kind: 'macro-lure', text: `A document with macros, and the email or file says to enable editing, content or macros ("${(ENABLE_MACROS.exec(text) || [''])[0].slice(0, 40)}"), from ${personal ? 'a free-mail account' : verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}: that is how macro malware gets to run.` });
    }
    // (0.6.275) unverified-urgent-ask
    const dm = facts.auth && facts.auth.dmarc;
    if (dm !== 'pass' && URGENT.test(text) && ACCOUNT_ASK.test(text)) {
        out.push({ weight: 1, kind: 'unverified-urgent-ask', text: `Gmail couldn't confirm the sender (DMARC ${dm || 'missing'}), and it presses for an account or payment action now: genuine notices rarely do both.` });
    }
    // (0.6.290) foreign-account-lure
    const lure = !realReply && offSite && freshOrFree && ACCOUNT_LURE_INTL.exec(text);
    if (lure) out.push({ weight: 2, kind: 'foreign-account-lure', text: `It says an account, membership or payment has a problem ("${lure[0].slice(0, 50)}") and links elsewhere, from ${personal ? 'a free-mail account' : verified ? 'a sender writing for the first time' : 'a sender Gmail couldn\'t confirm'}.` });
    // (0.6.290) address-in-subject
    if (reader && String(subject).toLowerCase().includes(reader) && (!verified || personal) && !realReply) out.push({ weight: 1, kind: 'address-in-subject', text: 'The subject names your own email address, from a sender Gmail couldn\'t confirm or a free-mail account: a mass lure filling in each address.' });
    // (0.6.291) gov-registration-fee: a renewal notice for a free government registration from a sender that isn't the
    // government, linking elsewhere: firms that charge for what the agency does for free, written to look like its notice.
    const regHit = GOV_REGISTRATION.exec(text);
    if (regHit && !realReply && REGISTRATION_DUE.test(text) && links.length) {
        const gov = h => /\.(?:gov|mil|fed\.us)$/i.test(String(h || ''));
        const senderGov = gov(domOf(sender));
        const govLink = links.some(j => gov((urlOf(j.finalUrl || j.url) || {}).hostname));
        const tell = NOT_THE_GOVERNMENT.exec(text);
        if (!senderGov && (tell || (YOUR_REGISTRATION.test(text) && !govLink))) {
            out.push({ weight: tell ? 4 : 3, kind: 'gov-registration-fee', text: `It's about renewing a government registration ("${regHit[0].slice(0, 40)}") but comes from ${domOf(sender) || 'an unknown sender'}, not the agency, and links to its own site${tell ? ` ("${tell[0].slice(0, 40)}")` : ''}: firms that charge for a registration the government renews for free.` });
        }
    }
    return out;
}

module.exports = { gapSigns, claimsOrgName, userPageOf, carriesAddress, OPEN_HOSTING, LURE_WORDS, ROLE_NAME, IT_NOTICE, JOB_WORDS, URGENT, ACCOUNT_ASK, SCARE, SCARE_ASK, ENABLE_MACROS };
