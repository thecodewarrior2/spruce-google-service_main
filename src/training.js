'use strict';
// The retraining export (Health → Retraining examples → "Download for retraining", 0.6.1; off until an admin
// allows it in Settings → Retraining). The emails an admin marked (confirmed as phishing; with a tick, false
// alarms too) are read from Gmail at the moment of the download, one per campaign, and each becomes one line of the
// model's own training format (TinyPhishLLM's training/data/extra/*.jsonl: { facts, label }): the facts phish-tiny
// read, with the people taken out. The download is the only copy: nothing of the emails is stored.
// docs/RETRAINING.md says how to check the file and train with it.
//
// Taken out, on top of the model's own redaction (addresses keep only their domain; phone numbers and
// long numbers are replaced):
//   - the recipient: their mailbox name and display name become "your name", as the model sees them;
//   - the other people in To, Cc and Reply-To, and the names after Mr./Ms./Dr., greetings and
//     sign-offs: [NAME];
//   - the sender's name and address when the sender is inside the organization, or when the email is
//     genuine (a false alarm is a real person's or company's mail): [SENDER];
//   - the organization's own domains: [OUR-DOMAIN];
//   - (0.5.68) street addresses, 5- and 6-digit numbers, a card's last digits and codes of letters and digits
//     (redactMore);
//   - what abuse.ch's and Spamhaus's lists found about a link (NO_TRAINING_RE below);
//   - (0.5.56) nothing of the text is cut, up to BODY_CHARS: the whole body, so that a later model that reads
//     more of an email can be trained on the same file; a longer one keeps its first BODY_HEAD and last
//     BODY_TAIL characters.
// Left for a person to decide, marked ⟦like this⟧: other capitalized words that may be names (a
// student named in the text, an attacker using a real leader's name), and (0.5.68) names written as a roster,
// with an initial or in capitals. tools/check-training-file.js refuses a file with a mark left, and, with
// --final, with a placeholder left.
// What abuse.ch's and Spamhaus's data found is never exported for retraining (0.5.37): their terms don't allow
// it to train or improve an AI model. Such a link's finding is left empty.
// (0.6.132) Nor Lumu's: its incidents are the district's own network's, not published for anyone else.
const NO_TRAINING_RE = /URLhaus|ThreatFox|abuse\.ch|YARAify|YARA rule|SSL Blacklist|Spamhaus|Lumu/i;
const fs = require('fs');
const path = require('path');
const spruce = require('./engine/spruce');
const { NAMES } = require('./names');

// (0.5.56) The whole body, not only what today's model reads (it reads a long email's start and its end: 0.5.55).
// Only a body longer than BODY_CHARS (a very long newsletter) is cut, to its first BODY_HEAD and last BODY_TAIL;
// the email reader already keeps a longer text that way (html.js headTail, 0.5.57), so this is only a guard.
const BODY_CHARS = 20000, BODY_HEAD = 15000, BODY_TAIL = 5000;
const OPEN = '⟦', CLOSE = '⟧';
const NAME = '[NAME]', SENDER = '[SENDER]', OUR = '[OUR-DOMAIN]', YOU = 'your name';
const CAP = "\\p{Lu}[\\p{L}\\p{M}'’-]+";

// Words that are capitalized for other reasons (sentence starts, headlines, brands, school and IT
// words): never marked as possible names. A word the same email also has in lower case isn't either.
const COMMON = new Set(`
a about above access accessed account accounts action actions activity additional additionally address admin administration administrator after again against all also always am amount an and announcement
announcements another any app apps april are around as at attached attachment attention august authorized available away back balance bank banking be because been before being below benefits best
better between big billing board both box break bulletin business but button by call calendar campus can cancel card cards care case cash center centre change changed changes check checking
chief children christmas city claim class classroom click client cloud code codes college company complete conference confirm confirmation congratulations contact continue contract copyright
corp corporation could county credit customer customers daily data day days dead deadline deal deals dear debit december delivery department deposit desk details did digital direct director discount
district do document documents does done down download due during each early easter education elementary email emails employee employees end enrollment event events every exclusive executive
expire expired expires expiration expiring fall false family families faculty february file files final finance first for form forms free friday friend friends from full further get gift give
global go good google got grade grades great greetings group groups had has have hello help helpdesk here hey hi high holiday holidays home hour hours how however hr human if important in inbox inc
information info international invoice invoices is it its january job july june just keep kind last learn learning let library limited link links llc locked log login ltd mail mailbox make management
manager march may meeting meetings member members message messages middle minute minutes mobile monday money month months more morning most must my need needed network new news newsletter
next night no not notice november now number october of off offer offers office officer official on once one online only open operations or order orders other our out over overdue own package
paid parent parents password passwords pay payable payment payments payroll pdf people period phone pin plan plans please policy portal premium president price principal privacy prize
program programs project proposal purchase purchasing question questions quick quote ready receipt receivable recent register registration regards reminder renew renewal reply report reports
request requested requests required reserved reset resources response review reward rewards rights safety saturday save scan scanned schedule school schools secretary secure security see
september server service services session share shared shipping sign signed signin since sincerely site social soon space special specialist spring staff start state statement status still
storage student students subject submit subscription summer sunday superintendent support sure survey suspended system systems tax taxes teacher teachers team teams technology terms than thank
thanks that the their them then there these they this those thursday time times to today together tomorrow tonight total tracking transfer transportation tuesday unauthorized under
university unlock unsubscribe until unusual up update updated upgrade urgent us use user users valued verification verified verify very view voicemail wait want was we web website wednesday week
weekly weeks welcome were what when where which while who why will winter wire with within without work would year years yes yet you your yours
mon tue wed thu fri sat sun jan feb mar apr jun jul aug sep sept oct nov dec
microsoft outlook onedrive sharepoint exchange windows azure gmail drive docs sheets slides meet chromebook chrome workspace apple icloud iphone ipad itunes paypal venmo zelle amazon prime aws
netflix hulu disney spotify docusign dropbox adobe acrobat zoom webex slack canvas schoology clever powerschool skyward infinite remind classdojo seesaw walmart target costco ebay fedex ups usps dhl
irs ssa medicare chase wells fargo citi citibank capital discover visa mastercard american express amex norton mcafee geek squad coinbase bitcoin crypto facebook meta instagram whatsapp linkedin
twitter tiktok youtube yahoo aol verizon comcast xfinity spectrum att sprint roku lenovo dell samsung
mr mrs ms miss mx dr prof sir madam coach
signature signatures list lists bonus notification notifications invitation invite approval approved pending voice video videos photo photos folder trial membership points shop store sales parcel
page profile settings options preferences manage browser install device devices computer laptop tablet wifi internet faq conditions legal disclaimer confidential confidentiality trademark
registered license licensed authorized safe protected protection fraud scam spam phishing virus malware warning caution external internal sender recipient fwd attachments doc docx xls xlsx zip
image images picture pictures logo tap press annual quarterly monthly hourly seconds asap later late previous current latest cancellation refund return exchange transaction transactions bill
receipts fee fees charge charges subtotal coupon promo voucher winner won win lottery sweepstakes selected chosen eligible qualify qualified limited vip gold silver elite plus pro ultra super mega
top amazing incredible huge massive lowest cheapest savings percent bargain clearance flash hot trending popular featured recommended arrivals collection edition lifetime unlimited subscribe
subscriber pricing webinar workshop training course courses classes lesson lessons certificate certification degree diploma transcript application apply admission admissions scholarship
grant loan loans aid financial live channels channel smart android stick flexible entertainment sports music movies series shows news weather traffic
following attached unfortunately regarding kindly note sorry looking forward interested wondering enclosed many much others every everyone anyone someone nothing something everything anything
okay absolutely certainly definitely maybe perhaps actually really simply basically finally meanwhile otherwise instead besides moreover furthermore thus hence therefore accordingly
although though even whether unless whenever wherever whose ask asked become begin bring buy choose come consider create discover earn enjoy enter explore follow forward grab hurry join look
love meet pick play protect provide read receive remember remove reserve return select send shop show stay stop take tell try turn visit watch answer
`.split(/\s+/).filter(Boolean));
// First names that are also everyday words: replaced only where they are capitalized or in capitals.
const EVERYDAY = new Set('will mark bill grace hope joy rose may june april art frank faith chase hunter summer sky dawn rich page ray gene dean sue max guy pat rob jack sandy carol crystal amber ruby pearl iris holly ivy lily daisy violet autumn river stone wood woods young king brown white black green gray grey rice price long short love hall hill field fields banks park parks lane ford cook baker miller'.split(' '));
const GREETING_OK = new Set('team all everyone staff parents families family customer customers sir madam friend friends colleagues colleague user users member members valued teachers students folks there guest guests partner partners client clients'.split(' '));

const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const words = (name) => String(name || '').split(/[^\p{L}\p{M}'’-]+/u).map(w => w.replace(/^['’-]+|['’-]+$/g, '')).filter(w => w.length >= 3 && !COMMON.has(w.toLowerCase()));

// Replaces a name (a whole phrase or one word) wherever it appears as whole words. Case doesn't matter,
// except for names that are everyday words ("Will", "Grace"): those only where capitalized.
function replaceName(text, name, by) {
    const n = String(name || '').trim();
    if (n.length < 3) return text;
    const everyday = EVERYDAY.has(n.toLowerCase());
    const re = new RegExp(`(^|[^\\p{L}\\p{N}])(${esc(n)})(?=$|[^\\p{L}\\p{N}])`, 'giu');
    return text.replace(re, (m, pre, w) => (everyday && !(/^\p{Lu}/u.test(w)) ? m : `${pre}${by}`));
}
// (0.6.105) A mailbox name that is only role words (info, billing, no-reply, alerts.billing): nobody's name. The engine's
// isSharedMailbox also counts "admin.jordan.smith" (a role word, then anything), which kept a person's name in the
// export's senderAddress and in the text.
const HYPHEN_ROLES = /^(no-reply|do-not-reply|account-security|service-desk)$/;
const roleWord = (E, w) => !!w && E.isSharedMailbox(`${w}@x.example`) && (!/-/.test(w) || HYPHEN_ROLES.test(w));
function roleOnly(E, local) {
    const parts = String(local || '').toLowerCase().split(/[._+]+/).filter(Boolean);
    return parts.length > 0 && parts.every(w => roleWord(E, w));
}
// The parts of a person's mailbox name (jordan.smith → jordan, smith; admin.jordan.smith → jordan, smith); none for a
// mailbox of role words only.
function addressParts(E, address) {
    const a = String(address || '').toLowerCase();
    if (!a.includes('@') || roleOnly(E, a.split('@')[0])) return [];
    return a.split('@')[0].split(/[._+-]+/).filter(p => /^\p{L}{3,}$/u.test(p) && !COMMON.has(p) && !roleWord(E, p));
}
// (0.6.105) An attachment's name for the export: "file" and its real file-type endings only (the engine's
// aiAttachmentFacts keeps the last two dot-parts, so "Jordan.Smith.pdf" became "file.Smith.pdf"). A double extension
// (file.pdf.exe) is kept: it is the sign.
const FILE_ENDINGS = new Set('pdf doc docx docm xls xlsx xlsm ppt pptx pptm odt ods odp rtf txt csv xml json htm html shtml xhtml mht mhtml svg jpg jpeg png gif bmp tif tiff webp heic ico zip rar 7z gz tgz tar bz2 xz iso img vhd vhdx exe scr com pif lnk hta js jse vbs vbe wsf wsh ps1 bat cmd msi msix jar cpl reg xll iqy one url appx eml msg ics vcf mp3 mp4 mov wav avi'.split(' '));
function exportAttachmentName(name) {
    const s = String(name || '');
    const rtl = /\u202e/.test(s) ? '\u202e' : '';
    const ends = (s.replace(/^file\u202e?/, '').match(/\.[A-Za-z0-9]{1,5}/g) || []).map(x => x.toLowerCase()).filter(x => FILE_ENDINGS.has(x.slice(1))).slice(-2);
    return `file${rtl}${ends.join('')}`;
}
function replaceOrg(text, orgDomains) {
    let t = String(text || '');
    for (const d of orgDomains || []) {
        if (!d) continue;
        t = t.replace(new RegExp(`(^|[^a-z0-9-])((?:[a-z0-9-]+\\.)*)${esc(d)}(?![a-z0-9-])`, 'gi'), `$1$2${OUR}`);
    }
    return t;
}

// Names after a title, in greetings and after sign-offs: [NAME] (unless the "name" is a common word:
// "Don't Miss Out", "Dear Valued Customer", "Thanks! Click here").
const TITLE_RE = new RegExp(`(^|[^\\p{L}])(Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Coach)(\\.?[ \\t]+)(${CAP}(?:[ \\t]+${CAP})?)`, 'gu');
const GREET_RE = new RegExp(`(^|[^\\p{L}])(Hi|Hello|Hey|Dear|Good morning|Good afternoon|Good evening|Greetings)(,?[ \\t]+)(${CAP}(?:[ \\t]+${CAP})?)`, 'gu');
const SIGN_RE = new RegExp(`(^|[^\\p{L}])(Thank you|Thanks|Many thanks|Best regards|Kind regards|Warm regards|Best wishes|All the best|Regards|Sincerely|Respectfully|Cheers|Best|Take care|Warmly)(\\s*[,!.—–-]+\\s*|\\s*\\n\\s*)(${CAP}(?:\\s+${CAP}){0,2})`, 'gu');
function namedPhrases(text) {
    const keepCommon = (pre, lead, sep, run, okSet) => {
        const ws = run.split(/\s+/);
        const n = ws.findIndex(w => COMMON.has(w.toLowerCase()) || (okSet && okSet.has(w.toLowerCase())));
        if (n === 0) return null;                                   // not a name
        return `${pre}${lead}${sep}${NAME}${n > 0 ? ` ${ws.slice(n).join(' ')}` : ''}`;
    };
    return String(text)
        .replace(TITLE_RE, (m, pre, t, sep, run) => keepCommon(pre, t, sep, run) || m)
        .replace(GREET_RE, (m, pre, g, sep, run) => keepCommon(pre, g, sep, run, GREETING_OK) || m)
        .replace(SIGN_RE, (m, pre, s, sep, run) => keepCommon(pre, s, sep, run) || m);
}

// (0.5.68) What the export missed in a district's file: names written as a roster ("QUILLBY-MARSH, ODETTE",
// "Fernhollow, Talia Maren" on a line of its own), a first name and an initial ("Nell T."), and names in capitals
// ("ROBERT PELLWICK", in markNames). They are ⟦marked⟧ for a person to decide, unless their words are common ones.
const ROSTER_CAPS_RE = /(?<![\p{L}\p{N}⟦])(\p{Lu}{2,}(?:[-'’ ]\p{Lu}{2,})?), (\p{Lu}{3,}(?: \p{Lu}{3,})?(?: \p{Lu}\b\.?)?)(?![\p{L}\p{N}])/gu;
const ROSTER_LINE_RE = /^([ \t]*)(\p{Lu}[\p{Ll}'’-]+(?:[- ]\p{Lu}[\p{Ll}'’-]+)?(?: Jr\.?)?), (\p{Lu}[\p{L}'’-]+(?: \p{Lu}[\p{L}'’-]*\.?){0,2})[ \t]*$/gmu;
const INITIAL_RE = /(?<![\p{L}\p{N}⟦])(\p{Lu}\p{Ll}{1,}) (\p{Lu})\.(?=\s|$)/gu;
function namePatterns(text) {
    const common = (w) => COMMON.has(String(w).toLowerCase());
    return String(text)
        .replace(ROSTER_CAPS_RE, (m, a, b) => (common(a) && common(b.split(' ')[0]) ? m : `${OPEN}${m}${CLOSE}`))
        .replace(ROSTER_LINE_RE, (m, sp, a, b) => (common(a) || common(b.split(' ')[0]) ? m : `${sp}${OPEN}${a}, ${b}${CLOSE}`))
        .replace(INITIAL_RE, (m, a, b) => (common(a) || EVERYDAY.has(a.toLowerCase()) ? m : `${OPEN}${a} ${b}.${CLOSE}`));
}
// (0.5.68) Taken out of the text as well (the model's own redaction keeps them): a street address ("street
// address"), and as "number" a 5- or 6-digit number (a student ID, a ZIP code), the last digits of a card ("ending
// in 1234") and a code of capitals and 4 or more digits (a payment reference, a licence number: R12345ZW).
const STREET_RE = /\b\d{1,6}[ \t]+(?:[NSEW]\.?[ \t]+)?(?:[\p{L}\d][\p{L}\d.'’-]*[ \t]+){0,3}(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Way|Ct|Court|Pl|Place|Pkwy|Parkway|Hwy|Highway|Cir|Circle|Ter|Terrace|Trl|Trail)\b\.?/gu;
function redactMore(text) {
    return String(text)
        .replace(STREET_RE, 'street address')
        .replace(/\b(ending in|ends in|ending with|last (?:4|four)(?: digits)?(?: of)?)(\s*:?\s*)\d{3,4}\b/gi, '$1$2number')
        .replace(/\b(?=[A-Z0-9-]*\d[A-Z0-9-]*\d[A-Z0-9-]*\d[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9][A-Z0-9-]{5,}[A-Z0-9]\b/g, 'number')
        .replace(/(?<![\p{L}\p{N}.,$-])\d{5,6}(?![\p{L}\p{N}]|[.,]\d)/gu, 'number');
}

// Other capitalized words that may be names: ⟦marked⟧ for a person to decide. In a sentence, a
// capitalized word is marked unless it is a common word, the same email has it in lower case, or it is
// in the email's own domains (a brand: "Harbor" from harbor-supply.example). At the start of a sentence
// or in a headline (most words capitalized), only a common name (src/names.js) or a word that isn't an
// everyday one (not in the model's vocabulary) is marked; so is a capitalized word right after a marked
// one ("Tyler Notreal"). Words in capitals and placeholders are left as they are.
let vocab = null;
function vocabulary() {
    if (!vocab) {
        const file = path.resolve(__dirname, '..', 'vendor', 'spruce', 'models', 'phish-tiny', 'vocab.txt');
        vocab = new Set(fs.readFileSync(file, 'utf8').split('\n').map(w => w.trim()).filter(w => w && !w.startsWith('##') && !w.startsWith('[')));
    }
    return vocab;
}
const WORD_RE = /(?<![\p{L}\p{N}[⟦_])\p{L}[\p{L}\p{M}'’-]*(?![\p{L}\p{N}\]])/gu;
const lowerWords = (text) => (String(text || '').match(/(?<![\p{L}\p{N}])\p{Ll}[\p{L}'’-]*/gu) || []).map(w => w.toLowerCase());
function markNames(text, domains, ownNames, lower) {
    const V = vocabulary();
    const segment = (seg) => {
        const ws = seg.match(WORD_RE) || [];
        const headline = ws.length >= 3 && ws.filter(w => /^\p{Lu}/u.test(w)).length / ws.length >= 0.75;
        let i = 0, lastEnd = -1, prevMarked = false;
        return seg.replace(WORD_RE, (w, offset) => {
            const first = i++ === 0;
            const next = prevMarked && lastEnd >= 0 && /^[ \t]+$/.test(seg.slice(lastEnd, offset));
            lastEnd = offset + w.length;
            // (Tyler's → Tyler; We've, Don't → We, Do)
            const base = w.replace(/['’](?:s|ve|re|ll|d|m)$/iu, '').replace(/n['’]t$/iu, '').replace(/[-'’]+$/u, '');
            const l = base.toLowerCase();
            let mark = false;
            if (!/^\p{Lu}/u.test(w) || base.length < 3) mark = false;
            // (0.5.68) In capitals: a known name ("ROBERT"), or the word right after a marked one ("PELLWICK").
            else if (base === base.toUpperCase()) mark = !COMMON.has(l) && !EVERYDAY.has(l) && !lower.has(l) && (NAMES.has(l) || next);
            else if (ownNames.has(l)) mark = true;          // the organization's own name (maple from maple-schools.example)
            else if (!COMMON.has(l) && !lower.has(l) && !l.split(/[-'’]/).every(p => COMMON.has(p)) && !domains.some(d => d.includes(l))) {
                mark = next || (first || headline ? NAMES.has(l) || !V.has(l) : true);
            }
            prevMarked = mark;
            return mark ? `${OPEN}${w}${CLOSE}` : w;
        });
    };
    return String(text).replace(/[^.!?\n]+[.!?\n]*|[.!?\n]+/g, segment)
        .replace(new RegExp(`${CLOSE}([ \t]+)${OPEN}`, 'gu'), '$1')
        // the capitalized word just before a marked one belongs to it (Pat ⟦Fictional⟧ → ⟦Pat Fictional⟧)
        .replace(/(?<![\p{L}\p{N}[⟦_])(\p{Lu}[\p{L}\p{M}'’-]+)([ \t]+)⟦/gu, (m, w, sp) => (COMMON.has(w.toLowerCase()) ? m : `${OPEN}${w}${sp}`));
}

// The first n characters, ending at a word's end when one is near (in the last fifth).
const cut = (t, n) => { const s = String(t || ''); if (s.length <= n) return s; const c = s.slice(0, n); const sp = c.search(/\s\S*$/); return sp > n * 0.8 ? c.slice(0, sp) : c; };
// The last n characters, from a word's start.
const cutEnd = (t, n) => { const s = String(t || ''); if (s.length <= n) return s; const c = s.slice(-n); const sp = c.search(/\s\S/); return sp >= 0 && sp < n * 0.2 ? c.slice(sp + 1) : c; };
const bodyOf = (t) => { const s = String(t || ''); return s.length <= BODY_CHARS ? s : `${cut(s, BODY_HEAD)}\n${cutEnd(s, BODY_TAIL)}`; };

// One email → one training example. aiFacts: what the model read (analyze with keepAiFacts); people:
// mime.readMessage's people; mailbox: the recipient; label: 1 phishing, 0 genuine.
function deidentify(aiFacts, { people = {}, mailbox = '', orgDomains = [], label }) {
    const E = spruce.load();
    const f = aiFacts || {};
    const me = String(mailbox || '').toLowerCase();
    const all = [...(people.to || []), ...(people.cc || []), ...(people.replyTo || [])];
    const myNames = all.filter(p => p.address === me).map(p => p.name).filter(Boolean);
    const others = all.filter(p => p.address && p.address !== me);
    const sender = String(f.senderAddress || '').toLowerCase();
    const dropSender = label === 0 || f.org === 'inside';
    const sharedMe = !me || roleOnly(E, me.split('@')[0]);
    // Whole names first, then their words; the longest first.
    const swaps = [];
    for (const n of myNames) { swaps.push([n, YOU]); if (!sharedMe) for (const w of words(n)) swaps.push([w, YOU]); }
    for (const p of addressParts(E, me)) swaps.push([p, YOU]);
    for (const p of others) {
        if (p.address === sender) continue;
        if (p.name) { swaps.push([p.name, NAME]); for (const w of words(p.name)) swaps.push([w, NAME]); }
        for (const w of addressParts(E, p.address)) swaps.push([w, NAME]);
    }
    if (dropSender) {
        if (f.senderName) { swaps.push([f.senderName, SENDER]); for (const w of words(f.senderName)) swaps.push([w, SENDER]); }
        for (const w of addressParts(E, sender)) swaps.push([w, SENDER]);
    }
    const ordered = swaps.filter(([n]) => String(n).trim().length >= 3).sort((a, b) => b[0].length - a[0].length);
    const domains = [sender.split('@')[1] || '', ...(f.links || []).flatMap(l => [l.host, l.destHost])].filter(Boolean).map(d => d.toLowerCase());
    // Words the email also has in lower case, anywhere: everyday words, not names.
    const lower = new Set([f.subject, f.senderName, f.bodyText, ...(f.links || []).map(l => l.text)].flatMap(lowerWords));
    // The organization's own name, from its domains (maple-schools.example → maple): always marked.
    const ownNames = new Set(orgDomains.flatMap(d => String(d).toLowerCase().split('.').slice(0, -1)).flatMap(x => x.split('-')).filter(x => x.length >= 3 && !COMMON.has(x) && !/^(k12|edu|org|net|com|gov|us)$/.test(x)));
    const clean = (text, { names = true, mark = true } = {}) => {
        let t = redactMore(E.redactForAi(String(text || '')));
        t = replaceOrg(t, orgDomains);
        if (me) t = E.maskRecipient(t, me.split('@')[0]);
        for (const [n, by] of ordered) t = replaceName(t, n, by);
        if (names) t = namedPhrases(t);
        if (mark) t = markNames(namePatterns(t), domains, ownNames, lower);
        // (a mark inside a mark becomes one: ⟦Quillby, ⟦Odette⟧⟧ → ⟦Quillby, Odette⟧)
        if (mark) for (let k = 0; k < 4 && /⟦[^⟧]*⟦/u.test(t); k++) t = t.replace(/⟦([^⟦⟧]*)⟦/gu, '⟦$1').replace(/⟧([^⟦⟧]*)⟧/gu, '$1⟧');
        return t;
    };
    const local = sender.split('@')[0], domain = sender.split('@')[1] || '';
    const out = {
        subject: clean(cut(f.subject, 200)),
        senderName: dropSender ? (f.senderName ? SENDER : '') : clean(cut(f.senderName, 80)),
        // (the sender's mailbox name becomes "sender", unless it is a shared one: info@, billing@…)
        senderAddress: sender ? `${roleOnly(E, local) ? local : 'sender'}@${replaceOrg(domain, orgDomains)}` : '',
        // (DMARC's result, and SPF and DKIM only when they failed)
        auth: f.auth && f.auth.dmarc ? Object.assign({ dmarc: f.auth.dmarc }, /^(fail|softfail|permerror)$/.test(f.auth.spf || '') ? { spf: f.auth.spf } : {}, /^(fail|permerror)$/.test(f.auth.dkim || '') ? { dkim: f.auth.dkim } : {}) : null,
        links: (f.links || []).slice(0, 8).map(l => ({ text: clean(cut(l.text, 60)), host: replaceOrg(l.host || '', orgDomains), destHost: replaceOrg(l.destHost || '', orgDomains), finding: clean(NO_TRAINING_RE.test(l.finding || '') ? '' : l.finding || '', { names: false, mark: false }) })),
        bodyText: clean(bodyOf(f.bodyText))
    };
    if (f.org) out.org = f.org;
    // Input format 2's facts, with nothing personal: the identity is a brand's name and yes/no answers; Reply-To
    // domains with the organization's replaced (a person's own domain is a free-mail service's or theirs:
    // only the domain); attachments are endings and types only (aiAttachmentFacts already dropped the names).
    if (f.identity && typeof f.identity === 'object') {
        const id = {};
        if (f.identity.brand && ['yes', 'no', 'unsure', 'personal'].includes(f.identity.owner)) { id.brand = String(f.identity.brand).slice(0, 40); id.owner = f.identity.owner; }
        if (f.identity.lookalike) id.lookalike = true;
        if (f.identity.colleague) id.colleague = true;
        if (Object.keys(id).length) out.identity = id;
    }
    if (f.replyTo && f.replyTo.length) out.replyTo = f.replyTo.slice(0, 5).map(d => replaceOrg(String(d).split('@').pop().toLowerCase(), orgDomains));
    if (f.attachments && f.attachments.length) out.attachments = E.aiAttachmentFacts(f.attachments).map(a => Object.assign({}, a, { name: exportAttachmentName(a.name) }));
    if (f.layout && f.layout.length) out.layout = f.layout.slice();
    if (f.mailChecks && f.mailChecks.length) out.mailChecks = f.mailChecks.slice();
    // (0.6.85) For the next input format (src/context-facts.js): labels, counts and yes/no answers as recorded on arrival
    // (a mailing service's name or domain, with the organization's replaced), and the words in the email's documents and
    // pictures, cleaned like its text (names, addresses and numbers taken out), at most 1,000 characters each.
    if (f.extra && typeof f.extra === 'object') {
        const x = require('./context-facts').cleanContext(f.extra) || {};
        if (x.mailer) x.mailer = replaceOrg(x.mailer, orgDomains);
        // (0.6.161) A delivering server on a list (route-server-listed) only when a list whose terms allow training has it
        // (f.routeListed: the lists' names as recorded; or aiFacts5's listedTrainable): never on Spamhaus's, abuse.ch's or
        // Lumu's word alone, nor when it isn't known which list it was.
        if (Array.isArray(x.route) && x.route.includes('route-server-listed')) {
            const trainable = (Array.isArray(f.routeListed) && f.routeListed.some(n => n && !NO_TRAINING_RE.test(String(n))))
                || !!(f.aiFacts5 && f.aiFacts5.route && f.aiFacts5.route.listedTrainable === true);
            if (!trainable) x.route = x.route.filter(k => k !== 'route-server-listed');
            if (!x.route.length) delete x.route;
        }
        const docText = clean(cut(f.extra.attachmentText, 1000)), picText = clean(cut(f.extra.pictureText, 1000));
        out.extra = Object.assign(x, docText ? { attachmentText: docText } : {}, picText ? { pictureText: picText } : {});
    }
    // (0.6.161) The facts recorded for a future input format (src/context-facts.js cleanFacts5), as they were on arrival: yes/no
    // answers, a brand's name, an HTTP status, and hosts and link sites (as the links' hosts above, the organization's own
    // replaced). Nothing of a page's text. A delivering server on a list counts only when a list whose terms allow training has
    // it (never Spamhaus's, abuse.ch's or Lumu's alone: unknown then).
    if (f.aiFacts5 && typeof f.aiFacts5 === 'object') {
        const x = require('./context-facts').cleanFacts5(f.aiFacts5, { forExport: true, mapHost: (h) => replaceOrg(h, orgDomains) });
        if (x) out.aiFacts5 = x;
    }
    return out;
}

// The records to export: marked by an admin (confirmed phishing, and false alarms when asked), one per
// campaign (copies of one email would count it many times), newest first. Each campaign comes with its
// copies, newest first, so a copy deleted since can be replaced by another. A campaign marked both ways
// is left out: its label isn't sure. An email the service judged comes before a copy an admin's search
// found.
function pickRecords(records, { falseAlarms = false } = {}) {
    const marked = records.filter(r => r.markedBy && r.messageId && r.user && (r.falseAlarm === false || (falseAlarms && r.falseAlarm === true)));
    const labelsOf = new Map();
    for (const r of records.filter(x => x.markedBy && typeof x.falseAlarm === 'boolean')) {
        const k = r.campaign || r.key;
        labelsOf.set(k, (labelsOf.get(k) || new Set()).add(r.falseAlarm));
    }
    const groups = new Map();
    let conflicting = 0;
    for (const r of marked.slice().sort((a, b) => (a.trigger === 'admin') - (b.trigger === 'admin') || b.processedAt - a.processedAt)) {
        const k = r.campaign || r.key;
        if (labelsOf.get(k).size > 1) { if (!groups.has(k)) { groups.set(k, null); conflicting++; } continue; }
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(r);
    }
    const newest = [...groups.values()].filter(Boolean).sort((a, b) => b[0].processedAt - a[0].processedAt);
    return { groups: balanced(newest), conflicting };
}
// (0.6.234) The kinds take turns: phishing, a false alarm, spam, and again, each newest first, so the export's 100 aren't
// all of one kind (a district's admins answer far more spam than anything else: one export held 80 spam, 18 false alarms
// and 2 phishing). When one kind runs out, the others go on.
// (0.6.236) Within each kind, the emails that teach the model most come first (lessonOf), then the newest: the ones its
// answer contradicts, then the ones it was unsure of or the rules disagreed with. Answers the model already gave confidently
// teach it little.
function balanced(groups) {
    const kinds = { phishing: [], genuine: [], spam: [] };
    for (const g of groups) {
        const r = g[0];
        kinds[r.falseAlarm === true ? 'genuine' : r.spam ? 'spam' : 'phishing'].push(g);
    }
    for (const l of Object.values(kinds)) l.sort((a, b) => lessonOf(b[0]).rank - lessonOf(a[0]).rank || b[0].processedAt - a[0].processedAt);
    const out = [], lists = [kinds.phishing, kinds.genuine, kinds.spam];
    for (let i = 0; out.length < groups.length; i++) for (const l of lists) if (i < l.length) out.push(l[i]);
    return out;
}

// (0.6.236) What an answered email can teach the model, from its scores on arrival: { rank, why }.
//   3 'ai-wrong'     the answer contradicts the AI: unwanted mail it scored under AI_MISSED, genuine mail at or over the
//                    AI suspicious line (AI_FLAGGED; for both, its phishing and spam answers added up);
//   2 'ai-unsure'    the AI scored it between AI_UNSURE_LOW and AI_UNSURE_HIGH;
//   1 'rules-differ' the rules and the AI's phishing answer disagreed (one flagged it, at a rules score of 3 or the AI's line,
//                    the other not; the rules look for phishing, so not the spam answer);
//   0 ''             the AI was already sure and right, or it had no AI score.
const AI_MISSED = 0.5, AI_FLAGGED = 0.65, AI_UNSURE_LOW = 0.35, AI_UNSURE_HIGH = 0.8, RULES_FLAG = 3;
function lessonOf(rec) {
    const ai = rec && rec.ai;
    if (!ai || typeof ai.probability !== 'number') return { rank: 0, why: '' };
    const unwanted = Math.min(1, ai.probability + (typeof ai.spam === 'number' ? ai.spam : 0));
    const label = rec.falseAlarm === true ? 0 : 1;
    if ((label === 1 && unwanted < AI_MISSED) || (label === 0 && unwanted >= AI_FLAGGED)) return { rank: 3, why: 'ai-wrong' };
    if (unwanted >= AI_UNSURE_LOW && unwanted <= AI_UNSURE_HIGH) return { rank: 2, why: 'ai-unsure' };
    if (typeof rec.score === 'number' && (rec.score >= RULES_FLAG) !== (ai.probability >= AI_FLAGGED)) return { rank: 1, why: 'rules-differ' };
    return { rank: 0, why: '' };
}
const LESSON_WORDS = { 'ai-wrong': ' The AI got this one wrong on arrival: it teaches the most.', 'ai-unsure': ' The AI was unsure of this one on arrival.', 'rules-differ': ' The rules and the AI disagreed on this one on arrival.' };

// A short note for the person checking the file; nothing personal.
function noteFor(rec, label) {
    const ai = rec.ai && typeof rec.ai.probability === 'number' ? `, AI ${Math.round(rec.ai.probability * 100)}%` : '';
    const act = { move: 'moved to Spam', 'would-move': 'would have been moved (monitor mode)', flag: 'flagged, not moved' }[rec.action] || rec.action || 'recorded';
    const score = typeof rec.score === 'number' ? `, rules score ${rec.score}` : '';
    return `${label ? (rec.spam ? 'Confirmed as spam by an admin' : 'Confirmed as phishing or spam by an admin') : 'A false alarm (genuine mail), marked by an admin'}. On arrival: ${act}; trigger ${rec.trigger || 'none'}${score}${ai}.${LESSON_WORDS[lessonOf(rec).why] || ''}`;
}

// (0.6.26) class: 'genuine', 'spam' (an admin's "Spam") or 'phishing' (before 0.6.26 an admin's "Phishing" covered spam
// too: 'phishing or spam'). label stays 1 for spam and phishing, 0 for genuine, as the training reads it today.
function classOf(rec, label) {
    if (!label) return 'genuine';
    return rec.spam ? 'spam' : rec.spam === false ? 'phishing' : 'phishing or spam';
}
// (0.6.289) The signs the rules gave it on arrival, by name and weight only (never their text, which can quote an address or
// a name): what to change when the file shows a false alarm or a miss. The few header signs without a name of their own get
// one here from their fixed wording; any other is "other". A re-check after an update keeps the arrival's (rec.arrival.signs);
// a record from before 0.6.289 re-checked since has only the re-check's, said so (recheck: true). And the service version that
// judged it, when the record says (0.6.289 on).
const SIGN_NAMES = [[/^It failed its sender's verification \(DMARC\)/, 'dmarc-fail'], [/^Its mailing-list ID is malformed/, 'list-id-malformed'],
    [/^Its headers claim MIME version/, 'mime-version-fake'], [/^Its headers name an encoding/, 'encoding-fake'], [/^Its “To” line shows one address/, 'to-mismatch'],
    [/^The sender's name says/, 'sender-name-claim']];
function signName(s) {
    if (s && typeof s.kind === 'string' && /^[a-z0-9-]{1,60}$/.test(s.kind)) return s.kind;
    const t = String((s && s.text) || '');
    const hit = SIGN_NAMES.find(([re]) => re.test(t));
    return hit ? hit[1] : 'other';
}
// (0.6.292) For a sign about the sender's domain or address being on a threat list, that list's name (its fixed name, as
// Settings → About lists it: "ThreatFox domains (abuse.ch)", "Spamhaus", "Cloudflare Security"), never the sign's text:
// which list's entries cause the false alarms. The sender's domain is in the example's facts already.
const LIST_SIGNS = new Set(['sender-domain-listed', 'sender-domain-reported', 'sender-domain-blocked', 'scam-sender-list']);
const LIST_NAME = /^[A-Za-z0-9][A-Za-z0-9 .()'&+-]{1,59}$/;
function listOf(s) {
    if (!s || !LIST_SIGNS.has(s.kind)) return null;
    if (typeof s.list === 'string') return LIST_NAME.test(s.list) ? s.list : null;   // kept on the arrival's signs
    const t = String(s.text || '');
    const m = /Spamhaus/.test(t) && !/ by /.test(t) ? ['', 'Spamhaus'] : /Cloudflare Security/.test(t) ? ['', 'Cloudflare Security']
        : / by (.+?)(?: \(community reports\))?\.$/.exec(t) || /known scam senders \((.+)\)\.$/.exec(t);
    const name = m ? String(m[1]).trim() : '';
    return LIST_NAME.test(name) ? name : null;
}
function signsOf(signals) {
    return (Array.isArray(signals) ? signals : []).filter(s => s && typeof s.weight === 'number' && s.weight !== 0)
        .map(s => { const list = listOf(s); return Object.assign({ kind: signName(s), weight: s.weight }, list ? { list } : {}); }).slice(0, 30);
}
const VERSION = /^\d+\.\d+\.\d+$/;
function arrivalOf(rec) {
    const a = rec.arrival;
    if (a && Array.isArray(a.signs)) {
        // (0.6.292) An arrival kept before 0.6.292 has no list names: the record's own sign of the same kind still names it.
        const now = signsOf(rec.signals);
        const signs = signsOf(a.signs).map(x => {
            const named = !x.list && LIST_SIGNS.has(x.kind) && now.find(y => y.kind === x.kind && y.list);
            return named ? Object.assign(x, { list: named.list }) : x;
        });
        return Object.assign({ signs }, VERSION.test(String(a.judgedBy || '')) ? { version: a.judgedBy } : {});
    }
    return Object.assign({ signs: signsOf(rec.signals) }, a ? { recheck: true } : {}, VERSION.test(String(rec.judgedBy || '')) ? { version: rec.judgedBy } : {});
}
function example(rec, label, aiFacts, people, orgDomains) {
    return { name: `spruce-${rec.messageId}`, label, class: classOf(rec, label), note: noteFor(rec, label), arrival: arrivalOf(rec), facts: deidentify(aiFacts, { people, mailbox: rec.user, orgDomains, label }) };
}

const toJsonl = (rows) => rows.map(r => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : '');

// What tools/check-training-file.js looks for. Each: [kind, regex, what to do].
const LEFTOVERS = [
    ['mark', /⟦[^⟧]*⟧?/u, 'a ⟦marked⟧ word: replace it with [NAME] (or a made-up name) if it is a person, school or place that identifies someone; otherwise take the marks away'],
    ['address', /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/, 'an email address: keep only its domain ("address at example.org")'],
    ['phone', /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b/, 'a phone number: write "phone number"'],
    ['number', /\b\d[\d -]{5,}\d\b/, 'a long number (an account, card, student ID or code): write "number"']
];
const PLACEHOLDERS = /\[(NAME|SENDER|OUR-DOMAIN|SCHOOL|PLACE)\]/;

// The problems in one example (an object), for the check tool. final: placeholders must be gone too.
function problems(x, { final = false } = {}) {
    const out = [];
    if (!x || typeof x !== 'object') return ['not a JSON object'];
    if (x.label !== 0 && x.label !== 1) out.push('label must be 0 (genuine) or 1 (phishing)');
    if (x.class !== undefined && !['genuine', 'spam', 'phishing', 'phishing or spam'].includes(x.class)) out.push('class must be genuine, spam, phishing or "phishing or spam"');
    if (x.class !== undefined && (x.class === 'genuine') !== (x.label === 0)) out.push('class and label disagree: genuine is label 0, spam and phishing label 1');
    if (typeof x.text === 'string') out.push('has "text": make-dataset.js would use it instead of the facts; remove it');
    const f = x.facts;
    if (!f || typeof f !== 'object') { out.push('no "facts"'); return out; }
    if (f.recipient) out.push('has "recipient": remove it (the export never has one)');
    const fields = [['subject', f.subject], ['senderName', f.senderName], ['senderAddress', f.senderAddress], ['bodyText', f.bodyText],
        ...(Array.isArray(f.links) ? f.links : []).flatMap((l, i) => [[`links[${i}].text`, l && l.text], [`links[${i}].host`, l && l.host], [`links[${i}].destHost`, l && l.destHost], [`links[${i}].finding`, l && l.finding]]),
        // (0.6.85) the words of its documents and pictures
        ...(f.extra && typeof f.extra === 'object' ? [['extra.attachmentText', f.extra.attachmentText], ['extra.pictureText', f.extra.pictureText], ['extra.mailer', f.extra.mailer]] : [])];
    for (const [where, v] of fields) {
        const s = String(v || '');
        for (const [kind, re, fix] of LEFTOVERS) {
            if (kind === 'address' && where === 'senderAddress') continue;
            const m = re.exec(s);
            if (m) out.push(`${where}: ${fix} (found "${m[0].slice(0, 40)}")`);
        }
        if (final) { const m = PLACEHOLDERS.exec(s); if (m) out.push(`${where}: ${m[0]} is still there: replace it with a made-up one`); }
    }
    if (f.senderAddress && !/^[^@\s]+@[^@\s]+$/.test(String(f.senderAddress))) out.push('senderAddress must look like name@domain');
    // (0.6.105) Before the @: "sender" or role words only (info, billing…); attachments: "file" and file-type endings only.
    else if (f.senderAddress) {
        const local = String(f.senderAddress).split('@')[0];
        if (local !== 'sender' && !roleOnly(require('./engine/spruce').load(), local)) out.push(`senderAddress: "${local.slice(0, 40)}" may be a person's mailbox name: write "sender" before the @`);
    }
    for (const [i, a] of (Array.isArray(f.attachments) ? f.attachments : []).entries()) {
        const n = String((a && a.name) || '');
        if (n && exportAttachmentName(n) !== n) out.push(`attachments[${i}].name: "${n.slice(0, 40)}" keeps part of a file name: only "file" and its file-type endings (file.pdf)`);
    }
    return out;
}

module.exports = { arrivalOf, signName, signsOf, listOf, lessonOf, AI_MISSED, AI_FLAGGED, AI_UNSURE_LOW, AI_UNSURE_HIGH, deidentify, pickRecords, balanced, example, classOf, noteFor, toJsonl, problems, BODY_CHARS, BODY_HEAD, BODY_TAIL, COMMON };
