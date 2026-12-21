// ai.js — EXPERIMENT (branch llm_testing): the extension's own small language model reads an opened
// email and gives its opinion on whether it is phishing, and which sentences made it think so.
//
// The model (models/phish-tiny/) is an ELECTRA-small classifier since phish-tiny 0.18.0 (12 layers, 13.5 million
// parameters, about 14 MB with 8-bit weights; the BERT-tiny model before it is kept in TinyPhishLLM as
// phish-tiny-old and not used) that WE train, in TinyPhishLLM (the model's own repository, shared with the
// extension; tools/sync-model.js brings it here): its training/ generates the training emails, fine-tunes the
// model and exports it. In this service it runs in the native engine (src/engine/model.js, ONNX Runtime,
// nothing sent anywhere); this file builds its input and splits it into tokens.
//
// Ground rules, enforced here and in the callers:
//   - ADVISORY ONLY. The model's opinion can add a warning, never remove one: it never makes an email or
//     link "safe", never clears a flag and never moves anything to Spam (aiAdvice).
//   - ON THIS COMPUTER ONLY. Each opened email is analyzed as it opens (aiAutoAnalyze, on by default),
//     or only when the person clicks "Ask the AI"; nothing is sent anywhere or stored.
//   - LESS PERSONAL DATA. Addresses keep only their domain, phone numbers and long numbers are replaced
//     (redactForAi) before the text reaches the model, as in training.
//   - TEXT THAT VOUCHES FOR ITSELF counts toward phishing (selfVouchingSigns in shared.js; the training
//     data teaches the model the same).
// Loaded after shared.js (registrableDomain, selfVouchingSigns, isSharedMailbox).

// ---------------------------------------------------------------------------------------------------
// The model's input: one text built from the email's facts. TinyPhishLLM's training/make-dataset.js builds its
// training emails with this same function, so training and use always see the same format.
// facts: { subject, senderName, senderAddress, auth: { dmarc } | null,
//          links: [{ text, host, destHost, finding }], bodyText,
//          org: 'inside' | 'outside' | undefined (the user's own organization, when the account has one),
//          recipient: the reader's own mailbox name (the part before @), replaced by "your name" wherever
//                     it appears, so the model sees the trick ("READER! Apply…", a sender named after
//                     you) without ever seeing the name,
//          layout: ['images only' | 'text after a large blank gap'] (how the email hides its text),
//          mailChecks: kinds of headerAnomalies findings (AI_MAIL_CHECKS),
//          --- format 2 (phish-tiny 0.16.0): the facts a program's own checks already found, so the model
//          judges the words in context ---
//          auth: also { spf, dkim }: said only when they fail,
//          identity: { brand, owner, lookalike, colleague } who the sender's name claims to be and whether
//                    the domain is theirs, from the program's own sender checks (aiSenderIdentity):
//                    brand: the brand or agency the name claims ('' none); owner: 'yes' (the domain is
//                    the brand's) | 'no' | 'unsure' (not known to be) | 'personal' (a free mailbox);
//                    lookalike: the domain imitates a well-known brand; colleague: the name is someone
//                    in the organization's, on an outside address,
//          replyTo: addresses (or domains) replies go to; only those not the sender's own domain count,
//          attachments: [{ name, type }] (file name and MIME type; only their kind is said, never the name),
//          --- format 4 (2026-11-26): what the program knows beyond the email (this service since 0.6.85,
//          src/context-facts.js); an email without it reads exactly as in format 3 ---
//          extra: { category: 'primary'|'updates'|'promotions'|'social'|'forums' (Gmail's tab),
//                   unsubscribe: 'one-click signed'|'listed', mailer: the mailing service's name or domain,
//                   history: { first: true } | { days, emails, activeDays, safe, phish, breaks: ['dkim'|'via'|'reply'|'links'|'attach'] }
//                            (the sender's history with the organization; breaks: what differs from its usual mail),
//                   thread: { reply, size, readerWrote }, recipients: copies the organization got that day so far,
//                   senderAgeDays: the sender domain's age, attachmentText, pictureText: the words in its documents and
//                   pictures }; every part null or missing when unknown, and then not said }
// Capitals (a subject or text written in capitals) are found here, from the text itself: the model's
// tokenizer reads lower case, so it can't see them otherwise.
// ---------------------------------------------------------------------------------------------------
const AI_MAX_LINKS = 8;

const AI_EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b/g;
const AI_PHONE_RE = /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b/g;
const AI_LONG_NUMBER_RE = /\b\d[\d -]{5,}\d\b/g;

// Email addresses keep their domain (where mail comes from matters, who it is for doesn't); phone
// numbers and long numbers (accounts, cards, codes) are replaced by what they are.
function redactForAi(text) {
    return String(text || '')
        .replace(AI_EMAIL_RE, (m, local, domain) => `address at ${domain.toLowerCase()}`)
        .replace(AI_PHONE_RE, 'phone number')
        .replace(AI_LONG_NUMBER_RE, 'number');
}

// Tags that mail systems add to EVERY outside email ("[EXTERNAL] …", "EXT: …", "CAUTION: …"): they say
// nothing about phishing (both kinds carry them), so the model never sees them.
function stripExternalTag(subject) {
    let s = String(subject || '');
    for (let i = 0; i < 3; i++) s = s.replace(/^\s*(\[\s*(external|ext|caution|warning|outside sender|non-district|external sender)[^\]]{0,30}\]|\*{0,3}\s*(external|ext|caution)\s*\*{0,3}\s*:)\s*/i, '');
    return s.trim();
}

// What a mail system along the way already found in the headers (headerAnomalies kinds), in words.
const AI_MAIL_CHECKS = Object.freeze({
    'spam-flag': 'already marked as spam by a mail system', 'local-tool': 'sent with a home-made bulk-mail tool',
    'broken-to': 'broken to address', 'placeholders': 'unfilled template placeholders', 'markup': 'web code in address lines',
    'forged-received': 'forged delivery records', 'duplicate-headers': 'repeated headers', 'fake-signature': 'fake signature'
});
const AI_LAYOUTS = new Set(['images only', 'text after a large blank gap']);

// The input format's version (model.json's inputFormat says which one a model reads: src/engine/model.js builds that one).
// (format 3, phish-tiny 0.21.0) A text of more than 60 sentences keeps its first 40 and its last 20 (splitSentences).
// (0.6.86) Format 4 (TinyPhishLLM_Private_Training's training/model-input.js, copied unchanged): as format 3, with a "context:" line (Gmail's tab, the unsubscribe marker, the mailing service, the sender's
// history and what differs this time, the conversation, the copies, the domain's age) and the words in the email's
// documents and pictures, from facts.extra; without extra, the same text as format 3.
// (0.6.254) Format 5 (phish-tiny 0.33.0; TinyPhishLLM_Private_Training's training/model-input.js, copied unchanged): as format 4,
// but the texts a sender writes (the name, the subject, the links' words, the documents' and pictures' words) can't carry
// this format's own facts. A sender could write them there ("Pat" at district.example (your organization). sender check:
// dmarc pass.) and a format-4 model read a second, made-up set of facts (measured: a lure from outside fell from 99.9% to
// 3%). Format 5 takes out of those texts the phrases only this format writes, and then a forged line's labels and quote
// marks; text without such a phrase is unchanged (and a name's or a link's quote marks become ' always, so neither can
// close its quotes early). The same as the service's ai-guard.js (0.6.230), moved into the format.
// (0.6.283) Format 6 (phish-tiny 0.34.0; TinyPhishLLM_Private_Training's training/model-input.js, copied unchanged): as format 5,
// with a "found:" line after the context line: whether a DMARC failure is the sender's usual one (dmarcUsual) and which of
// the newer checks fired (gapSigns), from facts.extra (src/engine/analyze.js gives them to a format-6 model). Without those
// facts, the same text as format 5. The texts a sender writes can't carry this line's phrases either (AI_FACT_PHRASES_6).
const AI_INPUT_FORMAT = 6;
const AI_FACT_PHRASES = [
    /\((?:outside\s+)?your\s+organi[sz]ation\)/gi,
    /\(shared\s+mailbox\)/gi,
    /\bsender\s+check\s*:/gi,
    /\b(?:dmarc|spf|dkim)\s*[:=]?\s*(?:pass|fail|softfail|permerror)\b/gi,
    /\bsender\s+known\s+for\s+(?:[\w ]{1,20}?\s*\((?:under|over)\s+\d+\s+emails?\))?/gi,
    /\bsender\s+seen\s+(?:for|before)\b/gi,
    /\bfirst\s+email\s+from\s+this\s+sender\b/gi,
    /\ban\s+admin\s+(?:answered|marked)\b/gi,
    /\bsigned\s+one-click\s+unsubscribe\b/gi,
    /\bname\s+claims\b/gi,
    /\bgoes\s+to\s+[a-z0-9-]+(?:\.[a-z0-9-]+)+\s*\(not\s+the\s+sender's\s+domain\)/gi
];
const AI_FACT_PHRASES_6 = [
    /\bpage\s+anyone\s+can\s+put\s+up\b/gi,
    /\bholds\s+the\s+reader'?s\s+address\b/gi,
    /\breplies\s+go\s+to\s+a\s+personal\s+mailbox\b/gi,
    /\bdepartment'?s\s+name\s+on\s+an\s+outside\s+sender\b/gi,
    /\bit\s+notice\s+from\s+outside\b/gi,
    /\bjob\s+offer\s+with\s+scam\s+marks\b/gi,
    /\bask\s+from\s+an\s+unconfirmed\s+sender\b/gi,
    /\bwriting\s+unlike\s+itself\b/gi,
    /\basked\s+from\s+a\s+personal\s+mailbox\b/gi,
    /\bqr\s+code\s+with\s+sign-in\s+words\b/gi,
    /\bfile\s+name\s+hiding\s+its\s+ending\b/gi,
    /\blinks\s+in\s+a\s+calendar\s+invite\b/gi,
    /\bdmarc\s+failure\s+is\s+(?:usual|new)\s+for\s+this\s+sender\b/gi
];
const AI_FORGED_LINE = [
    /["\u201c\u201d\u00ab\u00bb']\s*at\s+[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi,
    /\b(?:from|subject|reply-to|identity|links|attachments|layout|context|found|attachment\s+text|picture\s+text|text)\s*:/gi,
    /["\u201c\u201d\u00ab\u00bb]/g
];
const AI_FORGED_LINE_5 = /\b(?:from|subject|reply-to|identity|links|attachments|layout|context|attachment\s+text|picture\s+text|text)\s*:/gi;
function senderText(text, { quoted = false, format = AI_INPUT_FORMAT } = {}) {
    let t = String(text == null ? '' : text), changed = false;
    for (const re of format >= 6 ? AI_FACT_PHRASES.concat(AI_FACT_PHRASES_6) : AI_FACT_PHRASES) { re.lastIndex = 0; if (re.test(t)) { changed = true; t = t.replace(re, ' '); } }
    if (changed) for (const re of AI_FORGED_LINE) t = t.replace(format >= 6 || re !== AI_FORGED_LINE[1] ? re : AI_FORGED_LINE_5, ' ');
    if (quoted) t = t.replace(/["\u201c\u201d\u00ab\u00bb]/g, "'");
    return changed ? t.replace(/[^\S\n]{2,}/g, ' ').replace(/\s+([.,;])/g, '$1').replace(/\.{2,}/g, '.').trim() : t;
}

// Format 4's context line, in words; '' when nothing is known. Numbers are said in rough sizes (the model needn't count).
const AI_CATEGORIES = new Set(['primary', 'updates', 'promotions', 'social', 'forums']);
const AI_BREAKS = Object.freeze({ dkim: 'new signing domain', via: 'new mail service', reply: 'new reply-to', links: 'new link site', attach: 'an attachment' });
function aiAge(days) {
    const d = Math.max(0, Math.round(Number(days)));
    if (d < 1) return 'under a day';
    if (d < 45) return `${d} day${d === 1 ? '' : 's'}`;
    if (d < 548) return `${Math.round(d / 30.4)} months`;
    return `${Math.round(d / 365.25)} years`;
}
const isNum = (v) => typeof v === 'number' && isFinite(v);
function contextLine(x) {
    if (!x || typeof x !== 'object') return '';
    const parts = [];
    if (AI_CATEGORIES.has(x.category)) parts.push(`gmail tab ${x.category}`);
    if (x.unsubscribe === 'one-click signed') parts.push('signed one-click unsubscribe');
    else if (x.unsubscribe === 'listed') parts.push('unsubscribe header');
    const mailer = String(x.mailer || '').toLowerCase().replace(/[^a-z0-9 .-]+/g, '').replace(/\s+/g, ' ').trim().slice(0, 30);
    if (mailer) parts.push(`sent through ${mailer}`);
    const h = x.history;
    if (h && typeof h === 'object') {
        if (h.first) parts.push('first email from this sender');
        else if (!h.emails) parts.push(isNum(h.days) ? `sender seen for ${aiAge(h.days)}, no confirmed mail` : 'sender seen before, no confirmed mail');
        else {
            let t = `sender known for ${isNum(h.days) ? aiAge(h.days) : 'a while'} (${h.emails < 10 ? 'under 10' : h.emails < 50 ? 'over 10' : 'over 50'} emails)`;
            if (h.phish) t += ', an admin answered phishing before';
            else if (h.safe) t += ', an admin marked it safe';
            const b = [...new Set((h.breaks || []).map(k => AI_BREAKS[k]).filter(Boolean))];
            t += b.length ? `, unlike its usual mail: ${b.join(', ')}` : ', mailing as usual';
            parts.push(t);
        }
    }
    const t = x.thread;
    if (t && t.reply) {
        if (t.readerWrote) parts.push('a reply in a conversation the reader wrote in');
        else if (isNum(t.size) && t.size <= 1) parts.push('a reply, but the mailbox has no earlier email of it');
        else if (isNum(t.size)) parts.push(`a reply in a conversation of ${Math.min(t.size, 20)}`);
        else parts.push('a reply');
    }
    if (isNum(x.recipients) && x.recipients >= 1) parts.push(`copies to your organization today: ${x.recipients <= 1 ? 'only this one' : x.recipients <= 5 ? '2 to 5' : x.recipients <= 50 ? '6 to 50' : 'over 50'}`);
    if (isNum(x.senderAgeDays)) parts.push(`sender domain ${aiAge(x.senderAgeDays)} old`);
    return parts.length ? `context: ${parts.join('; ')}.` : '';
}
// Format 6's "found:" line: the service's dmarcUsual and gapSigns (aiFacts5), in words; '' when neither is known.
const AI_FOUND = Object.freeze({ 'user-page-lure': 'a link to a page anyone can put up', 'link-carries-reader': 'a link holds the reader\'s address',
    'reply-to-personal': 'replies go to a personal mailbox', 'role-name-outside': 'a department\'s name on an outside sender',
    'it-notice-outside': 'an it notice from outside', 'job-scam': 'a job offer with scam marks',
    'unverified-urgent-ask': 'an urgent account or payment ask from an unconfirmed sender', 'sender-pattern-break': 'a known sender writing unlike itself and asking',
    'free-mail-request': 'money or a password asked from a personal mailbox', 'qr-lure': 'a qr code with sign-in words',
    'rtlo-filename': 'a file name hiding its ending', 'calendar-links': 'links in a calendar invite' });
function foundLine(x) {
    if (!x || typeof x !== 'object') return '';
    const parts = [];
    if (x.dmarcUsual === true) parts.push('its dmarc failure is usual for this sender');
    else if (x.dmarcUsual === false) parts.push('its dmarc failure is new for this sender');
    for (const k of [...new Set([].concat(x.gapSigns || []))].sort()) if (AI_FOUND[k]) parts.push(AI_FOUND[k]);
    return parts.length ? `found: ${parts.slice(0, 6).join('; ')}.` : '';
}
// Format 4: the words in the email's documents and pictures, each at most AI_CONTENT_CHARS (addresses and numbers taken out).
const AI_CONTENT_CHARS = 240;
function contentLines(x, mask) {
    if (!x || typeof x !== 'object') return [];
    const out = [];
    for (const [k, label] of [['attachmentText', 'attachment text'], ['pictureText', 'picture text']]) {
        const t = mask(String(x[k] || '')).replace(/\s+/g, ' ').trim();
        if (t) out.push(`${label}: ${t.slice(0, AI_CONTENT_CHARS).trim()}.`.replace(/([.!?])\.$/, '$1'));
    }
    return out;
}


// Who the sender claims to be, in words (identity, from the program's sender checks).
const AI_IDENTITY_OWNER = Object.freeze({ yes: (b) => `the domain is ${b}'s`, no: (b) => `the domain is not ${b}'s`,
    unsure: (b) => `the domain is not known to be ${b}'s`, personal: () => 'sent from a personal mailbox' });
function identityLine(id) {
    if (!id || typeof id !== 'object') return '';
    const parts = [];
    const brand = String(id.brand || '').replace(/[^A-Za-z0-9&.' -]+/g, '').replace(/\s+/g, ' ').trim().slice(0, 40).trim();
    if (brand && AI_IDENTITY_OWNER[id.owner]) parts.push(`name claims ${brand}; ${AI_IDENTITY_OWNER[id.owner](brand)}`);
    if (id.lookalike) parts.push('the domain imitates a well-known brand');
    if (id.colleague) parts.push('the name is a colleague\'s but the address is outside');
    return parts.length ? `identity: ${parts.join('; ')}.` : '';
}

// Where replies go, when that isn't the sender's own domain (or one of its subdomains).
function replyToLine(replyTo, senderDomain) {
    const own = String(senderDomain || '').toLowerCase();
    const same = (d) => d === own || d.endsWith('.' + own) || own.endsWith('.' + d);
    const domains = [...new Set([].concat(replyTo || []).map(a => String(a || '').toLowerCase().trim().split('@').pop())
        .filter(d => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d) && !same(d)))].slice(0, 2);
    return domains.length ? `reply-to: goes to ${domains.join(', ')} (not the sender's domain).` : '';
}

// What kind of files are attached, from the file name's ending and the MIME type (never the name itself).
const AI_ATTACHMENT_KINDS = [
    ['program or script', /\.(exe|scr|com|bat|cmd|msi|js|jse|vbs|vbe|wsf|wsh|ps1|lnk|jar|hta|cpl|reg|apk|appx|msix)$/, /x-msdownload|x-msdos|x-executable|javascript|x-sh\b|java-archive|x-ms-shortcut|hta/],
    ['disk image', /\.(iso|img|vhdx?|dmg)$/, /iso9660|x-raw-disk|apple-diskimage/],
    ['archive', /\.(zip|rar|7z|gz|tgz|tar|cab|ace|arj|xz|bz2|z)$/, /zip|rar|7z|compressed|x-tar|gzip|x-xz|bzip/],
    ['macro document', /\.(docm|dotm|xlsm|xltm|xlsb|xlam|pptm|potm|ppsm)$/, /macroenabled/],
    ['web page', /\.(html?|shtml|xhtml|svgz?|mht|mhtml)$/, /html|svg|multipart\/related/],
    ['calendar invite', /\.ics$/, /calendar/],
    ['pdf', /\.pdf$/, /pdf/],
    ['spreadsheet', /\.(xlsx?|ods|csv|numbers)$/, /spreadsheet|ms-excel|csv/],
    ['document', /\.(docx?|dotx|odt|rtf|txt|pptx?|odp|pages|key)$/, /msword|wordprocessing|presentation|powerpoint|opendocument|rtf|text\/plain/],
    ['picture', /\.(png|jpe?g|gif|bmp|webp|heic|tiff?)$/, /^image\//],
    ['audio or video', /\.(mp3|wav|m4a|ogg|mp4|mov|avi|wmv|webm)$/, /^(audio|video)\//]
];
function attachmentKind(name, type) {
    const n = String(name || '').toLowerCase().replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim(), t = String(type || '').toLowerCase();
    for (const [kind, ext, mime] of AI_ATTACHMENT_KINDS) if (ext.test(n)) return kind;
    for (const [kind, ext, mime] of AI_ATTACHMENT_KINDS) if (t && mime.test(t)) return kind;
    return 'other file';
}
function attachmentsLine(attachments) {
    const kinds = [];
    for (const a of [].concat(attachments || []).slice(0, 20)) {
        if (!a || typeof a !== 'object') continue;
        const raw = String(a.name || '');
        kinds.push(attachmentKind(raw, a.type));
        // A name that hides its real type: text-direction characters, or a harmless ending before the real one
        // ("invoice.pdf.exe", "scan.pdf      .html").
        if (/[\u202a-\u202e\u2066-\u2069]/.test(raw) || /\.(pdf|docx?|xlsx?|jpe?g|png|txt)\s*\.[a-z0-9]{2,5}$/i.test(raw.trim())) kinds.push('a file name that hides its type');
    }
    const unique = [...new Set(kinds)].slice(0, 4);
    return unique.length ? `attachments: ${unique.join('; ')}.` : '';
}

// Text written in capitals (the tokenizer reads lower case, so the model is told).
function capitalsLayout(subject, body) {
    const ratio = (t) => { const letters = String(t || '').match(/\p{L}/gu) || []; const up = String(t || '').match(/\p{Lu}/gu) || []; return { n: letters.length, r: letters.length ? up.length / letters.length : 0 }; };
    const out = [], s = ratio(subject), b = ratio(body);
    if (s.n >= 8 && s.r > 0.8) out.push('subject in capitals');
    if (b.n >= 40 && b.r > 0.6) out.push('text mostly in capitals');
    return out;
}

// The reader's own mailbox name, wherever it appears, becomes "your name" (whole words only, and only
// names of 3 or more letters, so "al" in "also" stays).
function maskRecipient(text, recipient) {
    const r = String(recipient || '').trim().toLowerCase();
    if (r.length < 3) return String(text || '');
    const esc = r.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return String(text || '').replace(new RegExp(`(^|[^\\p{L}\\p{N}])${esc}(?=$|[^\\p{L}\\p{N}])`, 'giu'), '$1your name');
}

// format: the input format to build (AI_INPUT_FORMAT unless a program runs an older model; 1 has none of
// format 2's lines).
function modelInputParts(facts, format = AI_INPUT_FORMAT) {
    const f = facts || {};
    const v2 = format >= 2;
    const own = format >= 5 ? (t, o) => senderText(t, Object.assign({ format }, o)) : (t) => t;
    const mask = (t) => maskRecipient(redactForAi(t), f.recipient);
    const addr = String(f.senderAddress || '').toLowerCase();
    const domain = addr.split('@')[1] || 'unknown';
    const head = [];
    head.push(`subject: ${mask(own(stripExternalTag(f.subject)) || 'none').slice(0, 160)}.`);
    const where = f.org === 'inside' ? ' (your organization)' : f.org === 'outside' ? ' (outside your organization)' : '';
    head.push(`from: "${mask(own(f.senderName || '', { quoted: true })).slice(0, 80)}" at ${domain}${where}${typeof isSharedMailbox === 'function' && isSharedMailbox(addr) ? ' (shared mailbox)' : ''}.`);
    const checks = [...new Set((f.mailChecks || []).map(k => AI_MAIL_CHECKS[k]).filter(Boolean))].slice(0, 4);
    const idLine = v2 ? identityLine(f.identity) : '';
    if (idLine) head.push(idLine);
    // SPF and DKIM are said only when they fail (DMARC already sums up a pass).
    const fails = [];
    if (v2) {
        if (f.auth && /^(fail|softfail|permerror)$/.test(String(f.auth.spf || '').toLowerCase())) fails.push(`spf ${String(f.auth.spf).toLowerCase()}`);
        if (f.auth && /^(fail|permerror)$/.test(String(f.auth.dkim || '').toLowerCase())) fails.push(`dkim ${String(f.auth.dkim).toLowerCase()}`);
    }
    head.push(`sender check: ${f.auth && f.auth.dmarc ? `dmarc ${f.auth.dmarc}` : 'unknown'}${fails.length ? `; ${fails.join('; ')}` : ''}${checks.length ? `; ${checks.join('; ')}` : ''}.`);
    const rtLine = v2 ? replyToLine(f.replyTo, domain) : '';
    if (rtLine) head.push(rtLine);
    const links = (f.links || []).slice(0, AI_MAX_LINKS).map(l => {
        const text = mask(own(String(l.text || '').trim(), { quoted: true })).slice(0, 40) || 'image';
        const dest = l.destHost && l.destHost !== l.host ? `${l.host} then ${l.destHost}` : (l.host || 'unknown');
        return `"${text}" goes to ${dest}${l.finding ? ` (warning: ${redactForAi(l.finding).slice(0, 80)})` : ''}`;
    });
    head.push(links.length ? `links: ${links.join('; ')}.` : 'links: none.');
    const attLine = v2 ? attachmentsLine(f.attachments) : '';
    if (attLine) head.push(attLine);
    const layout = [...new Set([...(f.layout || []).filter(x => AI_LAYOUTS.has(x)), ...(v2 ? capitalsLayout(stripExternalTag(f.subject), f.bodyText) : [])])];
    if (layout.length) head.push(`layout: ${layout.join('; ')}.`);
    if (format >= 4) {
        const c = contextLine(f.extra);
        if (c) head.push(c);
        const found = format >= 6 ? foundLine(f.extra) : '';
        if (found) head.push(found);
        head.push(...contentLines(f.extra, format >= 5 ? (t) => mask(senderText(t, { format })) : mask));
    }
    const body = mask(String(f.bodyText || '')).replace(/\s+/g, ' ').trim();
    return { head: head.join(' '), sentences: splitSentences(body, format) };
}

// Sentences (and line-like fragments), for the explanation; kept in order.
function splitSentences(text, format = AI_INPUT_FORMAT) {
    // Only at an end mark followed by a space, so addresses (www.example.com) and numbers stay whole.
    const all = String(text || '').split(/(?<=[.!?])\s+/).map(s => s.trim()).filter(s => s.length > 1);
    // Format 3: at most 60, the first 40 and the last 20; format 2 and older: the first 60.
    return format >= 3 && all.length > 60 ? [...all.slice(0, 40), ...all.slice(-20)] : all.slice(0, 60);
}

function modelInputText(facts, format = AI_INPUT_FORMAT) {
    const p = modelInputParts(facts, format);
    return `${p.head} text: ${p.sentences.join(' ')}`;
}

// ---------------------------------------------------------------------------------------------------
// WordPiece tokenizer, as BERT's uncased tokenizer (lower case, accents removed, punctuation split).
// ---------------------------------------------------------------------------------------------------
function isBertPunct(ch) {
    const c = ch.codePointAt(0);
    if ((c >= 33 && c <= 47) || (c >= 58 && c <= 64) || (c >= 91 && c <= 96) || (c >= 123 && c <= 126)) return true;
    return /\p{P}/u.test(ch);
}

class WordPiece {
    constructor(vocabText) {
        this.vocab = new Map();
        String(vocabText).split('\n').forEach((t, i) => { const w = t.replace(/\r$/, ''); if (w && !this.vocab.has(w)) this.vocab.set(w, i); });
        this.unk = this.vocab.get('[UNK]'); this.cls = this.vocab.get('[CLS]'); this.sep = this.vocab.get('[SEP]');
    }
    basic(text) {
        let t = '';
        for (const ch of String(text)) {
            const c = ch.codePointAt(0);
            if (c === 0 || c === 0xfffd || (/\p{Cc}|\p{Cf}/u.test(ch) && !/[\t\n\r]/.test(ch))) continue;
            // CJK ideographs become words of their own, as in BERT
            if ((c >= 0x4E00 && c <= 0x9FFF) || (c >= 0x3400 && c <= 0x4DBF) || (c >= 0x20000 && c <= 0x2A6DF) || (c >= 0xF900 && c <= 0xFAFF)) { t += ` ${ch} `; continue; }
            t += /\s/.test(ch) ? ' ' : ch;
        }
        t = t.toLowerCase().normalize('NFD').replace(/\p{Mn}/gu, '');
        const out = [];
        for (const word of t.split(/\s+/).filter(Boolean)) {
            let cur = '';
            for (const ch of word) {
                if (isBertPunct(ch)) { if (cur) out.push(cur); out.push(ch); cur = ''; } else cur += ch;
            }
            if (cur) out.push(cur);
        }
        return out;
    }
    wordpiece(word) {
        if ([...word].length > 100) return [this.unk];
        const ids = [];
        let start = 0;
        while (start < word.length) {
            let end = word.length, found = null;
            while (start < end) {
                const piece = (start > 0 ? '##' : '') + word.slice(start, end);
                if (this.vocab.has(piece)) { found = this.vocab.get(piece); break; }
                end--;
            }
            if (found === null) return [this.unk];
            ids.push(found);
            start = end;
        }
        return ids;
    }
    // [CLS], the text's word pieces, [SEP], at most maxLen. A longer text keeps its first maxLen - 2 pieces, or,
    // with head (model.json config.headTokens, phish-tiny 0.20.0 and later), its first `head` and its last
    // maxLen - 2 - head, so that what a long email asks at its end is read too (training's cut_ids does the same).
    encode(text, maxLen, head = 0) {
        const room = maxLen - 2, pieces = [];
        for (const w of this.basic(text)) {
            for (const id of this.wordpiece(w)) { pieces.push(id); if (!head && pieces.length >= room) break; }
            if (!head && pieces.length >= room) break;
        }
        const kept = pieces.length <= room ? pieces : head ? pieces.slice(0, head).concat(pieces.slice(pieces.length - (room - head))) : pieces.slice(0, room);
        return [this.cls, ...kept, this.sep];
    }
}

// ---------------------------------------------------------------------------------------------------
// The network itself runs in the native engine since 0.5.0 (src/engine/model.js: ONNX Runtime, the model
// file models/phish-tiny/model.onnx made by TinyPhishLLM's training/export-onnx.py). This file keeps what comes before it:
// the input text (modelInputParts) and the tokenizer (WordPiece), the same as in training.
// ---------------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------------
// What the person is told. Never "safe": a low probability is "no strong signs found", and when the
// extension's own checks warn, they are named as the ones to trust. Text that vouches for itself is
// a warning however the model scored it. Returns { level: 'danger'|'caution'|'info', headline, note }.
// ---------------------------------------------------------------------------------------------------
function aiAdvice(result, extensionStatus, vouching) {
    const ownWarns = extensionStatus === 'flagged' || extensionStatus === 'caution';
    const keepOwn = ownWarns ? 'The extension\'s own checks also warn about this email; they rest on verified facts, so trust them over the model.' : '';
    const pct = Math.min(99, Math.round(((result && result.probability) || 0) * 100));   // no model is ever 100% sure
    const v = (vouching || []).sort((a, b) => b.weight - a.weight)[0];
    if (v && v.weight >= 5) return { level: 'danger', headline: 'This email tries to talk to AI tools and filters.', note: `${v.text} ${keepOwn}`.trim() };
    // A safety claim is only a small weight in the extension's own verdict: here it is mentioned when the
    // model warns anyway, and never makes a warning of its own.
    if (pct >= 85) return { level: 'danger', headline: `The model thinks this is likely phishing (${pct}%).`, note: `${v ? v.text + ' ' : ''}${keepOwn}`.trim() };
    if (pct >= 50) return { level: 'caution', headline: `The model finds this email suspicious (${pct}%).`, note: `${v ? v.text + ' ' : ''}${keepOwn}`.trim() };
    return { level: 'info', headline: `The model found no strong signs of phishing (${pct}%).`,
             note: keepOwn || 'That is an opinion, not a check: phishing can look ordinary. Still be careful with links, attachments and requests for money or passwords.' };
}

