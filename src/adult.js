'use strict';
// (0.6.158) Adult content: explicit sexual mail (adult spam, adult-site promotions) and sextortion, told apart from other
// spam so it has its own label, count and filter. A strict, deterministic check of the email's own words: its subject, its
// visible text (and the words read from its pictures, when the email is only pictures), its links' text (a linked picture's
// alt text) and its links' hosts and paths. Nothing is stored but the short names of the rules that matched.
//
// It needs strong evidence, never one ambiguous word:
//   - one explicit phrase (STRONG: "hot singles", "nude pics", "sex cams", "escort service"…), or
//   - two different weaker terms (WEAK: "porn", "nudes", "xxx", "horny", "hookup", "erotic", "nsfw"…), a link to an
//     adult site (a host on an adult top-level domain, or naming an adult site) counting as one of them.
// Words that health, sex education, biology, reproductive health, LGBTQ+ support, abuse prevention, Title IX and
// counseling use ("sex education", "sexual health", "breast cancer", "adult education", "Sex: M/F"…) are taken out of
// the text before anything is matched, and none of them is a term here. Wording that protects people (a counselor, a
// health class, an online-safety night, a Title IX notice, a warning about these scams) means the email is about the
// subject, not selling it: then nothing counts but a link to an adult site with an explicit phrase.
//
// Sextortion: a claim of a compromising recording (recorded you, your webcam, an intimate video…), a payment demand
// (bitcoin, a wallet, an amount) and a deadline or a threat to send it to the reader's contacts, all three. Never for a
// warning about the scam ("sextortion", or "scam" with "beware", "if you receive", "do not pay"…).
//
// adultOf({ subject, text, pictureText, links: [{ text, href }] }) → null, or { kind: 'adult'|'sextortion', terms }:
// at most MAX_TERMS names of what matched (the rules' own names, never the email's text).
const MAX_TERMS = 5;

// The text made plain: compatibility forms (NFKC: full-width and styled letters), invisible characters dropped, lower case,
// one space between words.
function plain(s) {
    return String(s || '').normalize('NFKC').replace(/[​-‍⁠﻿­]/g, '').toLowerCase().replace(/\s+/g, ' ');
}

// What health, education, support and safety wording says, taken out before matching (so "sexual health", "breast
// cancer" or "adult education" never reach a term), and a form's "Sex: M / F" field.
const NEUTRAL = [
    /\bsex(?:ual(?:ity)?)? (?:education|ed|health|harassment|assault|abuse|misconduct|orientation|violence|offen[cs]es?|offenders?|trafficking|discrimination|identity|characteristics?|development|reproduction)\b/g,
    /\b(?:safe|safer) sex\b/g, /\bsex(?:ually)? transmitted\b/g, /\bstis?\b/g, /\bsexual and reproductive\b/g,
    /\bbreast(?:s)? (?:cancer|feeding|fed|milk|pump|exam|health|screening)\b/g, /\bbreastfe(?:eding|d)\b/g,
    /\badult (?:education|ed|learners?|learning|basic education|school|classes|literacy|students?|day ?care|services|protective|children|tickets?|price|fare|admission|supervision|volunteers?|chaperones?|size|sizes)\b/g,
    /\bsex\s*[:=]\s*(?:m|f|male|female|x)\b/g, /\b(?:gender|sex) (?:m|f)\s*\/\s*(?:m|f)\b/g, /\bsex\s*\(\s*m\s*\/\s*f\s*\)/g,
    /\bnaked eye\b/g, /\bnaked truth\b/g, /\b(?:child|chil- dren's) pornography\b/g, /\bpornography\b/g,
    /\bhorny toads?\b/g, /\bhorned lizards?\b/g
];
function neutralized(t) { let s = t; for (const re of NEUTRAL) s = s.replace(re, ' '); return s; }

// Explicit phrases: one is enough. [name, pattern]
const STRONG = [
    ['hot singles', /\b(?:hot |lonely |horny |naughty |sexy )?singles? (?:near you|in your (?:area|city|town)|nearby|waiting for you|want(?:ing)? to (?:meet|chat|hook ?up))\b|\b(?:lonely|horny|naughty) singles?\b/],
    ['women near you', /\b(?:lonely|bored|naughty|horny|hot|sexy) (?:wives|housewives|women|girls|ladies|milfs?|moms?) (?:near you|in your (?:area|city|town)|nearby|want(?:ing)? to meet)\b/],
    ['nude pics', /\b(?:nude|naked|topless|explicit) (?:pics?|photos?|pictures?|selfies?|videos?|vids?|snaps?|images?|webcams?)\b/],
    ['send nudes', /\b(?:send|sending|see|get|my|her|free) nudes\b/],
    ['sex cams', /\bsex ?(?:cams?|chat|chats|videos?|vids?|tapes?|dating|hookups?|toys?)\b/],
    ['casual sex', /\b(?:casual|free|hot|anonymous|no[- ]strings) sex\b/],
    ['sexting', /\bsexting\b/],
    ['cam girls', /\b(?:cam ?girls?|cam ?models?|webcam (?:girls?|models?|shows?|sex)|live (?:cams?|nude|strip(?:tease)?))\b/],
    ['escort service', /\bescort(?:s)? (?:services?|agency|agencies|girls?|ladies|tonight)\b/],
    ['hookup tonight', /\bhook ?ups? (?:tonight|today|near you|in your area|now)\b|\b(?:find|looking for|want) (?:a |an )?(?:hook ?up|one[- ]night stand|fling|fwb)\b/],
    ['adult dating', /\badult (?:dating|chat|videos?|movies?|webcams?|cams?|entertainment|friend ?finder|hookups?|personals)\b/],
    ['porn videos', /\b(?:free |hd |hot )?(?:porn|p0rn|pr0n|porno) (?:videos?|vids?|movies?|sites?|stars?|clips?|pics?|tube)\b|\bfree porn\b/],
    ['xxx videos', /\bxxx (?:videos?|vids?|movies?|content|sites?|cams?|chat|pics?|clips?|action)\b/],
    ['barely legal', /\bbarely legal\b/],
    ['onlyfans leaks', /\bonly ?fans (?:leaks?|nudes|content free|for free)\b/],
    ['strip show', /\b(?:private|live) (?:strip ?shows?|lap ?dances?)\b/],
    ['erotic massage', /\berotic (?:massages?|videos?|photos?|chat|stories|content)\b/]
];
// Weaker terms: two different ones (or one and a link to an adult site). [name, pattern]
const WEAK = [
    ['porn', /\b(?:porn|porno|p0rn|pr0n)\b/], ['xxx', /\bxxx\b(?![-\s]?\d)/], ['nudes', /\bnudes\b/],
    ['horny', /\bhorny\b/], ['hookup', /\bhookups?\b/], ['erotic', /\berotic\b/], ['nsfw', /\bnsfw\b/], ['onlyfans', /\bonly ?fans\b/],
    ['milf', /\bmilfs?\b/], ['18+ only', /\b18\+ only\b|\b18 ?\+ content\b/], ['uncensored', /\buncensored\b/], ['fetish', /\bfetish(?:es)?\b/],
    ['one-night stand', /\bone[- ]night stands?\b/], ['naughty', /\bnaughty (?:girls?|pics?|photos?|videos?|chat|fun)\b/]
];
// A link to an adult site: an adult top-level domain, or a host naming one.
const ADULT_TLDS = new Set(['xxx', 'porn', 'sex', 'adult', 'sexy']);
const ADULT_HOST_PARTS = /(?:porn|xvideos|xhamster|chaturbate|camgirl|hentai|stripchat|livejasmin|bongacams|camsoda|onlyfans|sexcam|xxx|adultfriendfinder|fuckbook|redtube|youjizz|brazzers|nudes)/;
const ADULT_HOST_TOKENS = new Set(['sex', 'milf', 'milfs']);
function hostOf(href) { try { return new URL(String(href || '')).hostname.toLowerCase(); } catch (e) { return ''; } }
function pathWords(href) {
    try { const u = new URL(String(href || '')); return decodeURIComponent(`${u.pathname} ${u.search}`).toLowerCase().replace(/[^a-z0-9+]+/g, ' '); } catch (e) { return ''; }
}
function adultHost(host) {
    if (!host) return false;
    const labels = host.split('.');
    if (ADULT_TLDS.has(labels[labels.length - 1])) return true;
    const name = labels.slice(0, -1).join('.');
    if (ADULT_HOST_PARTS.test(name)) return true;
    return name.split(/[.-]/).some(t => ADULT_HOST_TOKENS.has(t));
}

// Wording that is about the subject, not selling it: a counselor, a class, a safety evening, a Title IX notice, support.
const SUPPORT = /\b(?:counsel(?:or|ors|ing|lor|lors|ling)|curriculum|health (?:class|classes|education|teacher|unit|lesson)|title ix|prevention|awareness|online safety|internet safety|digital citizenship|school resource officer|support group|hotline|helpline|crisis line|lgbtq\+?|gender identity|nurse|pediatrician|physician|biology|anatomy|reproductive|puberty|consent education|mandated reporter|safeguarding)\b/;
// A web filter's or parental controls' report names these sites to say they were blocked: about the subject, like SUPPORT.
const FILTER = /\b(?:web ?filter(?:ing)?|content filter(?:ing)?|url filter(?:ing)?|block ?list|safe ?search|parental controls?)\b/;
// (review) Words about a school and its people: weaker terms alone don't count there (a parent's "naughty pics of the puppy"),
// but an explicit phrase still does. Adult spam often says "teachers" or "students" itself, so these never clear one;
// "teens" isn't among them: next to adult wording it is a reason more, not less.
const SCHOOL = /\b(?:students?|parents?|guardians?|schools?|teachers?|district|classrooms?)\b/;
// A warning about these scams ("if you receive an email claiming…, do not pay").
const WARNING = /\b(?:beware|be aware|warning|alert|if you (?:receive|get|got)|do not pay|don'?t pay|never pay|report (?:it|them|this|such)|forward (?:it|them) to)\b/;
const SCAM_WORD = /\b(?:scams?|phishing|fraud|fraudulent|hoax)\b/;

// Sextortion's three parts. [name, pattern]
const SX_CLAIM = [
    ['recorded you', /\b(?:recorded|filmed|captured|taped|watched) you\b|\bvideo of you\b|\brecording of you\b/],
    ['your webcam', /\b(?:your|the) (?:web ?cam(?:era)?|camera)\b[^.]{0,80}\b(?:recorded|record|access|turned on|activated|captured|hacked|filmed)\b|\b(?:access|hacked|turned on|activated) (?:to )?your (?:web ?cam(?:era)?|camera)\b/],
    ['compromising video', /\b(?:compromising|intimate|explicit|embarrassing|private|dirty) (?:videos?|recordings?|footage|photos?|pictures?|material|content|clips?)\b/],
    ['adult site visits', /\b(?:watched|watching|visited|visiting|browsing) (?:adult|porn|xxx|p0rn)(?: [a-z]+)? ?(?:sites?|websites?|videos?|content|pages?)\b/]
];
const SX_PAY = [
    ['bitcoin', /\b(?:bitcoin|btc|crypto ?currency|cryptocurrency|monero|xmr|usdt|litecoin)\b/],
    ['wallet', /\b(?:bc1[a-z0-9]{25,60}|[13][a-km-z1-9]{25,34})\b|\b(?:btc|bitcoin|crypto) (?:wallet|address)\b/],
    // (0.6.180) Amounts of at most 15 digits: an unbounded run was tried at every position (200 links of 8,000-digit paths: 14 s).
    ['payment demand', /\b(?:pay|send|transfer)\b[^.]{0,40}(?:\$\s?\d[\d,]{2,15}|\d[\d,]{2,15} ?(?:usd|dollars|eur|euros)\b)|(?:\$\s?\d[\d,]{2,15}|\d[\d,]{2,15} ?(?:usd|dollars)\b)[^.]{0,40}\b(?:to my|to this|to the following)\b/]
];
const SX_THREAT = [
    ['deadline', /\b(?:\d{1,3}|twenty[- ]four|forty[- ]eight|seventy[- ]two|one|two|three) (?:hours?|days?)\b[^.]{0,60}\b(?:pay|payment|send|transfer|receive|deadline|otherwise|or else)\b|\b(?:within|you have) (?:\d{1,3}|twenty[- ]four|forty[- ]eight|seventy[- ]two) hours?\b|\bdeadline\b/],
    ['threat to share', /\b(?:send|share|forward|distribute|leak|publish|upload|release|expose)\b[^.]{0,80}\b(?:contacts|friends|family|relatives|colleagues|co-?workers|everyone you know|your (?:social|address book|email list))\b/]
];

const firstNames = (list, t) => list.filter(([, re]) => re.test(t)).map(([n]) => n);

function adultOf(o = {}) {
    const links = Array.isArray(o.links) ? o.links.slice(0, 200) : [];
    const linkText = links.map(l => `${l && l.text ? l.text : ''} ${pathWords(l && l.href)}`).join(' \n ');
    // (0.6.180) At most 200,000 characters of text, 50,000 of the links' words.
    const raw = plain([o.subject, String(o.text || '').slice(0, 200000), String(o.pictureText || '').slice(0, 50000), linkText.slice(0, 50000)].filter(Boolean).join(' \n '));
    if (!raw.trim()) return null;
    const t = neutralized(raw);
    const scamWarning = /\bsextortion\b/.test(t) || (SCAM_WORD.test(t) && WARNING.test(t));
    const support = SUPPORT.test(t), protective = support || FILTER.test(t), school = SCHOOL.test(t);

    // Sextortion: all three parts, and not a warning about the scam.
    // (0.6.180) A wallet address to pay is no warning or support message: one added "privacy" or "scam" word turned the check off.
    const wallet = /\b(?:bc1[a-z0-9]{25,60}|[13][a-km-z1-9]{25,34})\b/.test(t);
    if ((!scamWarning && !support) || wallet) {
        const claim = firstNames(SX_CLAIM, t), pay = firstNames(SX_PAY, t), threat = firstNames(SX_THREAT, t);
        // A compromising video alone is too common a phrase: it counts with a recording of the reader, their webcam, the adult
        // sites they visited, or a threat to send it to their contacts.
        const claimed = claim.some(c => c !== 'compromising video') || (claim.includes('compromising video') && threat.includes('threat to share'));
        if (claimed && pay.length && threat.length) return { kind: 'sextortion', terms: [...claim, ...pay, ...threat].slice(0, MAX_TERMS) };
    }

    const strong = firstNames(STRONG, t);
    const weak = firstNames(WEAK, t).filter(w => !strong.some(s => s.includes(w)));
    const hosts = [...new Set(links.map(l => hostOf(l && l.href)).filter(adultHost))];
    const hostTerm = hosts.length ? ['adult-site link'] : [];
    // About the subject (a counselor, a class, a safety night, a warning): only an adult-site link with an explicit phrase.
    if (protective || scamWarning) {
        return hosts.length && strong.length ? { kind: 'adult', terms: [...strong, ...hostTerm].slice(0, MAX_TERMS) } : null;
    }
    if (strong.length) return { kind: 'adult', terms: [...strong, ...weak, ...hostTerm].slice(0, MAX_TERMS) };
    if (school) return null;
    if (weak.length + (hosts.length ? 1 : 0) >= 2) return { kind: 'adult', terms: [...weak, ...hostTerm].slice(0, MAX_TERMS) };
    return null;
}

module.exports = { adultOf, adultHost, MAX_TERMS };
