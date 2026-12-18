'use strict';
// (0.6.199) Whose phone number a "call this number" (callback) email gives. The callback checks (callback.js, and the
// engine's: vendor/spruce/shared.js subjectScamSigns, bodyScamSigns, freeMailBillSigns) judge the WORDS around a number;
// a payment service's genuine request or receipt has the same words in its own footer ("if you don't recognize this,
// call <its support line>"). What tells them apart is the number itself:
//   - a KNOWN number (a company's own support line, published on its own website: KNOWN below; or one your admins added,
//     Settings → Sender lists → Known phone numbers): calling it reaches the company, so the callback signs count 0 when
//     every number the email gives is known;
//   - a number the FTC's Do Not Call complaints named in the last days (src/intel/ftc.js, matched here, on this
//     service: no number is sent anywhere): one more sign, when the email already has a callback sign.
// Only North American numbers (the scam's), as the callback checks read them (plainNumbers: numbers written to slip past
// filters made plain). Nothing is ever called or looked up.
const { plainNumbers } = require('./callback');

// Support lines each company publishes on its own website (the page it was read from; checked 2026-12-09). Only numbers
// read there: a number from a directory or a search result could be a scammer's.
const KNOWN = new Map([
    // https://www.intuit.com/company/contact/ and https://quickbooks.intuit.com/contact/
    ['8004468848', 'Intuit (QuickBooks) customer support'],
    ['8002854854', 'QuickBooks sales'],
    ['8778665232', 'QuickBooks sales']
]);

// (0.6.220) Also written without separators (+18005550199, a toll-free 8005550199), with the parentheses and no separator
// ((800)5550199), and with spaced dashes (800 - 555 - 0199). Long dashes are made plain before (plainNumbers).
const NUMBER_RE = /(?:(?:\+?1[\s.-]?)?\(\d{3}\)\s?[.-]?\s?\d{3}\s?[\s.-]?\s?\d{4}|(?:\+?1[\s.-]?)?\b\d{3}\s?[\s.-]\s?\d{3}\s?[\s.-]\s?\d{4}|\+1\d{10}|\b1?8(?:00|33|44|55|66|77|88)\d{7})\b/g;
// "1-800-4INTUIT": letters on a phone's keypad.
const VANITY_RE = /\b(?:\+?1[\s.-]?)?(8(?:00|33|44|55|66|77|88))[\s.-]([A-Z0-9]{3})[\s.-]?([A-Z0-9]{4})\b/g;
const KEYPAD = { A: 2, B: 2, C: 2, D: 3, E: 3, F: 3, G: 4, H: 4, I: 4, J: 5, K: 5, L: 5, M: 6, N: 6, O: 6, P: 7, Q: 7, R: 7, S: 7, T: 8, U: 8, V: 8, W: 9, X: 9, Y: 9, Z: 9 };

// Ten digits (area code first), or '' for anything that isn't a North American number.
function normalize(s) {
    let d = String(s || '').replace(/\D/g, '');
    if (d.length === 11 && d[0] === '1') d = d.slice(1);
    return /^[2-9]\d{2}[2-9]\d{6}$/.test(d) ? d : '';
}
// The numbers a text gives, each once, at most 10.
function numbersIn(text) {
    const t = plainNumbers(text), out = new Set();
    for (const m of t.matchAll(NUMBER_RE)) { const n = normalize(m[0]); if (n) out.add(n); if (out.size >= 10) break; }
    for (const m of t.matchAll(VANITY_RE)) {
        if (!/[A-Z]/.test(m[2] + m[3])) continue;
        const n = normalize(m[1] + (m[2] + m[3]).replace(/[A-Z]/g, c => String(KEYPAD[c])));
        if (n) out.add(n);
        if (out.size >= 10) break;
    }
    return [...out];
}
const shown = (n) => `${n.slice(0, 3)}-${n.slice(3, 6)}-${n.slice(6)}`;

// The callback signs: the callback checks' kinds, and the engine's signs without a kind that speak of a number to call.
const isCallback = (s) => !!s && (/^callback-/.test(String(s.kind || '')) || (!s.kind && /phone number/i.test(String(s.text || ''))));

// Changes the signals in place, once the other checks have given theirs. o: { subject, bodyText, attachmentText,
// pictureText, known: Map(number → label) of your admins' (Settings), reported: (number) → { ftc, fcc, count, days } or null (the FTC's and the FCC's complaints),
// (0.6.199) learned: Map(number → [domains]) learned from safe answers (learnablePhones) or, since 0.6.267, from the
// company's own clean mail (src/pipeline.js notePhoneSightings), senderDomain: the sender's
// registrable domain (src/standing.js senderDomain), verified: Gmail confirmed the sender }. A learned number is known only
// in mail its own domain sends, confirmed: a number learned from one sender never vouches for it in anyone else's mail.
function phoneContext(signals, o = {}) {
    const calls = signals.filter(s => isCallback(s) && Number(s.weight) > 0);
    if (!calls.length) return;
    const numbers = numbersIn(`${o.subject || ''}\n${String(o.bodyText || '').slice(0, 20000)}\n${String(o.attachmentText || '').slice(0, 4000)}\n${String(o.pictureText || '').slice(0, 4000)}`);
    if (!numbers.length) return;
    const own = (n) => !!(o.verified && o.senderDomain && o.learned && typeof o.learned.get === 'function' && (o.learned.get(n) || []).includes(o.senderDomain));
    const labelOf = (n) => (o.known && typeof o.known.get === 'function' && o.known.get(n)) || KNOWN.get(n) || (own(n) ? `${o.senderDomain}'s own, learned from its mail or a safe answer` : null);
    const known = numbers.filter(n => labelOf(n));
    // What the email asks the reader to call, for the record (an admin can add a number from the email's page).
    // (next to the first callback sign: a record keeps the first 20 signs, and learning reads this one from it)
    signals.splice(signals.indexOf(calls[0]) + 1, 0, { weight: 0, kind: 'callback-numbers', phones: numbers.slice(0, 5),
        text: `Phone number${numbers.length === 1 ? '' : 's'} it gives: ${numbers.slice(0, 5).map(n => `${shown(n)}${labelOf(n) ? ` (known: ${labelOf(n)})` : ''}`).join(', ')}.` });
    if (known.length === numbers.length) {
        for (const s of calls) { s.weight = 0; s.text = `${s.text} Not counted: the only number it gives is a known one (${known.map(n => labelOf(n)).join(', ')}): calling it reaches that company.`; }
        return;
    }
    const reported = typeof o.reported === 'function' ? numbers.filter(n => !labelOf(n)).map(n => [n, o.reported(n)]).filter(([, r]) => r && r.count > 0) : [];
    if (reported.length) {
        const [n, r] = reported[0];
        // (r: { ftc, fcc, count, days }; a plain { count } is the FTC's.) Named in both lists: 3; in one: 2.
        const ftc = r.ftc === undefined && r.fcc === undefined ? r.count : (r.ftc || 0), fcc = r.fcc || 0;
        const times = (c) => (c === 1 ? 'once' : `${c} times`);
        const where = [ftc ? `to the FTC ${times(ftc)} (Do Not Call complaints)` : '', fcc ? `to the FCC ${times(fcc)} (unwanted-call complaints)` : ''].filter(Boolean).join(' and ');
        signals.push({ weight: ftc && fcc ? 3 : 2, kind: 'callback-number-reported', text: `The number it gives to call, ${shown(n)}, was reported as an unwanted caller ${where} in the last ${r.days || 30} days. The complaints aren't verified.` });
    }
}

// (0.6.199) Toll-free (800, 833, 844, 855, 866, 877, 888): a business's, never someone's own phone.
const TOLL_FREE_RE = /^8(00|33|44|55|66|77|88)\d{7}$/;
const tollFree = (n) => TOLL_FREE_RE.test(String(n || ''));

// (0.6.199) The numbers a safe answer may teach, or [] with why not: only a "call this number" email (its callback-numbers
// sign) from an outside company's own domain that Gmail confirmed, never a personal account, a platform or payment service
// where someone else writes part of the email, mail from inside, or a number the FTC's complaints named; toll-free numbers
// only (a local one may be a person's: an admin adds it to Known phone numbers). rec: the email's record;
// o: { senderDomain, platform: the sender is a platform or payment service, reported: (number) → … or null }.
function learnablePhones(rec, o = {}) {
    if (!rec || rec.inside || rec.classroomInside || rec.relay || rec.platformNote) return { numbers: [], why: 'inside or forwarded' };
    if (!(rec.auth && rec.auth.dmarc === 'pass')) return { numbers: [], why: 'sender not confirmed' };
    if (!o.senderDomain) return { numbers: [], why: 'personal or own domain' };
    if (o.platform) return { numbers: [], why: 'platform' };
    const sg = (rec.signals || []).find(x => x && x.kind === 'callback-numbers' && Array.isArray(x.phones));
    if (!sg) return { numbers: [], why: 'no number' };
    if ((rec.signals || []).some(x => x && x.kind === 'callback-pay-note')) return { numbers: [], why: 'platform' };
    const numbers = sg.phones.map(normalize).filter(n => n && tollFree(n) && !KNOWN.has(n) && !(typeof o.reported === 'function' && o.reported(n)));
    return { numbers: [...new Set(numbers)].slice(0, 5), why: numbers.length ? null : 'no toll-free number' };
}

module.exports = { KNOWN, normalize, numbersIn, phoneContext, isCallback, shown, tollFree, learnablePhones };
