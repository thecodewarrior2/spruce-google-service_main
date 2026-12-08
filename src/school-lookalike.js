'use strict';
// (0.6.184) A school district's domain with a digit written for a letter: c3darvaleschools.example for cedarvaleschools, a
// "1" for an "l" or "i", "3" for "e", "4" for "a", "5" for "s". Vendor-credit fraud writes from such a domain to a district's
// vendors ("kindly add us to your online store as a purchaser"), and to other districts, in another district's name.
// The look-alike watch (src/lookalike.js) knows only your own domains and src/correspondents.js only the companies that
// mail you; no list of every district's domain is kept, so this reads the domain itself: its name has a school word
// (schools, district, k12, isd…) and, with the digit read as the letter it stands for, a word made only of letters.
// A district's own numbers (district 214, usd259, k12, ps118) are runs of digits or the k12 token, never a lone digit
// between letters or at the start of a word; those are left alone.

// The name must have one of these (a short one such as ps, sd or county alone is too common, and edu is in many companies'
// names: educ8technology).
const STRONG_WORDS = ['schools', 'school', 'district', 'k12', 'isd', 'usd', 'cusd', 'academy'];
const AS_LETTER = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '8': 'b' };
const ASKS_RE = /\b(quote|quotation|purchase order|net ?(30|45|60)|credit (application|line|terms|account)|line of credit|(add|set up|register)\b[^.\n]{0,60}\b(purchaser|buyer|customer|account)|b2b|online store|open (an |a new )?account|w-?9|bank(ing)? (details|information|account)|remit(tance)? (address|details|information)|wire|ach)\b/i;
const YOUNG_DAYS = 180, OLD_DAYS = 730;

// { domain, real, digit, letter } when the registrable domain's name has a lone digit standing for a letter beside a
// school word; else null. reg: the registrable domain (0kaloosaschools.com).
function digitForLetter(reg) {
    const d = String(reg || '').toLowerCase();
    const i = d.indexOf('.');
    if (i <= 0) return null;
    const label = d.slice(0, i), suffix = d.slice(i + 1);
    // k12 is a school word, not a disguise: its characters are read as marks ("#") that are neither digits nor letters.
    const read = label.replace(/k12/g, '###');
    let fixed = '', first = null;
    for (let j = 0; j < read.length;) {
        if (!/[0-9]/.test(read[j])) { fixed += label[j]; j++; continue; }
        let k = j;
        while (k < read.length && /[0-9]/.test(read[k])) k++;
        const run = read.slice(j, k), before = read[j - 1] || '', rest = read.slice(k);
        // A disguise: one or two digits that each stand for a letter, between two letters, or starting the name (or a
        // hyphenated part) before at least three letters that aren't themselves a school word ("1schools" is a number).
        // A digit right before a school word is part of a name or a number (w3schools, ps1schools, sd5schools), not a disguise.
        if (STRONG_WORDS.some(w => rest.startsWith(w))) { fixed += label.slice(j, k); j = k; continue; }
        const between = /[a-z]/.test(before) && /^[a-z]/.test(rest);
        const starts = (!before || before === '-') && /^[a-z]{3}/.test(rest);
        if (run.length <= 2 && [...run].every(c => AS_LETTER[c]) && (between || starts)) {
            fixed += [...run].map(c => AS_LETTER[c]).join('');
            if (!first) first = run[0];
        } else fixed += label.slice(j, k);
        j = k;
    }
    if (!first) return null;
    // A "1" may stand for an "i" as well as an "l" (d1strict): the reading with a school word is the one meant.
    const asI = [...fixed].map((c, n) => (c === 'l' && label[n] === '1' ? 'i' : c)).join('');
    const real = [fixed, asI].find(x => STRONG_WORDS.some(w => x.includes(w)));
    if (!real) return null;
    const letter = first === '1' && real === asI && asI !== fixed ? 'i' : AS_LETTER[first];
    return { domain: d, real: `${real}.${suffix}`, digit: first, letter };
}

// The signs for one email (analyze.js): the sender's domain, then its Reply-To domains. Skipped for your own domains, a
// personal email service, and a domain with standing here (ctx keys of src/standing.js: it has sent you clean mail).
//   sender: 5 when its domain is under YOUNG_DAYS old or Gmail couldn't confirm it; 3 when Gmail confirmed it and its age
//   isn't known or under OLD_DAYS; 1 when confirmed and older than OLD_DAYS (a real district's long-held name, rare as it
//   is). +2 (at most 5) when the email asks for a quote, an account, credit or payment details: what the fraud asks for.
//   A Reply-To: 3 (5 with such an ask).
function schoolLookalikeSigns(E, facts, { orgDomains = [], keys = null, senderAge = null, verified = false, bodyText = '' } = {}) {
    const ST = require('./standing');
    const reg = (x) => {
        const h = String(x || '').toLowerCase().replace(/\.$/, '');
        if (!h.includes('.')) return null;
        let r; try { r = E.registrableDomain(h) || h; } catch (e) { r = h; }
        try { if (E.isPersonalMailDomain && E.isPersonalMailDomain(h)) return null; } catch (e) { /* kept */ }
        if (orgDomains.some(o => { const s = String(o).toLowerCase(); let ro; try { ro = E.registrableDomain(s) || s; } catch (e) { ro = s; } return ro === r; })) return null;
        if (keys && keys.size && keys.has(ST.keyOf(r))) return null;
        // A look-alike of your own domains is the look-alike watch's, with its admins' marks (harmless, ours, a threat).
        if (orgDomains.some(o => { try { return E.ownDomainLookalike(r, String(o).toLowerCase()); } catch (e) { return false; } })) return null;
        // A company the engine knows by name (a brand's or a known company's own domain) is that company.
        try { if ((E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(r)) || (E.brandOfDomain && E.brandOfDomain(r)) || (E.companyNameOf && E.companyNameOf(r))) return null; } catch (e) { /* kept */ }
        return r;
    };
    const asks = ASKS_RE.test(`${facts.subject || ''}\n${String(bodyText || '').slice(0, 20000)}`);
    const askText = asks ? ' It also asks for a quote, an account, credit or payment details, which is what this fraud asks for.' : '';
    const out = [];
    const from = reg(String(facts.senderAddress || '').split('@').pop());
    const s = from && digitForLetter(from);
    if (s) {
        const young = typeof senderAge === 'number' && senderAge < YOUNG_DAYS, old = typeof senderAge === 'number' && senderAge >= OLD_DAYS;
        const base = young || !verified ? 5 : old ? 1 : 3;
        out.push({ weight: Math.min(5, base + (asks ? 2 : 0)), kind: 'school-lookalike', text: `The sender's domain ${from} is written like a school district's domain with the digit "${s.digit}" in place of the letter "${s.letter}" (${s.real})${young ? `, and ${from} was registered ${Math.round(senderAge)} days ago` : ''}${!verified ? '; Gmail couldn\'t confirm the sender' : ''}${verified && old && !young ? `; ${from} is ${Math.round(senderAge / 365)} years old and Gmail confirmed it, so it may be a real district's own name` : ''}. Fraud in a school district's name writes from such a domain.${askText}` });
    }
    for (const a of facts.replyTo || []) {
        const r = reg(String(a).split('@').pop());
        if (!r || r === from) continue;
        const v = digitForLetter(r);
        if (v) { out.push({ weight: asks ? 5 : 3, kind: 'school-lookalike-reply-to', text: `Replies go to ${r}, written like a school district's domain with the digit "${v.digit}" in place of the letter "${v.letter}" (${v.real}).${askText}` }); break; }
    }
    return out;
}

module.exports = { digitForLetter, schoolLookalikeSigns, YOUNG_DAYS, OLD_DAYS };
