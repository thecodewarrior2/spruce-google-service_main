'use strict';
// (0.6.94) A staff member's name on another staff member's account: mail from inside the organization (your domains, Gmail
// confirmed the sender: DMARC) whose sender name is someone else's in the directory. An account taken over, or someone
// posing as a colleague ("John Doe" writing from sbob@…), writes like this; the name a reader sees is the only thing
// that changes, and Gmail lets anyone set it.
//
// The directory (Service.colleagueNames: each person's full name, primary address and aliases) is kept in memory as
// one-way hashes of names (staffNameHash) by address. Names are compared loosely, so a variant can't slip past: case,
// accents, punctuation, word order, titles (Dr., Mrs.), suffixes (Jr., III) and single initials don't count.
//
// Quiet when: the name is nobody's in the directory (a nickname, a role such as "Payroll", a group's name), the address
// isn't a person's (a group, a shared alias the directory doesn't list), the name is the address owner's own (two staff
// with the same name included), or an admin marked such an email safe from this account before (state staffNameSenders:
// a school system, a merge tool or a shared office account that sends under staff names).
// (0.6.114) The owner's own name also with a middle name or a second surname left out: "Avery Madeup", signed by "Avery
// Testwood Madeup" (amadeup1@…), is her own name, even when another staff member is called just "Avery Madeup". Before,
// only the full name counted as her own, so it read as a colleague's name on her account.
const crypto = require('crypto');

const DROP = new Set(['mr', 'mrs', 'ms', 'miss', 'mx', 'dr', 'prof', 'rev', 'fr', 'jr', 'sr', 'ii', 'iii', 'iv']);
const VIA = /\s+via\s+\S.*$/i;   // "Dana Madeup via Google Docs", "Dana Madeup via Staff" (a group): the person's name is before "via"

// A name's words as compared, in their order (single letters, titles and suffixes left out).
function nameWords(name) {
    return String(name || '').normalize('NFKD').replace(/\p{M}+/gu, '').replace(VIA, '').toLowerCase()
        .replace(/[([{].*?[)\]}]/g, ' ').replace(/[^\p{L}\p{N}\s]+/gu, ' ').split(/\s+/)
        .filter(w => w && w.length > 1 && !DROP.has(w));
}
function staffNameKey(name) {
    const words = nameWords(name);
    return words.length >= 2 ? words.sort().join(' ') : '';
}
const hashOfKey = (key) => (key ? crypto.createHash('sha256').update(`spruce-staff|${key}`).digest('hex').slice(0, 16) : '');
// (0.6.114) The forms of a person's own name: the whole name, and, for three words or more (at most 5 kept), every shorter
// form of two words or more that keeps the first one (the given name): "Avery Testwood Madeup" → also "Avery Madeup" and
// "Avery Testwood". As hashes.
function ownNameHashes(name) {
    const words = nameWords(name).slice(0, 5);
    const out = new Set();
    if (words.length < 2) return out;
    out.add(hashOfKey([...words].sort().join(' ')));
    const rest = words.slice(1);
    for (let mask = 1; mask < (1 << rest.length); mask++) {
        const pick = [words[0], ...rest.filter((_, i) => mask & (1 << i))];
        if (pick.length >= 2) out.add(hashOfKey(pick.sort().join(' ')));
    }
    return out;
}
// A short one-way hash of the key (never kept readable).
function staffNameHash(name) { return hashOfKey(staffNameKey(name)); }
// The directory as kept: { byEmail: Map(address or alias → name hash), names: Set(name hashes), own: Map(address or alias →
// Set of the hashes of its owner's name forms, ownNameHashes) }.
// (0.6.220) A surname alone ("Ms. Madeup" on a Classroom invitation), as a one-way hash: the last word of a name of two words
// or more, titles left out.
const surnameHash = (word) => (word ? crypto.createHash('sha256').update(`spruce-surname|${String(word).toLowerCase()}`).digest('hex').slice(0, 16) : '');
function surnameOf(name) { const w = nameWords(name); return w.length >= 2 ? surnameHash(w[w.length - 1]) : ''; }
// A name written as a title and one word ("Ms. Madeup", "Coach Testwood"): that word's hash, or ''.
const TITLE_RE = /^\s*(mr|mrs|ms|miss|mx|dr|prof|coach|sr|sra|srta)\.?\s+/i;
function titledSurname(name) {
    const n = String(name || '');
    if (!TITLE_RE.test(n)) return '';
    const w = nameWords(n.replace(TITLE_RE, ' ').replace(/^\s*coach\b/i, ' '));
    return w.length === 1 ? surnameHash(w[0]) : '';
}
function staffDirectory(people) {
    const byEmail = new Map(), names = new Set(), own = new Map(), surname = new Map();
    for (const p of people || []) {
        const h = staffNameHash(p && p.name);
        if (!h) continue;
        names.add(h);
        const forms = ownNameHashes(p.name), sh = surnameOf(p.name);
        for (const a of [p.email, ...[].concat(p.aliases || [])]) if (a) { byEmail.set(String(a).toLowerCase(), h); own.set(String(a).toLowerCase(), forms); if (sh) surname.set(String(a).toLowerCase(), sh); }
    }
    return { byEmail, names, own, surname };
}

// The sign for one email, or none. who: { name, address } (the From line, or the person a platform's share names);
// inside: the address is in your domains and Gmail confirmed it; staff: staffDirectory(); allowed: a Set of addresses
// an admin allowed (staffNameSenders: 0.6.221, a Map of address → the Set of name hashes allowed, or null for every name); share: the platform's name when it is a share notification.
function insideNameSigns(who, { inside = false, staff = null, allowed = null, share = '' } = {}) {
    if (!inside || !staff || !staff.byEmail || !who || !who.name || !who.address) return [];
    const address = String(who.address).toLowerCase();
    const claimed = staffNameHash(who.name);
    // (0.6.221) An allowance covers the names it was given for (allowed: a Map of address → Set of name hashes; null for an
    // allowance from before 0.6.221, which covers every name). A Set of addresses (as before) covers every name.
    if (allowed && allowed.has(address)) {
        const names = typeof allowed.get === 'function' ? allowed.get(address) : null;
        if (!names || names.has(claimed)) return [];
    }
    if (!claimed || !staff.names.has(claimed)) return [];
    const own = staff.byEmail.get(address);
    if (!own || own === claimed) return [];
    // (0.6.114) Her own name, shortened (a middle name or a second surname left out).
    const forms = staff.own && staff.own.get(address);
    if (forms && forms.has(claimed)) return [];
    const shown = String(who.name).replace(/\s+/g, ' ').trim().slice(0, 60);
    return [{ weight: 3, kind: 'inside-name-mismatch', address, nameHash: claimed,
        text: `${share ? `${share} sent it for` : 'It is signed'} “${shown}”, the name of someone in your organization, but it comes from another staff member's account (${address}). An account taken over, or someone posing as a colleague, writes like this. If a school system or a shared account sends under staff names, Mark safe: its mail isn't checked for this again.` }];
}

module.exports = { staffNameKey, staffNameHash, staffDirectory, insideNameSigns, ownNameHashes, nameWords, surnameHash, titledSurname };
