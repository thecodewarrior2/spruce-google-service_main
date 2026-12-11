'use strict';
// (0.6.220) The text the keyword rules read (the scam, callback, request and self-vouching checks in vendor/spruce/shared.js
// and src/engine/callback.js). A lure can hide its words from them while a reader sees them unchanged:
//   - an invisible character inside a word ("pass​word": zero-width space, soft hyphen, joiners, word joiner, BOM…);
//   - a Cyrillic or Greek letter that looks like a Latin one inside a Latin word ("pаssword" with a Cyrillic а);
//   - a long dash in a phone number ("800–555–0199").
// So those rules read the text with invisible characters taken out, each word that mixes Latin letters with Cyrillic or
// Greek ones folded to Latin (E.foldName, the look-alike map the sender-name checks use), and long dashes as "-". A word
// written wholly in another alphabet is left alone: Russian or Greek text isn't turned into Latin. Only the rules read it;
// the AI's input and the email's record are unchanged.
const INVISIBLE_RE = /[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁤⁪-⁯ㅤ︀-️﻿ﾠ]/g;
const DASH_RE = /[‐-―−﹘﹣－]/g;
const WORD_RE = /[\p{L}\p{M}]+/gu;
const LATIN_RE = /[A-Za-z]/;
const OTHER_RE = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;
// An invisible character with a letter on each side: a word broken on purpose.
const INSIDE_WORD_RE = /\p{L}[­͏ᅟᅠ឴឵᠋-᠏​-‏⁠-⁤ㅤ﻿ﾠ]+\p{L}/u;

function keywordText(E, text) {
    const t = String(text || '');
    if (!t) return t;
    const plain = t.replace(INVISIBLE_RE, '').replace(DASH_RE, '-');
    return plain.replace(WORD_RE, (w) => (LATIN_RE.test(w) && OTHER_RE.test(w) ? fold(E, w) : w));
}
function fold(E, w) {
    try { return E.foldName(w); } catch (e) { return w; }
}

// How many words were disguised that way (an invisible character inside, or Latin mixed with Cyrillic or Greek), counted
// in the first 50,000 characters, at most 50.
function disguisedWords(text) {
    let n = 0;
    for (const w of String(text || '').slice(0, 50000).split(/[\s.,;:!?()"'<>[\]{}]+/)) {
        if (!w) continue;
        if (INSIDE_WORD_RE.test(w)) n++;
        else { const letters = (w.match(WORD_RE) || []).join(''); if (LATIN_RE.test(letters) && OTHER_RE.test(letters)) n++; }
        if (n >= 50) break;
    }
    return n;
}

// The sign (weight 0: measured first, as new signs are): words disguised from filters in the subject or text.
function disguisedWordSigns(subject, text) {
    const n = disguisedWords(`${subject || ''}\n${text || ''}`);
    if (!n) return [];
    return [{ weight: 0, kind: 'disguised-words', text: `${n === 1 ? 'A word' : `${n >= 50 ? '50 or more' : n} words`} in its subject or text ${n === 1 ? 'is' : 'are'} written to slip past filters: an invisible character inside ${n === 1 ? 'it' : 'them'}, or a look-alike letter from another alphabet. The checks read ${n === 1 ? 'it' : 'them'} as written plainly. Measured, not counted yet.` }];
}

module.exports = { keywordText, disguisedWords, disguisedWordSigns };
