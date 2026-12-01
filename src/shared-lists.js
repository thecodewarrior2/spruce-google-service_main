'use strict';
// (0.6.107) The shared lists every instance reads (each one shared state in the store), how full they are, for Health.
// A large list is kept compressed in parts (src/store/state-parts.js), so Firestore's limits for one document no longer
// stop it; what is left is each list's own cap (it bounds every instance's memory) and the most one list can hold in
// parts (state-parts MAX_BYTES). Health warns at WARN_FULL of a cap, and at WARN_STORED of that most.
const Parts = require('./store/state-parts');

const WARN_FULL = 0.9, WARN_STORED = 0.7;
// (0.6.109) Spam senders: an entry is about 100 bytes, so 10,000 stay well within what one list holds in parts.
const SPAM_SENDERS_MAX = 10000;
// full: what happens at the cap ('oldest' dropped first, or new ones 'refused'); no cap: grows only by admins' answers.
const LISTS = [
    { name: 'provenDomains', label: 'Company domains proven by public records', cap: 5000, full: 'oldest' },
    { name: 'promoKept', label: 'Promotional senders kept', cap: 3000, full: 'refused' },
    { name: 'brandSenders', label: 'Brand senders your reviewers confirmed', cap: 500, full: 'oldest' },
    { name: 'spamRescued', label: 'Spam taken back by its readers', cap: 300, full: 'oldest' },
    // (0.6.109) Capped at SPAM_SENDERS_MAX (2,000 before; a Spam answer past it added nothing and said nothing).
    { name: 'spamSenders', label: 'Spam senders', cap: SPAM_SENDERS_MAX, full: 'refused' },
    { name: 'spamSendersRemoved', label: 'Spam senders removed' },
    { name: 'promoSpam', label: 'Promotional senders sent to Spam' },
    { name: 'rememberedSafe', label: 'Remembered answers' },
    { name: 'confirmedDomains', label: 'Company domains an admin confirmed' },
    { name: 'staffNameSenders', label: 'Accounts that send under staff names' },
    { name: 'allowWatch', label: 'The allow lists\' 30-day check' },
    { name: 'lookalikeWatch', label: 'Look-alike domains' },
    { name: 'spamLearned', label: 'Spam senders learned' },
    // (0.6.130) Capped at 500 (pipeline.js DMARC_EXCEPTIONS_MAX): each one is an admin's deliberate exception.
    { name: 'dmarcExceptions', label: 'DMARC exceptions', cap: 500, full: 'refused' }
];

// { lists: [{ name, label, entries, cap, bytes, inParts }], warnings: [text] } for the lists that are set.
async function sharedListSizes(store) {
    const lists = [], warnings = [];
    if (!store || typeof store.stateSize !== 'function') return { lists, warnings };
    for (const l of LISTS) {
        const size = await store.stateSize(l.name).catch(() => null);
        if (!size) continue;
        lists.push(Object.assign({ name: l.name, label: l.label, cap: l.cap || null }, size));
        if (l.cap && size.entries >= WARN_FULL * l.cap) {
            warnings.push(`${l.label}: ${size.entries} of at most ${l.cap}${l.full === 'refused' ? ' (when full, new ones are refused)' : ' (when full, the oldest are dropped)'}`);
        } else if (size.bytes >= WARN_STORED * Parts.MAX_BYTES) {
            warnings.push(`${l.label}: ${Math.round(size.bytes / 1048576 * 10) / 10} MB stored, of the ${Math.round(Parts.MAX_BYTES / 1048576)} MB one list can hold`);
        }
    }
    return { lists, warnings };
}

module.exports = { sharedListSizes, LISTS, WARN_FULL, WARN_STORED, SPAM_SENDERS_MAX };
