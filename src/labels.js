'use strict';
// (0.6.266) Settings → Policy → Gmail labels: the labels the service adds in its readers' mailboxes, each optional and all off
// by default (cfg.labels, LABELS; Settings → Policy). One for each kind of email but Safe, and two for where the service put it:
//   phishing     SPRUCE/Phishing    moved as phishing, or would be in monitor mode
//   spam         SPRUCE/Spam        moved as spam, or would be
//   adult        SPRUCE/Adult       adult content (ADULT_LABEL_NAME), moved, would be, or left for review
//   sextortion   SPRUCE/Sextortion  sextortion, moved, would be, or left for review
//   suspicious   SPRUCE/Suspicious  suspicious, left for review (Unknown), not moved (SUSPICIOUS_LABEL_NAME)
//   promotional  SPRUCE/Promotional promotional mail (PROMOTIONAL_LABEL_NAME)
//   moved        SPRUCE/Moved       moved to Spam (or the Trash) by the service (MOVED_LABEL)
//   moved-back   SPRUCE/Moved back  put back in the Inbox by an admin (RELEASED_LABEL)
// An email has at most one kind label, the kind it is now: an admin's answer replaces it (Safe takes it off). Turning a label
// off stops it on new mail and takes it out of every watched mailbox (Gmail's labels.delete: the label leaves every email that
// has it). Nothing judged depends on a label: they are only for readers.
const LABEL_KINDS = ['phishing', 'spam', 'adult', 'sextortion', 'suspicious', 'promotional', 'moved', 'moved-back'];
const KIND_LABELS = ['phishing', 'spam', 'adult', 'sextortion', 'suspicious', 'promotional'];
// Before 0.6.266 SPRUCE/Moved had a sub-label for what it was moved as: taken off and removed with SPRUCE/Moved.
const MOVED_SUBLABELS = ['Phishing', 'Spam', 'Adult', 'Suspicious'];

function labelList(v) {
    const items = (Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/)).map(x => String(x).trim().toLowerCase()).filter(Boolean);
    return LABEL_KINDS.filter(k => items.includes(k));
}
// The labels on: the dashboard's (or LABELS') choice; before any choice, what the Suspicious label setting turned on before
// 0.6.266 (SPRUCE/Suspicious, and SPRUCE/Adult on adult content and sextortion).
function labelsOn(cfg) {
    if (!cfg) return [];
    if (Array.isArray(cfg.labels)) return labelList(cfg.labels);
    return cfg.suspiciousLabel ? ['adult', 'sextortion', 'suspicious'] : [];
}
// Each label's name in Gmail ('' or null: none can be added, the name was set empty in settings.env).
function labelNames(cfg) {
    const c = cfg || {};
    return {
        phishing: c.phishingLabelName === undefined ? 'SPRUCE/Phishing' : c.phishingLabelName,
        spam: c.spamLabelName === undefined ? 'SPRUCE/Spam' : c.spamLabelName,
        adult: c.adultLabelName === undefined ? 'SPRUCE/Adult' : c.adultLabelName,
        sextortion: c.sextortionLabelName === undefined ? 'SPRUCE/Sextortion' : c.sextortionLabelName,
        suspicious: c.suspiciousLabelName || 'SPRUCE/Suspicious',
        promotional: c.promotionalLabelName === undefined ? 'SPRUCE/Promotional' : c.promotionalLabelName,
        moved: c.movedLabel || 'SPRUCE/Moved',
        'moved-back': c.releasedLabel || 'SPRUCE/Moved back'
    };
}
// The name to add for this label, or null (off, or no name).
function labelFor(cfg, kind) {
    if (!kind || !labelsOn(cfg).includes(kind)) return null;
    return labelNames(cfg)[kind] || null;
}
// What an email just judged is (its kind label), or null. A remembered answer that left it in the Inbox, and Ignore
// suspicious, give none.
function kindOfDecision(decision, result, cfg) {
    if (!decision) return null;
    const adult = result && result.adult && result.adult.kind;
    const a = decision.action;
    if (a === 'move' || a === 'would-move') return adult === 'sextortion' ? 'sextortion' : adult ? 'adult' : decision.trigger === 'spam' ? 'spam' : 'phishing';
    if (a === 'flag') {
        if (decision.autoAnswer || (cfg && cfg.ignoreSuspicious)) return null;
        return adult === 'sextortion' ? 'sextortion' : adult ? 'adult' : 'suspicious';
    }
    if (a === 'promo') return 'promotional';
    return null;
}
// What a recorded email is now: an admin's answer when there is one (Safe: none), else what it came in as.
function kindOfRecord(r) {
    if (!r) return null;
    const adult = typeof r.adult === 'string' ? r.adult : r.adult && r.adult.kind;
    if (r.markedBy && !r.unclear && (r.falseAlarm === true || r.falseAlarm === false)) {
        if (r.falseAlarm === true) return null;
        return r.spam ? (adult === 'adult' ? 'adult' : 'spam') : (adult === 'sextortion' ? 'sextortion' : 'phishing');
    }
    if (r.state === 'released' && !r.releasedByUser) return null;
    if (r.action === 'move' || r.action === 'would-move') return adult === 'sextortion' ? 'sextortion' : adult ? 'adult' : r.trigger === 'spam' ? 'spam' : 'phishing';
    if (r.action === 'flag') return adult === 'sextortion' ? 'sextortion' : adult ? 'adult' : 'suspicious';
    if (r.action === 'promo') return 'promotional';
    return null;
}
// The Gmail names one label stands for, with its old sub-labels (SPRUCE/Moved/Phishing…): what removing it deletes.
function namesToRemove(cfg, kind) {
    const n = labelNames(cfg)[kind];
    if (!n) return [];
    return kind === 'moved' ? [n, ...MOVED_SUBLABELS.map(s => `${n}/${s}`)] : [n];
}
const LABEL_WORDS = { phishing: 'Phishing', spam: 'Spam', adult: 'Adult content', sextortion: 'Sextortion', suspicious: 'Suspicious (left for review)', promotional: 'Promotional', moved: 'Moved', 'moved-back': 'Moved back' };

module.exports = { LABEL_KINDS, KIND_LABELS, MOVED_SUBLABELS, LABEL_WORDS, labelList, labelsOn, labelNames, labelFor, kindOfDecision, kindOfRecord, namesToRemove };
