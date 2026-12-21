'use strict';
// (0.6.282) The AI model card's "Reviewed N (M phishing)": M counts Phishing answers only; Spam answers (also "not a false
// alarm") are counted apart. Made-up records.
const test = require('node:test');
const assert = require('node:assert');
const A = require('../src/dashboard/aggregate');

test('reviewed emails split into phishing, spam and false alarms', () => {
    const now = Date.now();
    const rec = (i, falseAlarm, spam = false) => ({ key: `u|m${i}`, user: 'reader@maple-schools.example', processedAt: now - 1000, action: 'move', state: 'moved', trigger: 'ai',
        ai: { probability: 0.97 }, signals: [], sender: { domain: 'x.example' }, falseAlarm, spam });
    const rs = [rec(1, false), rec(2, false, true), rec(3, false, true), rec(4, true), rec(5, null)];
    const h = A.modelHealth(rs, now, 7);
    assert.deepEqual([h.reviewed, h.confirmed, h.spam, h.falseAlarms], [4, 1, 2, 1]);
});
