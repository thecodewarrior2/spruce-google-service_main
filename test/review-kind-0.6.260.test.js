'use strict';
// (0.6.260) Review's list rows: the server's tag (verdictKind) says Unknown for suspicious mail, as the dashboard's own
// kindOf has since 0.6.258; Phishing only for mail moved or that would be. Made-up records only.
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('../src/dashboard/aggregate');

test('verdictKind: suspicious (flag) is unknown, moves are phishing', () => {
    assert.equal(A.verdictKind({ action: 'flag', ai: 0, score: 3 }), 'unknown');
    assert.equal(A.verdictKind({ action: 'move', trigger: 'rules' }), 'phishing');
    assert.equal(A.verdictKind({ action: 'would-move', trigger: 'ai' }), 'phishing');
    assert.equal(A.verdictKind({ action: 'none' }), null);
    assert.equal(A.verdictKind({ action: 'flag', spam: true }), 'spam', 'an admin\'s Spam answer still wins');
});

test('reviewGroups: a suspicious email\'s row is tagged unknown', () => {
    const rec = { key: 'k1', action: 'flag', state: 'flagged', user: 'ada.madeup@maple-schools.example', subject: 'Day 6: 30% off',
        sender: { name: 'Shop', address: 'hello@shop-madeup.example' }, ai: 0, score: 3, processedAt: Date.now(), signals: [{ weight: 2, text: 'a hidden link' }] };
    const groups = A.reviewGroups([rec]);
    assert.equal(groups.length, 1);
    assert.equal(groups[0].kind, 'unknown');
});
