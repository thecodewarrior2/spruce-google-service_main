'use strict';
// (0.6.248) The combined score in preview honors Trusted senders, as the policy does (src/policy.js decide: never moved,
// whatever the checks say). A made-up school system's notification: a staff name as its display name and a "RE:" subject.
const test = require('node:test');
const assert = require('node:assert');
const C = require('../src/combined');

const signals = [{ kind: 'outside-org', weight: 1 }, { kind: 'sender-colleague-name', weight: 3 }, { kind: 'fake-reply', weight: 2 }];

test('a Trusted sender: scored, kept, but never moved or flagged by the combined score', () => {
    const plain = C.judge({ signals, ai: 0.001, kind: 'company' });
    assert.equal(plain.verdict, 'move', 'not trusted: two clue groups move it (as before)');
    const t = C.judge({ signals, ai: 0.001, kind: 'company', trusted: true });
    assert.equal(t.verdict, 'none'); assert.equal(t.trusted, true); assert.equal(t.scored, 'move', 'what it would have been, kept');
    assert.equal(t.L, plain.L, 'the score itself is unchanged');
    assert.equal(C.VERSION, 4);
});

test('shadowOf passes the policy\'s trusted status; an unverified "trusted" sender is checked as any other', () => {
    const facts = { senderAddress: 'notices@sis-madeup.example', auth: { dmarc: 'pass' } };
    const trusted = C.shadowOf({ status: 'trusted', signals, ai: { probability: 0.001 } }, facts, null);
    assert.equal(trusted.verdict, 'none'); assert.equal(trusted.trusted, true);
    // (analyze.js gives an allowlisted sender Gmail couldn't confirm another status: allowlistedUnverified, checked as any other)
    const unverified = C.shadowOf({ status: 'flagged', allowlistedUnverified: true, signals, ai: { probability: 0.001 } }, { senderAddress: 'notices@sis-madeup.example', auth: { dmarc: 'fail' } }, null);
    assert.notEqual(unverified.verdict, 'none');
    assert.equal(unverified.trusted, undefined);
});
