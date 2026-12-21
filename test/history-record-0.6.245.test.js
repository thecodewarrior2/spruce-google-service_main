'use strict';
// (0.6.245) The sender's history as the service knew it when it judged an email (aiFacts5.history), recorded whether or not
// the AI was given it, and Health → Performance's count of how often it was. Every address and number here is made up.
const test = require('node:test');
const assert = require('node:assert');
const CF = require('../src/context-facts');
const P = require('../src/dashboard/performance');
const E = require('../src/engine/spruce').load();

const DAY = 86400000, NOW = Date.UTC(2026, 11, 16, 12);
const FACTS = { senderAddress: 'billing@supplier-madeup.example', subject: 'Invoice', auth: { dmarc: 'pass' }, links: [] };
const DOC = { count: 12, days: 9, first: NOW - 200 * DAY, prof: {} };

test('a sender first seen after the learning period: its history is given to the AI and recorded', () => {
    const out = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: DOC, firstSeenAt: NOW - 200 * DAY, now: NOW, historySince: NOW - 300 * DAY });
    assert.equal(out.history.emails, 12);
    assert.equal(out.historyRecord.source, 'service');
    assert.equal(out.historyRecord.given.emails, 12);
    assert.equal(out.historyRecord.sinceInstall, false);
    const r = CF.historyRecordOf(out.historyRecord, { inside: false, verified: true });
    assert.equal(r.missing, null);
});

test('first seen in the learning period: (0.6.285) a confirmed sender\'s record since the install is given when Gmail can\'t tell; an unconfirmed one\'s never', () => {
    const out = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: DOC, firstSeenAt: NOW - 200 * DAY, now: NOW, historySince: NOW - 100 * DAY });
    assert.equal(out.history.emails, 12, 'the service\'s own record, a lower bound (it counts since the install)');
    assert.equal(out.historyRecord.source, 'service');
    assert.equal(out.historyRecord.service.emails, 12);
    assert.equal(out.historyRecord.sinceInstall, true);
    assert.equal(CF.historyRecordOf(out.historyRecord, { verified: true }).missing, null);
    // Not confirmed by Gmail (DMARC): as before, none (a forged address never borrows the real sender's record)
    const forged = CF.checkFacts(E, Object.assign({}, FACTS, { auth: { dmarc: 'fail' } }), { linkUrls: [] }, { standingDoc: DOC, firstSeenAt: NOW - 200 * DAY, now: NOW, historySince: NOW - 100 * DAY });
    assert.equal(forged.history, null);
    assert.equal(forged.historyRecord.sinceInstall, true);
    assert.equal(CF.historyRecordOf(forged.historyRecord, { verified: false }).missing, 'unverified');
    // Gmail's answer, when it tells, still wins (it goes back further than the install)
    const gm = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: DOC, firstSeenAt: NOW - 200 * DAY, now: NOW, historySince: NOW - 100 * DAY, gmailHistory: { received: 40, ageDays: 365, wrote: false, deep: true } });
    assert.deepEqual(gm.history, { days: 365, emails: 40 });
    assert.equal(gm.historyRecord.source, 'gmail');
    // Never "first" from the learning period: every sender is new to the service then
    const early = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: null, firstSeenAt: NOW - 3600000, now: NOW, historySince: NOW + 5 * DAY });
    assert.equal(early.history, null);
    // the cleaned context the AI reads holds no record
    assert.equal(CF.cleanContext(out).historyRecord, undefined);
});

test('0.6.285: a mailbox too new for Gmail to tell no longer takes away the service\'s own "first email"', () => {
    const young = { received: 0, wrote: false, ageDays: 0, deep: false };
    const out = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: null, firstSeenAt: NOW - 3600000, now: NOW, historySince: NOW - 100 * DAY, gmailHistory: young });
    assert.deepEqual(out.history, { first: true }, 'new to the whole organization, after the learning period');
    assert.equal(out.historyRecord.source, 'service');
    // Gmail saying "nothing" from a mailbox old enough to know: first too; and found: Gmail's
    assert.deepEqual(CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: null, firstSeenAt: NOW - 3600000, now: NOW, historySince: NOW - 100 * DAY, gmailHistory: Object.assign({}, young, { deep: true }) }).history, { first: true });
    assert.deepEqual(CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: null, firstSeenAt: NOW - 3600000, now: NOW, historySince: NOW - 100 * DAY, gmailHistory: { received: 3, ageDays: 30, wrote: false, deep: true } }).history, { days: 30, emails: 3 });
});

test('Gmail\'s history of the sender, when the service has none: given, with its source and whether the reader wrote', () => {
    const gmail = { received: 4, wrote: true, ageDays: 60 };
    const out = CF.checkFacts(E, FACTS, { linkUrls: [] }, { standingDoc: undefined, now: NOW, historySince: NOW - 100 * DAY, gmailHistory: gmail });
    assert.equal(out.historyRecord.source, 'gmail');
    assert.deepEqual(out.historyRecord.gmail, { days: 60, emails: 4 });
    assert.equal(out.historyRecord.readerWrote, true);
});

test('why not given: inside, no sender tracked, unverified', () => {
    assert.equal(CF.historyRecordOf({ given: null, service: { days: 3, emails: 2 } }, { inside: true }).missing, 'inside');
    assert.equal(CF.historyRecordOf({ given: null, service: null, gmail: null }, { verified: true }).missing, 'no-sender');
    assert.equal(CF.historyRecordOf({ given: null, service: null, gmail: null }, { verified: false }).missing, 'unverified');
    assert.equal(CF.historyRecordOf(null, {}).missing, 'no-sender');
});

test('kept on the record and in the export only as counts, days and yes/no answers', () => {
    const x = CF.cleanFacts5({ history: { given: { days: 30.4, emails: 5, breaks: ['links', 'evil'], note: 'text' }, source: 'service', service: { days: 30, emails: 5 },
        sinceInstall: 'yes', gmail: null, readerWrote: 'no', missing: 'because' }, selfName: true });
    assert.deepEqual(x.history, { given: { days: 30, emails: 5, breaks: ['links'] }, source: 'service', service: { days: 30, emails: 5 }, sinceInstall: false, gmail: null, readerWrote: null, missing: null });
    assert.equal(x.selfName, true);
    const ex = CF.cleanFacts5(x, { forExport: true });
    assert.deepEqual(ex.history, x.history);
    assert.equal(CF.cleanFacts5({}).history, null);
    assert.equal(CF.cleanFacts5({ selfName: 'yes' }).selfName, null);
});

test('Health → Performance: how often the AI was given a history, and why not', () => {
    const days = ['2026-12-15', '2026-12-16'];
    const stats = [{ day: '2026-12-15', hist_given_service: 6, hist_missing_inside: 3 }, { day: '2026-12-16', hist_given_gmail: 2, hist_missing_unverified: 1, 'hist_missing_no-sender': 4 }];
    const v = P.performanceView({ stats, days });
    assert.equal(v.history.emails, 16);
    assert.equal(v.history.given, 8);
    assert.equal(v.history.rows.find(r => r.kind === 'missing_no-sender').n, 4);
    assert.deepEqual(v.history.days.map(d => [d.emails, d.given]), [[9, 6], [7, 2]]);
    assert.equal(P.performanceView({ stats: [], days }).history.emails, 0);
});

test('analyze: a history recorded for the AI\'s training changes no rule\'s verdict (0.6.285: a confirmed learning-period sender\'s record is given to the AI)', async () => {
    const { readMessage } = require('../src/engine/mime');
    const { analyze } = require('../src/engine/analyze');
    const ORG = 'maple-schools.example', PAT = `pat.madeup@${ORG}`;
    const raw = Buffer.from([
        'From: "Billing" <billing@supplier-madeup.example>', `To: ${PAT}`, 'Subject: Your invoice', 'Message-ID: <h1@madeup.example>',
        'Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass header.from=supplier-madeup.example',
        'Content-Type: text/html', '', '<p>Your invoice is ready. Please sign in to view and pay it today.</p><p><a href="https://pay-madeup.example/x">View invoice</a></p>'].join('\r\n'));
    const facts = await readMessage(raw);
    const ctx = { mailbox: PAT, orgDomains: [ORG], now: NOW, historySince: NOW - 100 * DAY, keepAiFacts: true };
    const none = await analyze(facts, ctx);
    const learned = await analyze(facts, Object.assign({}, ctx, { standingDoc: DOC, firstSeenAt: NOW - 200 * DAY }));
    assert.deepEqual([learned.status, learned.score, learned.signals], [none.status, none.score, none.signals], 'the same verdict');
    // (0.6.285) A confirmed sender first seen in the learning period: its record since the install, Gmail not asked here
    assert.equal(learned.aiFacts.extra.history.emails, 12, 'the AI is given the service\'s record since the install');
    assert.equal(learned.aiFacts5.history.service.emails, 12, 'and the record keeps it');
    assert.equal(learned.aiFacts5.history.sinceInstall, true);
    assert.equal(learned.aiFacts5.history.missing, null);
    assert.equal(learned.aiFacts5.selfName, false);
    assert.equal(none.aiFacts5.history.missing, 'no-sender');
});
