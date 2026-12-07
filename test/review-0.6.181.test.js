'use strict';
// 0.6.181: Health → Statistics counts, many re-checked emails, a dismissal's Google-hosted pages. Every address and domain
// here is made up.
const test = require('node:test');
const assert = require('node:assert');
const A = require('../src/dashboard/aggregate');
const E = require('../src/engine/spruce').load();
const { openPageKey } = require('../src/engine/analyze');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const now = Date.UTC(2026, 11, 7, 12);
const base = (o) => Object.assign({ key: `u|${Math.random()}`, user: `pat@${ORG}`, processedAt: now - 3600e3, receivedAt: now - 3600e3, sender: { domain: 'bad.example', address: 'x@bad.example', name: 'Pat Madeup' },
    subject: 's', campaign: 'c1', action: 'move', trigger: 'rules', state: 'moved' }, o);
const cohorts = { c5_m1: { checks: 5, model: 'm1', first: now - 10 * 864e5, last: now } };

test('an email answered Safe is not also counted as missed phishing', () => {
    const later = base({ arrival: { at: now - 3600e3, action: 'none' }, recheck: { at: now, outcome: 'moved', source: 'lists' }, falseAlarm: true, markedBy: 'a@x' });
    const m = A.statistics([later], [], cohorts, now, 30, { group: 'cohort' }).groups[0].metrics;
    assert.strictEqual(m.caughtLater, 0);
    assert.strictEqual(m.falseAlarms, 1);
});

test('a re-scanned email keeps what was done on arrival in the counts', () => {
    const moved = base({ falseAlarm: false, markedBy: 'a@x', ver: { checks: 5, model: 'm1' } });
    const rescanned = base({ falseAlarm: false, markedBy: 'a@x', arrival: { at: now - 3600e3, score: 6, status: 'flagged', firstTime: false, action: 'move', ai: { probability: 0.5, model: 'm1' } }, rescan: { at: now } });
    const g = (recs) => A.statistics(recs, [], cohorts, now, 30, { group: 'cohort' }).groups.map(x => x.metrics.moved);
    assert.deepStrictEqual(g([rescanned]), g([moved]));
    const src = require('fs').readFileSync(require.resolve('../src/pipeline'), 'utf8');
    assert.match(src, /const arrival = rec\.arrival \|\| \{[^}]*action: rec\.action \|\| 'none'/, 'Re-scan writes the action');
});

test('the re-check alert reads 150,000 re-checked emails (it threw past about 125,000)', () => {
    const t = Date.now();
    const recs = Array.from({ length: 150000 }, (_, i) => ({ user: `u${i}@${ORG}`, campaign: 'c1', recheck: { at: t - 1000, outcome: 'moved' } }));
    assert.strictEqual(A.recheckAlert(recs, t).emails, 150000);
});

test('a dismissal covers a page on a site where anyone can make one only when its copies linked that page', () => {
    const doc = openPageKey(E, 'https://docs.google.com/document/d/MADEUP-DOC-1/edit');
    assert.strictEqual(doc, openPageKey(E, 'https://docs.google.com/document/d/MADEUP-DOC-1/view'));
    assert.notStrictEqual(doc, openPageKey(E, 'https://docs.google.com/document/d/MADEUP-DOC-2/edit'));
    assert.strictEqual(openPageKey(E, 'https://www.vendor-madeup.example/news'), null);
    const s = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `pat@${ORG}` }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    const cs = { decision: 'released', linkDomains: ['google.com'], linkPages: [doc] };
    const r = (url) => ({ senderAddress: 'desk@vendor-madeup.example', linkDomains: ['google.com'], linkDomainsComplete: true, linkPages: [openPageKey(E, url)] });
    assert.strictEqual(s.releasedCovers(cs, r('https://docs.google.com/document/d/MADEUP-DOC-1/edit'), true), true);
    assert.strictEqual(s.releasedCovers(cs, r('https://docs.google.com/document/d/MADEUP-DOC-2/edit'), true), false);
    assert.strictEqual(s.releasedCovers({ decision: 'released', linkDomains: ['google.com'] }, r('https://sites.google.com/view/madeup'), true), false, 'a dismissal from before knows no page');
});
