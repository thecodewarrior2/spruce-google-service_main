'use strict';
// (0.6.243) Health → Performance: the day's counters behind it, and the page's figures. Every address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const P = require('../src/dashboard/performance');
const timing = require('../src/timing');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { GoogleApiError } = require('../src/gmail/client');

const A = 'reader.madeup@maple-schools.example';

test('delay bands and their percentiles', () => {
    assert.equal(P.latBand(0), 0);
    assert.equal(P.latBand(4999), 0);
    assert.equal(P.latBand(5000), 1);
    assert.equal(P.latBand(90 * 1000), 4);
    assert.equal(P.latBand(2 * 3600 * 1000), P.LAT_EDGES.length);
    assert.equal(P.bandWords(0), 'under 5 s');
    assert.equal(P.bandWords(4), 'under 2 min');
    assert.equal(P.bandWords(P.LAT_EDGES.length), 'over 1 h');
    const bands = [10, 70, 15, 5, 0, 0, 0, 0, 0, 0];
    assert.equal(P.percentile(bands, 0.5), 'under 15 s');
    assert.equal(P.percentile(bands, 0.95), 'under 30 s');
    assert.equal(P.percentile(bands.map(() => 0), 0.5), null);
});

test('the page\'s figures: delays, trouble, copies, each list\'s answered matches, answers reused', () => {
    const days = ['2026-12-12', '2026-12-13', '2026-12-14'];
    const stats = [
        { day: '2026-12-12', lat_0: 8, lat_1: 2, gmailTrouble_busy: 3, checkFailed: 1, copyBodyReused: 40, copyHeadersWasted: 2, reuse_ai_memory: 5, reuse_ai_fresh: 15 },
        { day: '2026-12-14', lat_1: 5, lat_6: 1, gmailTrouble_hang: 1, checkGaveUp: 1, reuse_follow_store: 3, reuse_follow_fresh: 1 },
        { day: '2026-11-01', lat_0: 999 }   // outside the days asked for
    ];
    const records = [
        { signals: [{ text: 'A link is listed as phishing by URLhaus.' }], falseAlarm: false },
        { links: [{ reason: 'reported as phishing or malware by URLhaus' }], falseAlarm: true },
        { signals: [{ text: 'The sender\'s domain is listed as phishing by OpenPhish.' }] },
        { signals: [{ text: 'It comes from outside your organization.' }] }
    ];
    const v = P.performanceView({ stats, days, records, listNames: ['URLhaus', 'OpenPhish', 'Spamhaus', 'URLhaus'] });
    assert.equal(v.latency.emails, 16);
    assert.equal(v.latency.median, 'under 5 s');
    assert.equal(v.latency.p95, 'under 10 min');
    assert.deepEqual(v.latency.days.map(d => [d.day, d.emails, d.slow]), [['2026-12-12', 10, 0], ['2026-12-13', 0, 0], ['2026-12-14', 6, 1]]);
    assert.deepEqual(v.trouble.kinds.map(k => [k.kind, k.n]), [['hang', 1], ['download', 0], ['busy', 3]]);
    assert.deepEqual([v.trouble.failed, v.trouble.gaveUp], [1, 1]);
    assert.deepEqual([v.copies.reused, v.copies.wasted, v.copies.on], [40, 2, true]);
    assert.deepEqual(v.lists.map(l => [l.name, l.emails, l.phishing, l.falseAlarms, l.unanswered]),
        [['URLhaus', 2, 1, 1, 0], ['OpenPhish', 1, 0, 0, 1], ['Spamhaus', 0, 0, 0, 0]]);
    const ai = v.reuse.find(r => r.id === 'ai'), follow = v.reuse.find(r => r.id === 'follow');
    assert.deepEqual([ai.memory, ai.fresh, ai.reused], [5, 15, 0.25]);
    assert.deepEqual([follow.store, follow.fresh, follow.reused], [3, 1, 0.75]);
    assert.equal(v.reuse.find(r => r.id === 'spamhaus').reused, null);
    assert.equal(P.reuseField('AI model', 'network'), 'reuse_ai_fresh');
    assert.equal(P.reuseField('Waiting for a free slot', 'memory'), null);
});

test('a lookup\'s answer is counted only while an email is checked', async () => {
    const got = [];
    timing.setSink((step, from) => got.push(`${step}|${from}`));
    try {
        timing.note('AI model', 0, 'memory');                       // an export or a dashboard page: not counted
        await timing.counted(async () => { await null; timing.note('AI model', 0, 'network'); timing.note('Spamhaus', 3); });
        assert.deepEqual(got, ['AI model|network']);
    } finally { timing.setSink(null); }
});

function rawEmail(from) {
    return Buffer.from([`Delivered-To: ${A}`, `From: Office <${from}>`, `To: ${A}`, 'Subject: Room change for Thursday',
        'Message-ID: <room-1@madeup.example>', 'Content-Type: text/plain; charset="UTF-8"', '',
        'The meeting moves to room 12 on Thursday.', ''].join('\r\n'));
}

test('the pipeline counts the delay, Gmail\'s trouble and the failed checks', async () => {
    let now = Date.UTC(2026, 11, 14, 15, 0, 0);
    const store = new MemoryStore();
    const fail = new Set(['bad']);
    const gmail = {
        raw: async (user, id) => {
            if (fail.has(id)) throw new GoogleApiError(500, 'backend error', 'get');
            return { id, threadId: `t${id}`, labelIds: ['INBOX', 'UNREAD'], historyId: null, internalDate: now - 90 * 1000, raw: rawEmail('office@maple-schools.example') };
        },
        labelId: async (u, name) => `L_${name}`, modify: async () => ({}), threadSize: async () => 1
    };
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: A, FIRST_SEEN_LEARNING_DAYS: '0' }), store, gmail, now: () => now, log: { error() {}, warn() {} } });
    const day = svc.dayOf(now);
    const stat = async (f) => ((await store.getStats(day, day))[0] || {})[f] || 0;
    await svc.processMessage(A, 'm1');
    assert.equal(await stat(`lat_${P.latBand(90 * 1000)}`), 1, 'checked 90 s after Gmail received it');
    await assert.rejects(svc.processMessage(A, 'bad'));
    assert.equal(await stat('checkFailed'), 1);
    assert.equal(typeof gmail.onTrouble, 'function', 'the Gmail client tells the service of its trouble');
    gmail.onTrouble('busy'); gmail.onTrouble('hang');
    await new Promise(r => setImmediate(r));
    assert.deepEqual([await stat('gmailTrouble_busy'), await stat('gmailTrouble_hang')], [1, 1]);
    timing.setSink(null);
});
