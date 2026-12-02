'use strict';
// 0.6.137: Health → Statistics. Every recorded number grouped by what judged the email (checks level and AI model on
// arrival), by model, checks level, week or day, with a CSV. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const A = require('../src/dashboard/aggregate');
const { slimmer } = require('../src/dashboard/cache');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { loadConfig } = require('../src/config');

const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.UTC(2026, 11, 2, 12);
const OLD = { app: '0.6.130', checks: 95, model: 'phish-tiny 0.29.0' }, NEW = { app: '0.6.137', checks: 102, model: 'phish-tiny 0.30.0' };
const kOld = A.cohortKey(OLD), kNew = A.cohortKey(NEW);
const cohorts = { [kOld]: { checks: 95, model: OLD.model, app: [OLD.app], first: NOW - 20 * DAY, last: NOW - 10 * DAY }, [kNew]: { checks: 102, model: NEW.model, app: [NEW.app], first: NOW - 10 * DAY, last: NOW } };
let n = 0;
const rec = (o) => Object.assign({ key: `k${++n}`, user: 'pat.madeup@maple-schools.example', processedAt: NOW - DAY, receivedAt: NOW - DAY, action: 'move', trigger: 'rules', status: 'flagged', score: 6,
    ai: { probability: 0.95, model: NEW.model }, state: 'moved', falseAlarm: null, evidence: 'weak', ver: NEW }, o);

test('cohorts: counts, answers, accuracy and the per-version checked counter', () => {
    const records = [
        rec({ falseAlarm: false }), rec({ falseAlarm: false, trigger: 'ai', score: 1 }), rec({ falseAlarm: true, trigger: 'ai', score: 1, ai: { probability: 0.93, model: NEW.model }, state: 'released', releasedByUser: true }),
        rec({ action: 'flag', trigger: null, score: 3, ai: { probability: 0.7, model: NEW.model } }),
        rec({ processedAt: NOW - 15 * DAY, receivedAt: NOW - 15 * DAY, ver: OLD, ai: { probability: 0.99, model: OLD.model }, falseAlarm: false, evidence: 'strong' }),
        rec({ action: 'promo', trigger: null })
    ];
    const stats = [{ day: A.dayOf(NOW - 15 * DAY), scanned: 1000, [`vs__${kOld}`]: 1000 }, { day: A.dayOf(NOW - DAY), scanned: 2000, [`vs__${kNew}`]: 2000 }];
    const st = A.statistics(records, stats, cohorts, NOW, 30, { group: 'cohort', aiThreshold: 0.9, aiSuspicious: 0.65 });
    assert.deepEqual(st.groups.map(g => g.key), [kOld, kNew], 'oldest first');
    const [o, w] = st.groups.map(g => g.metrics);
    assert.equal(st.groups[1].label, 'checks level 102, phish-tiny 0.30.0');
    assert.equal(o.checked, 1000); assert.equal(w.checked, 2000);
    assert.equal(w.moved, 3); assert.equal(w.suspicious, 1); assert.equal(w.promotional, 1); assert.equal(w.recorded, 5);
    assert.equal(w.byAi, 2); assert.equal(w.byRules, 1);
    assert.equal(w.confirmed, 2); assert.equal(w.falseAlarms, 1); assert.equal(w.userReleased, 1); assert.equal(w.unanswered, 1);
    assert.equal(w.precision, 2 / 3); assert.equal(w.precisionAi, 1 / 2); assert.equal(w.precisionRules, 1);
    assert.equal(w.actedPer1000, 1.5); assert.equal(w.falseAlarmPer1000, 0.5);
    assert.equal(w.aiCatchShare, 1); assert.equal(w.aiFalseShare, 1);
    assert.equal(o.strongShare, 1); assert.equal(o.catchRate, 1);
    // The same records by model and by checks level.
    const byModel = A.statistics(records, stats, cohorts, NOW, 30, { group: 'model' });
    assert.deepEqual(byModel.groups.map(g => [g.key, g.metrics.checked]), [[OLD.model, 1000], [NEW.model, 2000]]);
    const byChecks = A.statistics(records, stats, cohorts, NOW, 30, { group: 'checks' });
    assert.deepEqual(byChecks.groups.map(g => g.key), ['checks level 95', 'checks level 102']);
    const byDay = A.statistics(records, stats, cohorts, NOW, 30, { group: 'day' });
    assert.deepEqual(byDay.groups.map(g => g.metrics.checked), [1000, 2000]);
});

test('missed: let through and caught later, or reported by its reader, counts with the version that let it through', () => {
    const later = rec({ ver: NEW, action: 'move', state: 'moved', recheck: { at: NOW - 2 * DAY, source: 'lists', outcome: 'moved', opened: true },
        receivedAt: NOW - 14 * DAY, processedAt: NOW - 2 * DAY, arrival: { at: NOW - 14 * DAY, action: 'none' } });
    const reported = rec({ action: 'flag', state: 'inbox', userReported: { at: NOW - DAY }, ver: NEW, arrival: { at: NOW - DAY, action: 'none' } });
    const st = A.statistics([later, reported], [], cohorts, NOW, 30, { group: 'cohort', aiSuspicious: 0.65 });
    const byKey = Object.fromEntries(st.groups.map(g => [g.key, g.metrics]));
    assert.equal(byKey[kOld].caughtLater, 1, 'the email arrived while the older version ran');
    assert.equal(byKey[kOld].caughtLaterLists, 1);
    assert.equal(byKey[kOld].openedBeforeCaught, 1);
    assert.equal(byKey[kOld].hoursToCatch, 12 * 24);
    assert.equal(byKey[kOld].catchRate, 0);
    assert.equal(byKey[kOld].aiMissedLater, 1);
    assert.equal(byKey[kNew].userReported, 1);
});

test('the CSV has a row a metric and a column a group, and no addresses', () => {
    const st = A.statistics([rec({ falseAlarm: false })], [{ day: A.dayOf(NOW - DAY), [`vs__${kNew}`]: 10 }], cohorts, NOW, 30, { group: 'cohort' });
    const csv = A.statisticsCsv(st);
    const lines = csv.trim().split('\r\n');
    assert.equal(lines[0], 'section,metric,"checks level 102, phish-tiny 0.30.0"');
    assert.ok(lines.some(l => l === 'Volume,Emails checked,10'), csv);
    assert.ok(!/@/.test(csv));
});

test('the dashboard cache keeps what the statistics read', () => {
    const slim = slimmer()(rec({ arrival: { at: 1, action: 'none', ai: { probability: 0.2, model: 'm' }, ver: OLD }, shareInside: true }));
    assert.deepEqual(slim.ver, NEW);
    assert.equal(slim.arrival.action, 'none');
    assert.deepEqual(slim.arrival.ver, OLD);
    assert.equal(slim.shareInside, true);
});

test('each record is stamped with what judged it, and the checked counters are kept by version', async () => {
    const store = new MemoryStore();
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', MODE: 'monitor' }), store, gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {} }, checksLevel: () => 102 });
    const v = svc.versionStamp();
    assert.equal(v.checks, 102);
    assert.match(v.model, /^phish-tiny \d/);
    await svc.countVersion('2026-12-01', 'vs');
    await svc.countVersion('2026-12-01', 'vs');
    const [day] = await store.getStats('2026-12-01', '2026-12-01');
    assert.equal(day[`vs__${A.cohortKey(v)}`], 2);
    const reg = await store.getState('statCohorts');
    assert.equal(reg[A.cohortKey(v)].checks, 102);
    assert.deepEqual(reg[A.cohortKey(v)].app, [require('../package.json').version]);
});

test('review: how much was answered, by whom and how fast; accuracy as decided counts an unanswered email as decided', () => {
    const at = NOW - 2 * DAY;
    const records = [
        rec({ receivedAt: at, falseAlarm: false, markedBy: 'it.madeup@maple-schools.example', undo: { at: at + 4 * 3600000, falseAlarm: null } }),
        rec({ receivedAt: at, falseAlarm: true, markedBy: 'it.madeup@maple-schools.example', undo: { at: at + 2 * 3600000, falseAlarm: false } }),
        rec({ receivedAt: at, falseAlarm: true, state: 'released', releasedByUser: true, releasedAt: at + 3600000, markedBy: null }),
        rec({ receivedAt: at, falseAlarm: true, action: 'flag', trigger: null, autoAnswered: { at }, markedBy: 'it.madeup@maple-schools.example' }),
        rec({ receivedAt: at }), rec({ receivedAt: at, unclear: true }), rec({ receivedAt: at, trigger: 'ai' })
    ];
    const w = A.statistics(records, [], cohorts, NOW, 30, { group: 'cohort' }).groups[0].metrics;
    assert.equal(w.toReview, 7); assert.equal(w.unanswered, 3); assert.equal(w.reviewShare, 4 / 7);
    assert.equal(w.answeredAdmin, 2); assert.equal(w.answeredReader, 1); assert.equal(w.answeredAuto, 1);
    assert.equal(w.setAside, 1); assert.equal(w.answerChanged, 1);
    assert.equal(w.hoursToAnswer, 1.5, 'median of 0, 1, 2 and 4 hours');
    assert.equal(w.precision, 1 / 4, 'answered only: 1 right of 4 answered');
    assert.equal(w.precisionDecided, 4 / 7, 'as decided: all but the 3 false alarms');
    assert.equal(w.precisionAiDecided, 1);
    assert.equal(w.precisionSuspiciousDecided, 0);
    // The cache keeps what these read.
    const slim = slimmer()(records[1]);
    assert.equal(slim.undo.falseAlarm, false);
    assert.ok(slimmer()(records[3]).autoAnswered);
});
