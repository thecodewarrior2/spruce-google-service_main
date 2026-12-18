'use strict';
// 0.6.265: Health → Answered by day: answers counted on the day they were given, by kind and by who gave them.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const A = require('../src/dashboard/aggregate');

const DAY = 86400000, now = Date.UTC(2026, 11, 18, 15);
const admin = 'pat.madeup@maple-schools.example', mod = 'lee.samplefield@maple-schools.example';
const rec = (o) => Object.assign({ key: `k${Math.random()}`, processedAt: now - 20 * DAY, state: 'moved' }, o);

test('0.6.265: answers count on the day they were given, by kind and by who; automatic answers apart', () => {
    A.setTimeZone('UTC');
    const records = [
        rec({ markedBy: admin, falseAlarm: false, undo: { at: now - 1000 } }),
        rec({ markedBy: admin, falseAlarm: false, spam: true, undo: { at: now - 2000 } }),
        rec({ markedBy: mod, falseAlarm: true, undo: { at: now - 3000 } }),
        rec({ markedBy: mod, unclear: true, undo: { at: now - DAY } }),
        rec({ state: 'released', releasedBy: admin, releasedByUser: false, releasedAt: now - DAY }),
        rec({ state: 'released', releasedBy: 'the reader', releasedByUser: true, releasedAt: now - DAY }),
        rec({ markedBy: admin, falseAlarm: true, autoAnswered: { kind: 'remembered', at: now - 500 } }),
        rec({ markedBy: admin, falseAlarm: false, undo: { at: now - 40 * DAY } }),
        rec({ markedBy: null, falseAlarm: null }),
        rec({ markedBy: admin, falseAlarm: false, markedAt: now - 6 * DAY }) // a campaign's answer
    ];
    const st = A.answeredByDay(records, now, 7);
    assert.equal(st.days.length, 7);
    const today = st.days[0], yesterday = st.days[1];
    assert.equal(today.day, '2026-12-18');
    assert.deepEqual([today.total, today.phishing, today.spam, today.safe, today.unclear, today.auto], [3, 1, 1, 1, 0, 1]);
    assert.deepEqual([yesterday.total, yesterday.safe, yesterday.unclear], [2, 1, 1], 'moved back by an admin is safe; a reader\'s own move back isn\'t an answer');
    assert.equal(today.people[admin].total, 2);
    assert.equal(st.total, 6);
    assert.equal(st.days[6].phishing, 1, 'a campaign\'s answer counts on its day');
    assert.equal(st.activeDays, 3);
    assert.equal(st.perActiveDay, 2);
    const pat = st.people.find(p => p.by === admin);
    assert.deepEqual([pat.total, pat.phishing, pat.spam, pat.safe, pat.days], [4, 2, 1, 1, 3]);
    assert.equal(st.auto.total, 1);
    const csv = A.answeredCsv(st).split('\r\n');
    assert.equal(csv[0], 'day,who,total,phishing,spam,safe,not_sure');
    assert.ok(csv.includes(`2026-12-18,everyone,3,1,1,1,0`));
    assert.ok(csv.includes(`2026-12-18,${admin},2,1,1,0,0`));
});

test('0.6.265: the page is admins only and in the Accuracy menu', () => {
    const server = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const { moderatorMay } = require('../src/server');
    assert.ok(/'GET \/api\/answered'/.test(server));
    assert.equal(moderatorMay('GET /api/answered'), false);
    const app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    assert.ok(app.includes("['answered', 'Answered by day']"));
});

test('0.6.265: the dashboard\'s cache keeps where an email is (the Trash) and when a campaign\'s answer was given', () => {
    const { slimmer } = require('../src/dashboard/cache');
    const slim = slimmer();
    const s = (slim.slim || slim)({ key: 'k', user: 'pat.madeup@maple-schools.example', trashed: true, trashedBy: 'it.helpdesk@maple-schools.example', trashedAt: 5, trashWhy: 'spam', markedAt: 7 });
    assert.equal(s.trashed, true);
    assert.equal(s.trashedBy, 'it.helpdesk@maple-schools.example');
    assert.equal(s.trashWhy, 'spam');
    assert.equal(s.markedAt, 7);
});
