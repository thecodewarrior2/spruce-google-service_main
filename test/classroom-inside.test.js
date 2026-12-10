'use strict';
// 0.6.124: a Google Classroom notification about one of your teachers or students is mail from inside in every way. A late
// submission showing a student's own account at a students-only domain counted as outside (the "allowed to run classes" list
// was asked of every notification, not only invitations); the AI still read the ones that did count (its sign-in links and a
// colleague's name on Google's address read like phishing, 100%), and one Spam answer could put classroom.google.com on Spam
// senders. Every name, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const N = require('../src/engine/notifications');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { decide, suspiciousWhy, strictWhy } = require('../src/policy');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const E = spruce.load();
const ORG = 'maple-schools.example', STUDENTS = 'maple-students.example';
const TEACHER = `jordan.placeholder@${ORG}`, STUDENT = `sky.studentson@${STUDENTS}`, ADMIN = `it.madeup@${ORG}`;
// Settings → Google Classroom: the staff domain may run classes, the students-only one may not.
const classroom = { allowedDomains: [ORG], ownAllowed: [ORG], teachers: new Set([TEACHER]), students: new Set([STUDENT]),
    teacherNames: new Set([E.colleagueNameHash('Jordan Placeholder')]), studentNames: new Set([E.colleagueNameHash('Sky Studentson')]) };
const rel = (o) => Object.assign({ classroom: true, invitation: false, name: 'Sky Studentson', address: null, inside: null }, o);

test('a student\'s own account at a students-only domain is a student of yours on a notification; only an invitation asks who may run classes', () => {
    assert.equal(N.classroomPersonInside(E, rel({ address: STUDENT, inside: true }), classroom), true, 'a late submission showing the student\'s account');
    assert.equal(N.classroomPersonInside(E, rel({ invitation: true, address: STUDENT, inside: true }), classroom), false, 'a class a student made: not inside');
    assert.equal(N.classroomPersonInside(E, rel({ invitation: true, address: TEACHER, inside: true }), classroom), true, 'a class your teacher made');
    assert.equal(N.classroomPersonInside(E, rel({ address: 'coach.pat@other-district.example', inside: false }), classroom), false, 'another organization\'s account');
    // A name counts only from the groups (a class run from a personal account posts under its owner's real name).
    assert.equal(N.classroomPersonInside(E, rel({ name: 'Riley Madeupson' }), classroom), false, 'a name not in the groups');
    assert.equal(N.classroomPersonInside(E, rel({ invitation: true }), classroom), false, 'an invitation showing only a name: never');
    // A personal account shown: never inside, whatever the name.
    assert.equal(N.classroomPersonInside(E, rel({ address: 'someone@gmail.com', inside: false }), classroom), false);
    // Classroom not set up: as before, nothing counts.
    assert.equal(N.classroomPersonInside(E, rel({}), {}), false);
    assert.equal(N.classroomPersonInside(E, rel({ address: STUDENT, inside: true }), {}), false);
});

// A late submission as Classroom sends it: the student's name only, and its links through Google's account chooser.
let n = 0;
const lateSubmission = (name = 'Sky Studentson') => Buffer.from([`From: "${name} (Classroom)" <no-reply@classroom.google.com>`, `To: ${TEACHER}`,
    'Subject: Submitted late: "Lab 4: Plant and Animal Cells"', `Message-ID: <late${++n}@classroom.google.com>`,
    'X-Notifications: SUBMISSION_LATE:1:2-3', 'Authentication-Results: mx.google.com; dkim=pass header.d=classroom.google.com; spf=pass; dmarc=pass header.from=classroom.google.com',
    'Content-Type: text/html', '', ['Notification settings', 'Second Period Science', 'Lab 4: Plant and Animal Cells', 'View their work']
        .map(t => `<p><a href="https://accounts.google.com/AccountChooser?continue=https://classroom.google.com/c/MTIz">${t}</a></p>`).join('')
    + `<p>Submitted late: ${name}, 3 days late.</p><p>Google LLC. This email was sent to you because you indicated that you'd like to receive email notifications from Google Classroom.</p>`].join('\r\n'));

test('a Classroom notification about one of your people: inside for the policy; (0.6.218) the AI reads one that names the person only by name', async (t) => {
    const ctx = { mailbox: TEACHER, orgDomains: [ORG, STUDENTS], classroom, keepAiFacts: true };
    const r = await analyze(await readMessage(lateSubmission()), ctx);
    assert.equal(r.classroomInside, true);
    assert.equal(r.aiFacts.org, 'inside');
    // (0.6.218) Classroom names the student only (a name the account chooses): still inside for the policy, but the AI reads
    // it, told "your organization", so a lure under a student's name is left for review. A genuine one scores near nothing.
    assert.equal(r.insideClaimed, true);
    assert.equal(typeof r.ai.probability, 'number', JSON.stringify(r.ai));
    assert.ok(r.ai.probability < 0.05, JSON.stringify(r.ai));
    // "AI reads staff email" on: it reads this too, told "your organization".
    const on = await analyze(await readMessage(lateSubmission()), Object.assign({ aiInside: true }, ctx));
    assert.equal(typeof on.ai.probability, 'number', JSON.stringify(on.ai));
    // A name that isn't one of yours: read as before.
    const other = await analyze(await readMessage(lateSubmission('Coach Notreal')), ctx);
    assert.equal(other.classroomInside, undefined);
    assert.equal(typeof other.ai.probability, 'number');
});

const invitation = (from, text) => Buffer.from([`From: "${from} (Classroom)" <no-reply@classroom.google.com>`, `To: ${TEACHER}`,
    'Subject: Class invitation: "Extra credit review"', `Message-ID: <inv${++n}@classroom.google.com>`, 'X-Notifications: COURSE_INVITATION:1:2-3',
    'Authentication-Results: mx.google.com; dkim=pass header.d=classroom.google.com; spf=pass; dmarc=pass header.from=classroom.google.com',
    'Content-Type: text/html', '', `<p>${text}</p><p><a href="https://accounts.google.com/AccountChooser?continue=https://classroom.google.com/c/NDU2">Join</a></p>`].join('\r\n'));

test('a class run from a personal Gmail (a student\'s, or a stranger\'s inviting staff) is flagged, never inside, and the AI reads it', async () => {
    const ctx = { mailbox: TEACHER, orgDomains: [ORG, STUDENTS], classroom, keepAiFacts: true };
    for (const [who, address] of [['Sky Studentson', 'someone@gmail.com'], ['Prize Desk', 'jr.lab.help@gmail.com']]) {
        const r = await analyze(await readMessage(invitation(who, `${who} (${address}) invited you to the class Extra credit review.`)), ctx);
        assert.deepEqual(r.signals.filter(s => s.kind === 'classroom-personal').map(s => s.weight), [5], `${who}: ${JSON.stringify(r.signals.map(s => [s.kind, s.weight]))}`);
        assert.equal(r.status, 'flagged');
        assert.equal(r.classroomInside, undefined);
        assert.equal(typeof r.ai.probability, 'number', 'the AI reads it');
    }
    // Its posts showing only the student's real name, from a student in your groups: inside (0.6.121); a stranger's name: not.
    assert.equal((await analyze(await readMessage(lateSubmission('Sky Studentson')), ctx)).classroomInside, true);
    assert.equal((await analyze(await readMessage(lateSubmission('Prize Desk')), ctx)).classroomInside, undefined);
});

test('the policy: nothing but the rules moves a Classroom notification about one of your people', () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', MOVE_ON_RULES: 'on', STRICT_SPAM: 'forged-headers' });
    const base = { status: 'clean', score: 0, signals: [], classroomInside: true, verified: true };
    assert.equal(decide(Object.assign({}, base, { ai: { probability: 0.99 } }), cfg).action, 'flag', 'the AI alone: suspicious at most');
    assert.match(suspiciousWhy(Object.assign({}, base, { ai: { probability: 0.99 } }), cfg), /Google Classroom notification about one of your teachers or students .*doesn't move it/);
    const forged = { strictSigns: { forgedHeaders: ['duplicate-headers'], spamHeaders: [] } };
    assert.match(String(strictWhy(Object.assign({ status: 'clean' }, forged), cfg)), /forged headers/, 'from outside, Skip review moves it');
    assert.equal(strictWhy(Object.assign({}, base, forged), cfg), null, 'Skip review never moves a Classroom notification about one of yours');
    assert.notEqual(decide(Object.assign({}, base, { spam: { why: 'padded with hidden filler' }, ai: { probability: 0.1 } }), cfg).action, 'move', 'nor the spam signs');
    assert.equal(decide(Object.assign({}, base, { status: 'flagged', score: 6, ai: { probability: 0.1 } }), cfg).action, 'move', 'the rules still do');
});

function make() {
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: `${ORG},${STUDENTS}`, PILOT_USERS: TEACHER, MODE: 'monitor' }), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {} } });
    return svc;
}
async function waiting(svc, address, extra = {}) {
    const key = `${TEACHER}|w${++n}`;
    await svc.store.saveRecord(Object.assign({ key, user: TEACHER, messageId: `w${n}`, threadId: `t${n}`, processedAt: Date.now(), receivedAt: Date.now(), state: 'inbox', action: 'flag', status: 'clean', score: 0,
        sender: { name: 'Sky Studentson (Classroom)', address, domain: address.split('@')[1] }, subject: 'Submitted Late', auth: { dmarc: 'pass' }, signals: [], links: [], campaign: `c${n}` }, extra));
    return key;
}

test('Spam senders never holds a platform\'s notification domain: refused, not offered on a Spam answer, and an old entry is never used', async () => {
    const svc = make();
    for (const s of ['no-reply@classroom.google.com', 'classroom.google.com', 'dse@docusign.net']) {
        const r = await svc.addSpamSender(s, ADMIN);
        assert.match(String(r.error), /sends everyone's notifications/, s);
    }
    assert.ok((await svc.addSpamSender('deals@news.madeup-store.example', ADMIN)).ok, 'anyone else: as before');
    // A Spam answer on a Classroom notification adds nothing, says why, and doesn't answer the other Classroom emails waiting.
    const one = await waiting(svc, 'no-reply@classroom.google.com', { platformNote: true });
    const two = await waiting(svc, 'no-reply@classroom.google.com', { platformNote: true });
    const m = await svc.mark(one, false, ADMIN, { spam: true, addSender: true });
    assert.deepEqual([m.spamSenderAdded, m.spamSenderNotAdded], [null, 'platform']);
    assert.deepEqual(await svc.answerSameSender([one], ADMIN), { done: 0, moved: 0, keys: [] });
    assert.equal((await svc.store.getRecord(two)).spam, undefined, 'the other notification still waits for its own answer');
    // On the list from before 0.6.124: shown as not used, and never used.
    await svc.store.setState('spamSenders', { 'classroom.google.com': { by: ADMIN, at: 1, from: 'review', count: 0 } });
    svc._spamSenders = null;
    assert.equal((await svc.spamSenderList())[0].platform, true);
    const facts = await readMessage(lateSubmission());
    assert.equal(await svc.spamSenderFor(TEACHER, facts, { verified: true, platformNote: true }, false), null);
});
