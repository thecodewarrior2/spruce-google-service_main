'use strict';
// 0.6.221: a staff account asking for a password or bank details with a link to an unknown outside site gets a sign of 1;
// Mark safe on an email signed with another staff member's name covers that name only; an outside email with a short note
// and an attached picture has the picture read. Every name, address and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze, shortNoteWithPicture } = require('../src/engine/analyze');
const S = require('../src/staff-names');
const ST = require('../src/standing');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const staffMail = ({ from = `Dana Samplefield <dsamplefield@${ORG}>`, body, dmarc = 'pass' }) => Buffer.from([`From: ${from}`, `To: ${USER}`, 'Subject: Quick favor',
    'Message-ID: <s221@maple-schools.example>', `Authentication-Results: mx.google.com; dkim=${dmarc}; spf=${dmarc}; dmarc=${dmarc} header.from=${from.replace(/.*@|>.*/g, '')}`,
    'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', body].join('\r\n'));
const ASK = 'Please update your direct deposit bank details and confirm your password here before Friday:';
const judge = async (raw, extra = {}) => analyze(await readMessage(raw), Object.assign({ mailbox: USER, orgDomains: [ORG] }, extra));

test('a staff account asking for a password or bank details with a link to an unknown outside site: 1', async () => {
    const r = await judge(staffMail({ body: `<p>${ASK} <a href="https://payroll-update-portal.example/login">Payroll</a></p>` }));
    const s = r.signals.find(x => x.kind === 'inside-request-outside-link');
    assert.ok(s, JSON.stringify(r.signals.map(x => [x.kind, x.weight])));
    assert.equal(s.weight, 1);
    assert.match(s.text, /new bank details and a password|a password and new bank details/);
    assert.match(s.text, /payroll-update-portal\.example/);
    assert.ok(r.score >= 2 && r.score < 3, `${r.score}: not suspicious on its own`);
    // Not: a link to your own site, to a company that mails you, with no request, or from outside.
    const own = await judge(staffMail({ body: `<p>${ASK} <a href="https://hr.${ORG}/payroll">Payroll</a></p>` }));
    assert.ok(!own.signals.some(x => x.kind === 'inside-request-outside-link'), 'your own site');
    const keys = new Set([ST.keyOf('payroll-update-portal.example')]);
    const known = await judge(staffMail({ body: `<p>${ASK} <a href="https://payroll-update-portal.example/login">Payroll</a></p>` }), { correspondents: keys });
    assert.ok(!known.signals.some(x => x.kind === 'inside-request-outside-link'), 'a company with standing here');
    const plain = await judge(staffMail({ body: '<p>Agenda for Friday: <a href="https://agenda-notes.example/f">notes</a></p>' }));
    assert.ok(!plain.signals.some(x => x.kind === 'inside-request-outside-link'), 'no request');
    const outside = await judge(staffMail({ from: 'Payroll <payroll@payroll-update-portal.example>', body: `<p>${ASK} <a href="https://payroll-update-portal.example/login">Payroll</a></p>` }));
    assert.ok(!outside.signals.some(x => x.kind === 'inside-request-outside-link'), 'outside mail has its own checks');
});

test('Mark safe covers the staff name it was given for; another name is checked again; Undo takes back that name only', async () => {
    const staff = S.staffDirectory([{ name: 'Dana Samplefield', email: `dsamplefield@${ORG}` }, { name: 'Riley Madeup', email: `rmadeup@${ORG}` }, { name: 'Jordan Testwood', email: `jtestwood@${ORG}` }]);
    const office = `front.office@${ORG}`;
    const sign = (name, allowed) => S.insideNameSigns({ name, address: `rmadeup@${ORG}` }, { inside: true, staff, allowed });
    const s = sign('Dana Samplefield', null)[0];
    assert.equal(s.kind, 'inside-name-mismatch');
    assert.match(s.nameHash, /^[0-9a-f]{16}$/, 'the name kept only as a one-way hash');
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER }), store: new MemoryStore(), log: { error() {}, warn() {} } });
    const by = `it.madeup@${ORG}`;
    const first = await svc.addStaffNameSender(`rmadeup@${ORG}`, by, s.nameHash);
    assert.deepEqual([first.created, first.name], [true, s.nameHash]);
    let allowed = await svc.staffNameSendersSet();
    assert.deepEqual(sign('Dana Samplefield', allowed), [], 'the name it was marked safe for');
    assert.equal(sign('Jordan Testwood', allowed)[0].kind, 'inside-name-mismatch', 'another name is checked again');
    const other = sign('Jordan Testwood', allowed)[0].nameHash;
    const second = await svc.addStaffNameSender(`rmadeup@${ORG}`, by, other);
    assert.equal(second.created, false);
    svc._staffSenders = null;
    assert.deepEqual((await svc.staffNameSenderList()).map(r => [r.company, r.names]), [[`rmadeup@${ORG}`, 2]]);
    await svc.removeStaffNameSender(`rmadeup@${ORG}`, by, { quiet: true, name: other });
    svc._staffSenders = null;
    allowed = await svc.staffNameSendersSet();
    assert.deepEqual(sign('Dana Samplefield', allowed), []);
    assert.equal(sign('Jordan Testwood', allowed).length, 1, 'the Undo took back only that name');
    // An allowance from before 0.6.221 (no names) covers every name, and is listed so.
    await svc.store.setState('staffNameSenders', { [office]: { by, at: 1 } });
    svc._staffSenders = null;
    allowed = await svc.staffNameSendersSet();
    assert.deepEqual(S.insideNameSigns({ name: 'Jordan Testwood', address: office }, { inside: true, staff: Object.assign({}, staff, { byEmail: new Map([...staff.byEmail, [office, 'x']]) }), allowed }), []);
    assert.equal((await svc.staffNameSenderList())[0].names, null);
    assert.equal(await svc.addStaffNameSender(office, by, s.nameHash), null, 'nothing to add: every name already');
});

test('an outside email with a short note and a picture attached has the picture read', () => {
    const pic = [{ name: 'bill.png', type: 'image/png', size: 1000, content: Buffer.alloc(0) }];
    assert.equal(shortNoteWithPicture({ visibleText: 'Please see the attached bill and call us today about it.', attachmentFiles: pic }), true);
    assert.equal(shortNoteWithPicture({ visibleText: 'x'.repeat(250), attachmentFiles: pic }), false, 'a longer email');
    assert.equal(shortNoteWithPicture({ visibleText: 'See attached.', attachmentFiles: [Object.assign({}, pic[0], { inline: true })] }), false, 'a picture in the email (its logo)');
    assert.equal(shortNoteWithPicture({ visibleText: 'See attached.', attachmentFiles: pic }, { inside: true }), false, 'mail from inside');
    assert.equal(shortNoteWithPicture({ visibleText: 'See attached.', attachmentFiles: [{ name: 'a.pdf', type: 'application/pdf' }] }), false, 'not a picture (files are read anyway)');
});
