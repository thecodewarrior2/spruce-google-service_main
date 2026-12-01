'use strict';
// 0.6.127: the reader sharing a file with themselves from a personal account (a Drive share under their own name) is judged
// as the reader emailing themselves (0.6.109): not counted, never moved on the checks alone, at most left for review. The
// reader's own name also in a shorter form (a middle name or second surname left out). Every name and address is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { decide } = require('../src/policy');
const { loadConfig } = require('../src/config');
const StaffNames = require('../src/staff-names');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `dana.madeup@${ORG}`, OTHER = 'lakeside-isd.example';
const GOOGLE = 'Authentication-Results: mx.google.com; dkim=pass header.i=@google.com; spf=pass; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=google.com';
const share = ({ name = 'Dana Madeup', account = 'dana.madeup.1985@gmail.com', via = 'Google Drive' } = {}) => readMessage(Buffer.from([
    `From: "${name} (via ${via})" <drive-shares-dm-noreply@google.com>`, `Reply-To: "${name}" <${account}>`, `To: ${USER}`,
    'Subject: Item shared with you: "Survey-Results.pdf"', 'Message-ID: <s1@google.com>', GOOGLE, 'Content-Type: text/html; charset=utf-8', '',
    `<p>${name} shared an item</p><p>${name} (<a href="mailto:${account}">${account}</a>) has shared the following item:</p><p><a href="https://drive.google.com/file/d/1abcDEFghi/view?usp=sharing_eil">Survey-Results.pdf</a></p><p>${name} is outside your organization.</p><p><a href="https://drive.google.com/file/d/1abcDEFghi/view?usp=sharing_eip">Open</a></p>`].join('\r\n')));
const people = [{ name: 'Dana Samplefield Madeup', email: USER }, { name: 'Misty Samplefield', email: `misty@${ORG}` }];
const staff = StaffNames.staffDirectory(people);
const colleagues = new Set(people.map(p => E.colleagueNameHash(p.name)).concat([E.colleagueNameHash('Dana Madeup')]));
const judge = async (opts, ctx = {}) => analyze(await share(opts), Object.assign({ mailbox: USER, orgDomains: [ORG], colleagues, staff, firstTime: true, selfNameHash: E.colleagueNameHash('Dana Samplefield Madeup') }, ctx));
const sign = (r, kind) => r.signals.find(s => s.kind === kind);
const enforce = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'enforce' });
const withAi = (r, p) => Object.assign({}, r, { ai: { probability: p } });

test('a Drive share under the reader\'s own name from a personal account: not counted, never moved, at most for review', async () => {
    for (const name of ['Dana Samplefield Madeup', 'Dana Madeup']) {   // the full name, and with the second surname left out
        const r = await judge({ name });
        assert.equal(sign(r, 'self-personal').weight, 0, JSON.stringify(r.signals));
        assert.match(sign(r, 'self-personal').text, /^Google Drive sent it for someone with the reader's own name, from a personal account \(dana\.madeup\.1985@gmail\.com\)/);
        assert.ok(!sign(r, 'relay-colleague-personal'));
        assert.equal(r.selfPersonal, true);
        const d = decide(withAi(r, 0.99), enforce, {});
        assert.equal(d.action, 'flag', 'the AI alone never moves it: left for review');
    }
});

test('a colleague\'s name on a personal account\'s share still counts 3; the reader\'s name at another organization or in Classroom still 5', async () => {
    assert.equal(sign(await judge({ name: 'Misty Samplefield', account: 'misty.samplefield.1975@gmail.com' }), 'relay-colleague-personal').weight, 3);
    const other = await judge({ account: `dana.madeup@${OTHER}` });
    assert.equal(sign(other, 'relay-colleague-outside').weight, 5);
    assert.ok(!other.selfPersonal);
    const classroom = await judge({ via: 'Google Classroom' });
    assert.ok(!classroom.selfPersonal, JSON.stringify(classroom.signals));
});

test('the reader emailing themselves under a shorter form of their name (no colleague sign): the same note', async () => {
    const raw = Buffer.from([`From: "Dana Madeup" <dana.madeup.1985@gmail.com>`, `To: ${USER}`, 'Subject: photos from the trip', 'Message-ID: <p1@mail.gmail.com>',
        'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=gmail.com', 'Content-Type: text/plain; charset=utf-8', '', 'The photos from the trip.'].join('\r\n'));
    const ctx = { mailbox: USER, orgDomains: [ORG], colleagues: new Set(people.map(p => E.colleagueNameHash(p.name))), staff, firstTime: true, selfNameHash: E.colleagueNameHash('Dana Samplefield Madeup') };
    const r = await analyze(await readMessage(raw), ctx);
    assert.equal(sign(r, 'self-personal').weight, 0, JSON.stringify(r.signals));
    const forged = await analyze(await readMessage(Buffer.from(raw.toString().replace('dmarc=pass', 'dmarc=fail'))), ctx);
    assert.ok(!forged.selfPersonal, 'Gmail\'s check failed: not the reader');
});
