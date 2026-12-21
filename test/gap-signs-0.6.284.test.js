'use strict';
// (0.6.284) More signs for tricks the checks let through: scareware, a stranger using the organization's own name, links
// in a calendar invitation, a macro document asking to be enabled; and look-alikes of Microsoft's sign-in domains. Every
// sender, address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { zipSync, strToU8 } = require('fflate');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `lee.testwood@${ORG}`;
const NOW = Date.UTC(2026, 11, 21, 12);

function mail({ from = 'Pat Madeup <pat@supplier-madeup.example>', dmarc = 'pass', subject = 'Hello', body = '', att = null } = {}) {
    const dom = /@([^>]+)>?$/.exec(from)[1];
    const head = [`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <m284@mailhost-madeup.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=${dmarc === 'pass' ? 'pass' : 'fail'} smtp.mailfrom=${dom}; dmarc=${dmarc} (p=NONE) header.from=${dom}`,
        'MIME-Version: 1.0'];
    if (!att) return readMessage(Buffer.from([...head, 'Content-Type: text/html', '', body, ''].join('\r\n')), { ownDomains: [ORG] });
    const b = 'b-madeup';
    return readMessage(Buffer.from([...head, `Content-Type: multipart/mixed; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html', '', body,
        `--${b}`, `Content-Type: ${att.type}; name="${att.name}"`, `Content-Disposition: attachment; filename="${att.name}"`, 'Content-Transfer-Encoding: base64', '',
        Buffer.from(att.content).toString('base64'), `--${b}--`, ''].join('\r\n')), { ownDomains: [ORG] });
}
const run = async (o, ctx = {}) => analyze(await mail(o), Object.assign({ mailbox: USER, orgDomains: [ORG], intel: null, now: NOW }, ctx));
const sign = (r, kind) => (r.signals || []).find(x => x.kind === kind);

test('scareware: a virus warning with a link from a first-time or unconfirmed sender; 3 when it presses to renew or call', async () => {
    const scare = { from: 'Security Center <alerts@pc-protect-madeup.example>', subject: 'Warning: 5 viruses detected on your computer',
        body: '<p>Your computer is infected with 5 viruses. Your files and photos will be damaged. Renew your protection now.</p><p><a href="https://pc-protect-madeup.example/scan">Remove viruses now</a></p>' };
    assert.equal(sign(await run(scare, { firstTime: true }), 'scareware').weight, 3);
    assert.equal(sign(await run(Object.assign({}, scare, { dmarc: 'fail', body: scare.body.replace('Renew your protection now.', '') })), 'scareware').weight, 2);
    assert.equal(sign(await run(scare), 'scareware'), undefined, 'a confirmed sender that has written before (the district\'s own security vendor)');
    assert.equal(sign(await run(Object.assign({}, scare, { body: '<p>Your computer is infected with 5 viruses.</p>' }), { firstTime: true }), 'scareware'), undefined, 'no link');
    // A security newsletter talking about viruses isn't the warning itself.
    assert.equal(sign(await run({ subject: 'This month in security', body: '<p>Ransomware groups targeted schools this year. <a href="https://news-madeup.example/r">Read more</a></p>' }, { firstTime: true }), 'scareware'), undefined);
});

test('the organization\'s own name on a confirmed stranger\'s domain writing for the first time (a cloned notice): role-name-outside', async () => {
    const clone = { from: 'Maple Schools Payroll <payroll@payroll-portal-madeup.example>', subject: 'Your December pay statement is available',
        body: '<p>Your pay statement for December is now available in the employee portal.</p><p><a href="https://payroll-portal-madeup.example/statements">View statement</a></p>' };
    const s = sign(await run(clone, { firstTime: true }), 'role-name-outside');
    assert.equal(s.weight, 2);
    assert.match(s.text, /writing for the first time/);
    // The payroll company that has written before (a real provider sending in the district's name), and a department's
    // name alone on a confirmed company ("Accounts Payable"): nothing.
    assert.equal(sign(await run(clone), 'role-name-outside'), undefined);
    assert.equal(sign(await run(Object.assign({}, clone, { from: 'Accounts Payable <ap@supplier-madeup.example>' }), { firstTime: true }), 'role-name-outside'), undefined);
});

test('calendar-links: an invitation\'s sign-in link to another site, from a first-time or unconfirmed sender; a meeting link is fine', async () => {
    const ics = (desc, summary = 'Payroll review') => `BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:${summary}\r\nDESCRIPTION:${desc}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n`;
    const lure = { subject: 'Meeting: payroll review', body: '<p>Invitation attached.</p>', att: { name: 'invite.ics', type: 'text/calendar', content: ics('Sign in to confirm your payroll details: https://payroll-confirm-madeup.example/login') } };
    assert.equal(sign(await run(lure, { firstTime: true }), 'calendar-links').weight, 2);
    assert.equal(sign(await run(Object.assign({}, lure, { dmarc: 'fail' })), 'calendar-links').weight, 2);
    assert.equal(sign(await run(lure), 'calendar-links'), undefined, 'a confirmed sender that has written before');
    const meeting = Object.assign({}, lure, { att: { name: 'invite.ics', type: 'text/calendar', content: ics('Join to review the document: https://zoom.us/j/1234567890') } });
    assert.equal(sign(await run(meeting, { firstTime: true }), 'calendar-links'), undefined);
    // A webinar's meeting password and its host's help page aren't a sign-in lure.
    const webinar = Object.assign({}, lure, { att: { name: 'invite.ics', type: 'text/calendar', content: ics('Agenda: https://events-madeup.example/agenda\\nMeeting password: Ab12cdEf\\nUse the login site to view host information: https://help.webex.com/x and https://collaborationhelp.cisco.com/y', 'Webinar: planning the spring term') } });
    assert.equal(sign(await run(webinar, { firstTime: true }), 'calendar-links'), undefined);
    // Given to the AI in its format 6 (its found line).
    const r = await run(lure, { firstTime: true, keepAiFacts: true });
    assert.ok(r.aiFacts5.gapSigns.includes('calendar-links'));
    assert.match(E.modelInputText(r.aiFacts), /found: [^.]*links in a calendar invite/);
});

test('macro-lure: a macro document whose email says to enable editing, from a first-time or unconfirmed sender', async () => {
    const xlsm = Buffer.from(zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'xl/workbook.xml': strToU8('<workbook/>'), 'xl/vbaProject.bin': new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 1, 2, 3]) }));
    const att = { name: 'prices.xlsm', type: 'application/vnd.ms-excel.sheet.macroEnabled.12', content: xlsm };
    const lure = { subject: 'Updated price list', body: '<p>Updated prices attached. Enable editing and enable content to view.</p>', att };
    const r = await run(lure, { firstTime: true, keepAiFacts: true });
    assert.equal(sign(r, 'macro-lure').weight, 2);
    assert.ok(!(r.aiFacts5.gapSigns || []).includes('macro-lure'), 'not given to the AI: its format has no words for it');
    assert.equal(r.status, 'flagged');
    assert.equal(sign(await run(lure), 'macro-lure'), undefined, 'a confirmed sender that has written before');
    assert.equal(sign(await run(Object.assign({}, lure, { body: '<p>Updated prices attached.</p>' }), { firstTime: true }), 'macro-lure'), undefined, 'no request to enable');
});

test('look-alikes of Microsoft\'s sign-in and file domains; the real ones and ordinary names are not', () => {
    for (const h of ['login.rnicrosoftonline.com', 'login.micros0ftonline.com', 'microsoftonline-auth.com', 'sharepolnt.com', 'sharepoint-docs-login.com',
        'onedrlve.com', 'onedrive-verify.com', 'offlce365-login.com']) assert.ok(E.lookalikeOf(h), h);
    for (const h of ['login.microsoftonline.com', 'madeup.sharepoint.com', 'onedrive.live.com', 'microsoftonline.com', 'sharepoint.com', 'onedrive.com',
        'shareprint.com', 'officedepot.com', 'sharepointsupport.example', 'online-microsoft-training.example']) assert.equal(E.lookalikeOf(h), null, h);
});
