'use strict';
// (0.6.227) The QR code sign counts only when where its link leads can't be determined safe; a Google Form asking for a
// password or personal numbers counts 3. All addresses and forms here are made up.
const test = require('node:test');
const assert = require('node:assert');
const QR = require('qrcode');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { formAddress, formAsks, createLandingReader } = require('../src/intel/landing');
// (a picture from outside is read for words too: the OCR worker is stopped after these tests, or it holds the process 5 minutes)
test.after(() => require('../src/engine/ocr').stop());

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const FORM = 'https://docs.google.com/forms/d/e/1FAIpQLSf_madeupformid0123456789abcdef/viewform';
const formPage = (questions) => `<html><head><title>Form</title></head><body><div>loading</div><script>var FB_PUBLIC_LOAD_DATA_ = [null,["Staff account check",[${questions.map((q, i) => `[${i},${JSON.stringify(q)},null,0]`).join(',')}]]];</script></body></html>`;

async function email(qrText, { from = 'Office Notices <notices@notices-madeup.example>', dmarc = 'pass' } = {}) {
    const png = (await QR.toBuffer(qrText, { width: 260, margin: 2 })).toString('base64');
    const raw = [`From: ${from}`, `To: ${USER}`, 'Subject: Please scan', 'Message-ID: <q1@notices-madeup.example>',
        `Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=${dmarc} header.from=notices-madeup.example`, 'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain', '', 'Scan the code to continue.',
        '--b1', 'Content-Type: image/png; name="scan.png"', 'Content-Disposition: attachment; filename="scan.png"', 'Content-Transfer-Encoding: base64', '',
        ...png.match(/.{1,76}/g), '--b1--', ''].join('\r\n');
    return readMessage(Buffer.from(raw));
}
// Lookups: every site clean at Cloudflare; a domain's age from `ages` (days), else unknown.
const intelOf = (ages = {}, unsafe = []) => ({
    threats: { enabled: { safeBrowsing: false }, checkHosts: async (hosts) => new Map(hosts.map(h => [h, unsafe.includes(h) ? { verdict: 'unsafe', reason: 'blocked by Cloudflare Security DNS' } : { verdict: 'clean' }])), checkUrls: async () => new Map() },
    rdap: { ageDays: async (d) => (d in ages ? ages[d] : null) }
});
const qrSign = (r) => r.signals.find(s => s.kind === 'qr-code');
const run = async (qrText, o = {}) => analyze(await email(qrText, o), Object.assign({ mailbox: USER, orgDomains: [ORG] }, o.ctx || {}, { intel: o.intel || intelOf(o.ages || {}, o.unsafe || []) }));

test('a QR code whose link leads somewhere known to be safe adds nothing; unknown, it adds 1', async () => {
    const old = await run('https://events.oldsite-madeup.example/fair', { ages: { 'oldsite-madeup.example': 3000 } });
    assert.equal(qrSign(old).weight, 0);
    assert.match(qrSign(old).text, /events\.oldsite-madeup\.example \(clean at Cloudflare, registered 8 years ago\): known to be safe, not counted/);
    const fresh = await run('https://login.newsite-madeup.example/a', { ages: { 'newsite-madeup.example': 5 } });
    assert.equal(qrSign(fresh).weight, 1);
    assert.match(qrSign(fresh).text, /leads to login\.newsite-madeup\.example, not known to be safe/);
    const noAge = await run('https://unknown-age-madeup.example/a');
    assert.equal(qrSign(noAge).weight, 1, 'an age the registry didn\'t give: not known');
    const own = await run(`https://www.${ORG}/calendar`);
    assert.equal(qrSign(own).weight, 0, 'your own domain');
    const allowed = await run('https://portal.lunchpay-madeup.example/', { ctx: { allowLinkDomains: ['lunchpay-madeup.example'] } });
    assert.equal(qrSign(allowed).weight, 0, 'an allowed link domain');
    const big = await run('https://www.youtube.com/watch?v=madeup0001');
    assert.equal(qrSign(big).weight, 0, 'a well-known site\'s own page');
    const short = await run('https://bit.ly/madeup0001');
    assert.equal(qrSign(short).weight, 1, 'a short link not followed');
    assert.match(qrSign(short).text, /a short link that wasn't followed/);
    const text = await run('WIFI:S:madeup-guest;T:WPA;P:madeup-not-a-secret;;');
    assert.equal(qrSign(text).weight, 0, 'no web link in it');
});

test('a QR code whose link is dangerous adds 1, beside the dangerous link itself', async () => {
    const r = await run('https://pay.blocked-madeup.example/inv', { ages: { 'blocked-madeup.example': 3000 }, unsafe: ['pay.blocked-madeup.example'] });
    assert.equal(qrSign(r).weight, 1);
    assert.match(qrSign(r).text, /whose link \(to pay\.blocked-madeup\.example\) is dangerous/);
    assert.ok(r.links.some(l => l.severity === 'danger'));
});

test('a Google Form: unread, not known (1); read, asking for a password or numbers a thief uses, 3; asking for none, 0', async () => {
    const unread = qrSign(await run(FORM));
    assert.equal(unread.weight, 1, 'Landing page off: the form isn\'t read, so it isn\'t known');
    // (0.6.231) Named as a Google Form (it said "docs.google.com (a page anyone can make there)", read as a Google Doc), with why.
    assert.match(unread.text, /leads to a Google Form \(docs\.google\.com\): not read, as Settings → Policy → Landing page is off/);
    const failed = qrSign(await run(FORM, { ctx: { follow: { landing: { PER_EMAIL: 3, read: async () => null, readForm: async () => null } } } }));
    assert.match(failed.text, /a Google Form \(docs\.google\.com\): the service couldn't read it/);
    const forms = { [FORM]: ['Your school email', 'Your username', 'Your password'] };
    const landing = { PER_EMAIL: 3, read: async () => null, readForm: async (u) => { const q = forms[formAddress(u)]; return q ? { asks: formAsks(formPage(q)) } : null; } };
    const asks = await run(FORM, { ctx: { follow: { landing } } });
    assert.equal(qrSign(asks).weight, 1, '(0.6.229) the QR code hiding it: 1');
    assert.match(qrSign(asks).text, /leads to a Google Form \(docs\.google\.com\) that asks for a password, a user name and sign-in/);
    const form = asks.signals.find(s => s.kind === 'google-form-asks');
    assert.equal(form.weight, 3, 'the form itself: 3');
    assert.match(form.text, /It leads \(through a QR code in scan\.png\) to a Google Form that asks for a password, a user name and sign-in/);
    forms[FORM] = ['Your name', 'Which day can you help at the book fair?'];
    const fine = await run(FORM, { ctx: { follow: { landing } } });
    assert.equal(qrSign(fine).weight, 0);
    assert.match(qrSign(fine).text, /a Google Form asking for no password or personal numbers/);
});

test('what a form asks for: sign-in details and numbers a thief uses, not a name or a date', () => {
    assert.deepEqual(formAsks(formPage(['Full name', 'Email address', 'Date of birth', 'T-shirt size'])), []);
    assert.deepEqual(formAsks(formPage(['Enter the 6-digit verification code we sent'])), ['a sign-in code']);
    assert.deepEqual(formAsks(formPage(['Social Security Number', 'Routing number'])), ['a Social Security number', 'a bank account or card number']);
    assert.deepEqual(formAsks('<html><body><div role="heading">Network password</div></body></html>'), ['a password'], 'without the data block: the page\'s text');
    assert.equal(formAddress('https://docs.google.com/forms/d/e/1FAIpQLSf_madeupformid0123456789abcdef/viewform?usp=pp_url&entry.1=x'), FORM, 'no query: no prefilled answers');
    assert.equal(formAddress('https://forms.gle/MadeUp12345'), 'https://forms.gle/MadeUp12345');
    assert.equal(formAddress('https://forms.gle/MadeUp12345', true), null);
    assert.equal(formAddress('http://docs.google.com/forms/d/e/1FAIpQLSf_madeupformid0123456789abcdef/viewform'), null, 'https only');
    assert.equal(formAddress('https://docs.google.com/document/d/madeup/edit'), null);
});

test('the form reader: one redirect, only to a form; read once, kept a day as what it asks for only', async () => {
    const asked = [];
    const pages = {
        'https://forms.gle/MadeUp12345': { status: 302, redirectTo: `${FORM}?usp=send_form` },
        'https://forms.gle/Elsewhere99': { status: 302, redirectTo: 'https://login.elsewhere-madeup.example/form' },
        [FORM]: { status: 200, html: formPage(['Username', 'Password']) }
    };
    const store = { data: new Map(), async getCached(ns, k) { return this.data.get(`${ns}|${k}`) || null; }, async setCached(ns, k, v) { this.data.set(`${ns}|${k}`, v); } };
    const L = createLandingReader({ engine: {}, follower: null, store, log: { warn() {} }, get: async (u) => { asked.push(u); return pages[u] || { status: 404 }; } });
    assert.deepEqual(await L.readForm('https://forms.gle/MadeUp12345'), { asks: ['a password', 'a user name and sign-in'] });
    assert.deepEqual(asked, ['https://forms.gle/MadeUp12345', FORM], 'the form at its own address, with no query');
    assert.deepEqual(await L.readForm('https://forms.gle/MadeUp12345'), { asks: ['a password', 'a user name and sign-in'] });
    assert.equal(asked.length, 2, 'read once');
    assert.ok(![...store.data.values()].some(v => JSON.stringify(v).includes('Username')), 'no words of the form kept');
    assert.equal(await L.readForm('https://forms.gle/Elsewhere99'), null, 'a redirect to anything but a form: not followed');
    assert.ok(!asked.some(u => u.includes('elsewhere-madeup')));
    assert.equal(await L.readForm('https://login.elsewhere-madeup.example/form'), null, 'not a Google Form: never read');
});

// (0.6.228) A QR code's text and the web addresses written in an email.
const { webAddressesIn } = require('../src/engine/mentions');
const plain = (body, subject = 'Account notice') => readMessage(Buffer.from([
    'From: Office Notices <notices@notices-madeup.example>', `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <m1@notices-madeup.example>',
    'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=notices-madeup.example', 'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8', '', `<p>${body}</p>`].join('\r\n')));
const listed = (hosts) => Object.assign(intelOf({}, hosts), {});

test('the web addresses written in text: real endings only, not files, email addresses or abbreviations', () => {
    const t = 'Go to secure-check.example now, or www.pay-portal.xyz/login, or https://evil.example/a. Write to help@desk-madeup.example. ' +
        'See invoice.pdf and setup.exe, e.g. at 9 a.m. in the U.S., Dr.No, node.js 1.2.3. Also pay-here.example.';
    assert.deepEqual(webAddressesIn(t).map(m => m.href), ['https://secure-check.example/', 'https://www.pay-portal.xyz/login', 'https://evil.example/a', 'https://pay-here.example/']);
    assert.deepEqual(webAddressesIn('Visit secure-check.example', { skipHosts: new Set(['secure-check.example']) }), [], 'a site already linked');
});

test('a web address written in an email (not a link) is checked like a link: on a list or blocked, it is dangerous', async () => {
    const r = await analyze(await plain('Your mailbox is full. Type unlock-mailbox.example in your browser to keep your mail.'),
        { mailbox: USER, orgDomains: [ORG], intel: listed(['unlock-mailbox.example']) });
    const d = r.signals.find(s => s.kind === 'dangerous-links');
    assert.ok(d && d.weight === 5, JSON.stringify(r.signals.map(s => [s.kind, s.weight])));
    assert.match(d.text, /unlock-mailbox\.example \(a web address written in the email, not a link\)/);
    assert.ok(r.links.some(l => l.url === 'https://unlock-mailbox.example/' && l.from === 'a web address written in the email'));
    const clean = await analyze(await plain('Our new site is www.oldsite-madeup.example, see you there.'), { mailbox: USER, orgDomains: [ORG], intel: intelOf({ 'oldsite-madeup.example': 3000 }) });
    assert.ok(!clean.signals.some(s => s.kind === 'dangerous-links'), 'clean: nothing');
    const subject = await analyze(await plain('Details inside.', 'Act now at unlock-mailbox.example'), { mailbox: USER, orgDomains: [ORG], intel: listed(['unlock-mailbox.example']) });
    assert.ok(subject.links.some(l => l.from === 'a web address in the subject'));
});

test('a QR code: an address without https:// is a link; a number, an email or words are read with the email', async () => {
    const bare = await run('www.newsite-madeup.example/pay', { ages: { 'newsite-madeup.example': 5 } });
    assert.equal(qrSign(bare).weight, 1);
    assert.match(qrSign(bare).text, /www\.newsite-madeup\.example, not known to be safe/);
    const listedBare = await run('pay-now.example/inv', { unsafe: ['pay-now.example'] });
    assert.equal(qrSign(listedBare).weight, 1);
    assert.ok(listedBare.signals.some(s => s.kind === 'dangerous-links' && s.weight === 5));
    const phone = await run('tel:+1-555-0100');
    assert.equal(qrSign(phone).weight, 0);
    assert.match(qrSign(phone).text, /no web link in it: not counted \(a number, an address or words in it are read with the email\)/);
    const words = await run('Your account is locked. Verify at unlock-mailbox.example within 24 hours.', { unsafe: ['unlock-mailbox.example'] });
    assert.ok(words.links.some(l => l.url === 'https://unlock-mailbox.example/' && /QR code/.test(l.from)), 'a web address in a QR code\'s words');
    assert.equal(qrSign(words).weight, 1);
});

test('(0.6.229) a Google Form from any link or written address: read with Landing page on; asking for a password, 3', async () => {
    const qs = { [FORM]: ['Staff email', 'Network password'] };
    const reads = [];
    const landing = { PER_EMAIL: 3, read: async () => null, readForm: async (u) => { reads.push(u); const q = qs[formAddress(u)]; return q ? { asks: formAsks(formPage(q)) } : null; } };
    const ctx = (o = {}) => Object.assign({ mailbox: USER, orgDomains: [ORG], intel: intelOf(), follow: { landing } }, o);
    const linked = await analyze(await plain(`Your mailbox is full. <a href="${FORM}?usp=sf_link">Keep my mail</a>`), ctx());
    const s = linked.signals.find(x => x.kind === 'google-form-asks');
    assert.equal(s && s.weight, 3, JSON.stringify(linked.signals.map(x => [x.kind, x.weight])));
    assert.match(s.text, /It leads \(through the link "Keep my mail"\) to a Google Form that asks for a password/);
    const written = await analyze(await plain(`Copy this into your browser: ${FORM}`), ctx());
    assert.match(written.signals.find(x => x.kind === 'google-form-asks').text, /through a web address written in the email/);
    qs[FORM] = ['Your name', 'Which day can you help?'];
    const fine = await analyze(await plain(`<a href="${FORM}">Sign up to help</a>`), ctx());
    assert.ok(!fine.signals.some(x => x.kind === 'google-form-asks'), 'a form asking for nothing of the kind: no sign');
    const off = await analyze(await plain(`<a href="${FORM}">Keep my mail</a>`), ctx({ follow: null }));
    assert.ok(!off.signals.some(x => x.kind === 'google-form-asks'), 'Landing page off: the form isn\'t read');
    const n = reads.length;
    await analyze(await readMessage(Buffer.from(['From: Office <office@maple-schools.example>', `To: ${USER}`, 'Subject: Form',
        'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=maple-schools.example', 'Content-Type: text/html', '', `<a href="${FORM}">Form</a>`].join('\r\n'))), ctx());
    assert.equal(reads.length, n, 'mail from inside: never read');
});

test('(0.6.231) the service hands the Google Form reader to the checks when Landing page is on (it was left out: forms were never read)', async () => {
    const { loadConfig } = require('../src/config');
    const { Service } = require('../src/pipeline');
    const { MemoryStore } = require('../src/store/memory');
    const read = [];
    const intel = { follower: { PER_EMAIL: 5, eligible: () => null, follow: async () => null }, landing: { PER_EMAIL: 3, read: async () => null, readForm: async (u) => { read.push(u); return { asks: [] }; } } };
    const svcOf = (env) => new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, FOLLOW_LINKS: 'short' }, env)), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} }, intel });
    assert.equal(svcOf({}).linkFollower().landing, undefined, 'Landing page off: nothing read');
    const f = svcOf({ LANDING_PAGE: 'on' }).linkFollower();
    assert.equal(typeof f.landing.readForm, 'function');
    assert.deepEqual(await f.landing.readForm(FORM), { asks: [] });
    assert.deepEqual(read, [FORM]);
});
