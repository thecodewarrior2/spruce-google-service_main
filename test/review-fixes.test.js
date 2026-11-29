'use strict';
// 0.6.106: what a code review of the security fixes (0.6.101 to 0.6.105) found. Every address, domain, name and email here
// is made up.
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const E = require('../src/engine/spruce').load();
const { readHtml, boundHtml } = require('../src/engine/html');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { detectLanguage } = require('../src/engine/language');
const { workerGrowthMb, readAttachments } = require('../src/engine/attachments');
const { createCompanyIndex, stillProven } = require('../src/intel/companies');
const sims = require('../src/simulations');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const MAILBOX = `rowan.testwood@${ORG}`;

test('a link in quote markup counts as the email\'s own unless Gmail\'s thread holds an earlier message', async () => {
    const raw = ['From: notices@acct-check.example', `To: ${MAILBOX}`, 'Subject: Re: your account', 'Message-ID: <q2@acct-check.example>',
        'In-Reply-To: <earlier@acct-check.example>', 'Content-Type: text/html', '',
        '<p>See below.</p><blockquote>Please confirm: <a href="https://acct-check.example/x">https://www.paypal.com/signin</a></blockquote>'].join('\r\n');
    const facts = await readMessage(Buffer.from(raw));
    assert.equal(facts.links[0].quoted, true, 'the reader still sets it apart');
    const kinds = async (threadSize) => (await analyze(facts, { mailbox: MAILBOX, orgDomains: [ORG], threadSize })).signals.map(s => s.kind);
    assert.ok((await kinds(1)).includes('dangerous-links'), 'a made-up reply: the mailbox has only this email');
    assert.ok((await kinds(null)).includes('dangerous-links'), 'the thread unknown');
    assert.ok(!(await kinds(3)).includes('dangerous-links'), 'a real conversation: the quoted link is the earlier message\'s');
});

test('a campaign dismissal keeps every link\'s domain, and covers a copy only when all of its links go to them', async () => {
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: MAILBOX }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    const cs = { decision: 'released', linkDomains: ['bulletin-site.example'] };
    // The copy's flagged links (result.links) are fine; its unflagged link goes somewhere new.
    const copy = { links: [], linkDomains: ['bulletin-site.example', 'fresh-login.example'] };
    assert.equal(svc.releasedCovers(cs, copy, true), false);
    assert.equal(svc.releasedCovers(cs, { links: [], linkDomains: ['bulletin-site.example'] }, true), true);
    // The analysis gives every link's domain, flagged or not.
    const raw = ['From: news@bulletin-site.example', `To: ${MAILBOX}`, 'Subject: Weekly bulletin', 'Message-ID: <c1@bulletin-site.example>', 'Content-Type: text/html', '',
        '<p>This week: <a href="https://www.bulletin-site.example/w/1">read</a> and <a href="https://cdn.other-host.example/p">photos</a></p>'].join('\r\n');
    const r = await analyze(await readMessage(Buffer.from(raw)), { mailbox: MAILBOX, orgDomains: [ORG] });
    assert.deepEqual(r.linkDomains.sort(), ['bulletin-site.example', 'other-host.example']);
    // Dismissing takes the records' linkDomains (a record before 0.6.106: its flagged links).
    const key = 'k-campaign-106';
    await svc.store.saveRecord({ key: `${MAILBOX}|m1`, user: MAILBOX, messageId: 'm1', campaign: key, campaignLabel: 'Weekly bulletin', links: [], linkDomains: ['bulletin-site.example', 'other-host.example'], receivedAt: Date.now(), processedAt: Date.now() });
    svc.mark = async () => ({ released: true });
    await svc.releaseCampaign(key, `it@${ORG}`);
    assert.deepEqual((await svc.store.getCampaign(key)).linkDomains.sort(), ['bulletin-site.example', 'other-host.example']);
});

test('links found in attachments have room of their own past the email\'s 300 links', async () => {
    const page = Buffer.from('<html><body><a href="https://attached-page.example/login">Sign in</a></body></html>').toString('base64');
    const body = Array.from({ length: 300 }, (_, i) => `<a href="https://news-host.example/a${i}">item ${i}</a>`).join(' ');
    const raw = ['From: news@news-host.example', `To: ${MAILBOX}`, 'Subject: Many links', 'Message-ID: <l1@news-host.example>', 'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/html; charset=utf-8', '', body,
        '--b1', 'Content-Type: text/html; name="Notice.html"', 'Content-Disposition: attachment; filename="Notice.html"', 'Content-Transfer-Encoding: base64', '', page, '--b1--'].join('\r\n');
    const r = await analyze(await readMessage(Buffer.from(raw)), { mailbox: MAILBOX, orgDomains: [ORG] });
    assert.ok(r.linkDomains.includes('attached-page.example'));
    assert.ok(r.linkCount > 300);
});

test('company domains taught by name servers alone are dropped; the ownership answers are asked again', async () => {
    assert.equal(stillProven({ name: 'PayPal', state: 'owned', how: 'its name servers are PayPal\'s (x.paypal.com)' }), false);
    assert.equal(stillProven({ name: 'PayPal', state: 'owned' }), false, 'what proved it unknown');
    assert.equal(stillProven({ name: 'PayPal', state: 'owned', how: 'registered to PayPal, Inc. through MarkMonitor Inc.' }), true);
    assert.equal(stillProven({ name: 'PayPal', state: 'likely', how: 'one of its name servers is PayPal\'s; registered through MarkMonitor Inc., a corporate registrar', v: 2 }), true, 'learned since 0.6.106');
    const store = new MemoryStore();
    const t = Date.now();
    await store.setState('provenDomains', {
        'paypal-billing-madeup.example': { name: 'PayPal', state: 'owned', at: t, how: 'its name servers are PayPal\'s (x.paypal.com)' },
        'paypal-docs-madeup.example': { name: 'PayPal', state: 'owned', at: t, how: 'registered to PayPal, Inc. through MarkMonitor Inc.' } });
    const idx = createCompanyIndex({ store, engine: E, now: () => t, log: { error() {} } });
    await idx.load();
    assert.equal(E.brandOfDomain('paypal-billing-madeup.example'), null);
    assert.equal(E.brandOfDomain('paypal-docs-madeup.example'), 'PayPal');
    idx.learn('paypal-pay-madeup.example', 'PayPal', 'owned', 'registered to PayPal, Inc. through MarkMonitor Inc.');
    await idx.write();
    assert.equal((await store.getState('provenDomains'))['paypal-pay-madeup.example'].v, 2);
    E.learnCompanyDomains([], true);
});

test('the HTML limiter: tags closed without a closing tag, and hiding or skipped tags past the limit', () => {
    assert.equal(boundHtml(`<div>${'<p>a paragraph '.repeat(1000)}</div>`).deep, false, 'paragraphs without </p> are not nesting');
    assert.equal(boundHtml(`<table>${'<tr><td>cell'.repeat(1000)}</table>`).deep, false);
    // A hidden block holding a table without its closing tags: the link after the block is visible.
    const r = readHtml(`<div style="display:none">filler <table><tr>${'<td>x'.repeat(600)}</table></div><a href="https://phish.example/login">Sign in</a>`);
    assert.equal(r.links[0].hidden, false);
    // Past the limit, a hidden element stays hidden and a style sheet stays out of the text.
    const deepHidden = readHtml(`${'<div>'.repeat(450)}<div style="display:none">hidden filler words</div>visible`);
    assert.equal(deepHidden.visibleText, 'visible');
    assert.match(deepHidden.hiddenText, /hidden filler words/);
    assert.equal(readHtml(`${'<div>'.repeat(450)}<style>.a{color:red}</style>text`).visibleText, 'text');
    // Still bounded.
    const t0 = Date.now();
    readHtml(`<i>${'<b>'.repeat(200000)}${'</i>'.repeat(200000)}`);
    readHtml('<style>a</style>'.repeat(120000));
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
});

test('a font size the reader doesn\'t understand keeps the parent\'s', () => {
    const r = readHtml('<p>Hello</p><div style="font-size:0"><span style="font-size:inherit">filler words for the model</span></div>');
    assert.doesNotMatch(r.visibleText, /filler/);
    assert.match(r.hiddenText, /filler/);
    assert.match(readHtml('<div style="font-size:0"><span style="font-size:medium">shown</span></div>').visibleText, /shown/, 'a size keyword is readable');
});

test('Greek made only of look-alike letters stays Greek; a Latin word disguised with Greek letters is still folded', () => {
    assert.equal(detectLanguage('ΤΟ ΚΑΤΑ ΤΟ ΤΑ ΝΑ ΚΑΙ ΜΑΣ ΤΗΝ ΤΟ ΚΑΤΑ ΤΟ ΤΑ ΝΑ ΚΑΙ ΜΑΣ ΤΗΝ ΤΟ ΚΑΤΑ ΤΟ').english, false);
    assert.equal(require('../src/engine/language').foldDisguised('pαypαl'), 'paypal');
});

test('the attachment reader\'s memory stop: growth only, configurable', () => {
    const was = process.env.ATTACHMENT_MEMORY_GROWTH_MB;
    try {
        delete process.env.ATTACHMENT_MEMORY_GROWTH_MB;
        assert.equal(workerGrowthMb(), 400);
        process.env.ATTACHMENT_MEMORY_GROWTH_MB = '700'; assert.equal(workerGrowthMb(), 700);
        process.env.ATTACHMENT_MEMORY_GROWTH_MB = '5'; assert.equal(workerGrowthMb(), 100);
        process.env.ATTACHMENT_MEMORY_GROWTH_MB = 'lots'; assert.equal(workerGrowthMb(), 400);
    } finally { if (was === undefined) delete process.env.ATTACHMENT_MEMORY_GROWTH_MB; else process.env.ATTACHMENT_MEMORY_GROWTH_MB = was; }
});

// A 1 by 1 grey PNG.
function tinyPng() {
    const crc = (b) => { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xEDB88320 & -(c & 1)); } return ~c >>> 0; };
    const chunk = (type, data) => { const t = Buffer.from(type, 'latin1'); const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const c = Buffer.alloc(4); c.writeUInt32BE(crc(Buffer.concat([t, data]))); return Buffer.concat([len, t, data, c]); };
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 0;
    return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.from([0, 128]))), chunk('IEND', Buffer.alloc(0))]);
}

test('a training email with more inline pictures than are read still matches on its link domains', async () => {
    const png = tinyPng();
    const files = Array.from({ length: 15 }, (_, i) => ({ name: `logo${i}.png`, type: 'image/png', size: png.length, content: png, inline: true }));
    const att = await readAttachments(files, { outside: true });
    assert.equal(att.skipped, 3);
    assert.equal(att.skippedPictures, 3);
    const facts = { links: [{ href: 'https://track.phish-vendor-training.example/p', text: 'Track it' }], attachmentFiles: files };
    const dom = { rules: [], domains: ['phish-vendor-training.example'] };
    assert.equal((await sims.matchTraining(E, facts, dom)).by, 'links');
    // An attachment past the limit that isn't an inline picture still stops the match.
    const withFile = files.concat([{ name: 'notes.txt', type: 'text/plain', size: 5, content: Buffer.from('hello'), inline: false }]);
    const many = withFile.concat(Array.from({ length: 12 }, (_, i) => ({ name: `doc${i}.txt`, type: 'text/plain', size: 5, content: Buffer.from('hello'), inline: false })));
    assert.equal(await sims.matchTraining(E, Object.assign({}, facts, { attachmentFiles: many }), dom), null);
});
