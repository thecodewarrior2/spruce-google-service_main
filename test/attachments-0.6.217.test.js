'use strict';
// 0.6.217: attachments judged by their content (a renamed program, an old-format Office file with macros), and
// MalwareBazaar's recent files matched as a list of fingerprints (SHA-256). Every file, address and hash here is
// made up, built in the test. No real email, file or malware.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { zipSync, strToU8 } = require('fflate');
const spruce = require('../src/engine/spruce');
const { readAttachments, kindOf } = require('../src/engine/attachments');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { createFeeds } = require('../src/intel/feeds');
const { malwarebazaarHashes } = require('../src/intel/abusech');
const { MemoryStore } = require('../src/store/memory');
const R = require('../src/recheck');

const E = spruce.load();
const ORG = 'maple-schools.example', USER = `reader@${ORG}`;
const silent = { error() {}, warn() {} };
const file = (name, content, type = '', inline = false) => ({ name, type, size: content.length, content: Buffer.from(content), inline });
const kinds = (r) => r.signals.map(s => [s.kind, s.weight]);

// A made-up Windows program: the MZ header with its PE record at offset 0x80 (no real program's bytes).
function fakePe() {
    const b = Buffer.alloc(0x90);
    b.write('MZ', 0, 'latin1');
    b.writeUInt32LE(0x80, 60);
    b.write('PE\0\0', 0x80, 'latin1');
    return b;
}
// A made-up old-format Office file: the OLE header, then (with macros) its VBA stream's name.
function fakeOle({ macros = false } = {}) {
    const b = Buffer.alloc(1024);
    Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(b, 0);
    if (macros) Buffer.from('_VBA_PROJECT', 'utf16le').copy(b, 512);
    return b;
}

test('what a file is, by its content: a program (MZ with PE, ELF), an old Office file (OLE), a macro-capable ending', () => {
    assert.equal(kindOf(file('invoice.pdf', fakePe())), 'program', 'a renamed EXE');
    assert.equal(kindOf(file('tool', Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]))), 'program', 'an ELF');
    assert.equal(kindOf(file('MZ notes.txt', 'MZ: the bus leaves at 8.' + ' filler'.repeat(20))), 'other', 'text starting "MZ" is no program');
    assert.equal(kindOf(file('minutes.doc', fakeOle())), 'ole');
    const z = Buffer.from(zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/vbaProject.bin': new Uint8Array([1]) }));
    assert.equal(kindOf(file('template.dotm', z)), 'office', 'every macro-capable Office ending opens as an Office file');
    assert.equal(kindOf(file('book.xlsb', z)), 'office');
});

test('a renamed program is a sign (4); a program named as one keeps its name sign alone; an OLE file with macros is a macro document (2)', async () => {
    const renamed = await readAttachments([file('Invoice.pdf', fakePe(), 'application/pdf')]);
    assert.deepEqual(kinds(renamed), [['program-content', 4]], JSON.stringify(renamed.signals));
    assert.match(renamed.signals[0].text, /is a program by its content/);
    const named = await readAttachments([file('setup.exe', fakePe())]);
    assert.deepEqual(kinds(named), [['risky-attachment', 3]], 'the name already says it: no second sign');
    const macros = await readAttachments([file('Budget.doc', fakeOle({ macros: true }))]);
    assert.deepEqual(kinds(macros), [['macro-document', 2]]);
    const plain = await readAttachments([file('Minutes.doc', fakeOle())]);
    assert.deepEqual(kinds(plain), [], 'an old Office file without macros is ordinary mail');
    // The attached files' fingerprints come back (never an inline picture's), and nothing readable with them.
    assert.deepEqual(renamed.sha256s, [{ name: 'Invoice.pdf', sha256: crypto.createHash('sha256').update(fakePe()).digest('hex') }]);
    const inline = await readAttachments([file('logo.png', 'not-a-picture', 'image/png', true)]);
    assert.deepEqual(inline.sha256s, []);
});

test('MalwareBazaar\'s recent.csv: the fingerprints read by shape, and the list matched by exact fingerprint', async () => {
    const sha = crypto.createHash('sha256').update(fakePe()).digest('hex');
    const csv = ['# MalwareBazaar recent additions', '# fields: first_seen, sha256, md5, ...',
        `"2026-12-09 10:00:00","${sha.toUpperCase()}","0123456789abcdef0123456789abcdef","x.exe"`,
        '"2026-12-09 10:01:00","not-a-hash","",""',
        ...Array.from({ length: 30 }, (_, i) => `"2026-12-09 11:00:00","${crypto.createHash('sha256').update(`filler-${i}`).digest('hex')}","",""`)].join('\n');
    const lines = malwarebazaarHashes(csv);
    assert.ok(lines.split('\n').includes(sha), 'upper-case in the export, matched lower-case');
    assert.ok(!lines.includes('not-a-hash'));
    // Through feeds.js: a hash-kind list, matched exactly.
    const store = new MemoryStore();
    const feeds = createFeeds({ http: { request: async () => ({ ok: true, status: 200, text: async () => csv }) }, store, engine: E, log: silent,
        extra: () => [{ id: 'malwarebazaar', name: 'MalwareBazaar recent files (abuse.ch)', kind: 'hash', unpack: async (res) => malwarebazaarHashes(await res.text()), url: 'https://unused.example/' }] });
    await feeds.sync({ only: ['malwarebazaar'] });
    assert.equal(await feeds.hashHit(sha), 'MalwareBazaar recent files (abuse.ch)');
    assert.equal(await feeds.hashHit(sha.toUpperCase()), 'MalwareBazaar recent files (abuse.ch)');
    assert.equal(await feeds.hashHit(crypto.createHash('sha256').update('other').digest('hex')), null);
});

test('in the checks: an attachment whose fingerprint is on the list is known malware (5), and confirms the verdict', async () => {
    const pe = fakePe();
    const sha = crypto.createHash('sha256').update(pe).digest('hex');
    const b = 'b_mb';
    const raw = Buffer.from([
        'From: "Accounts" <billing@vendor-notices.example>', `To: ${USER}`, 'Subject: Invoice 4471', 'Message-ID: <mb1@vendor-notices.example>',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@vendor-notices.example; spf=pass; dmarc=pass header.from=vendor-notices.example',
        'MIME-Version: 1.0', `Content-Type: multipart/mixed; boundary="${b}"`, '',
        `--${b}`, 'Content-Type: text/plain; charset=utf-8', '', 'The invoice for November is attached.', '',
        `--${b}`, 'Content-Type: application/pdf; name="Invoice.pdf"', 'Content-Disposition: attachment; filename="Invoice.pdf"', 'Content-Transfer-Encoding: base64', '',
        pe.toString('base64').replace(/.{76}/g, '$&\r\n'), '',
        `--${b}--`, ''].join('\r\n'));
    const facts = await readMessage(raw);
    const intel = { feeds: { async urlHit() { return null; }, async domainHit() { return null; }, async addressHit() { return null; },
        async hashHit(x) { return String(x).toLowerCase() === sha ? 'MalwareBazaar recent files (abuse.ch)' : null; } } };
    const r = await analyze(facts, { mailbox: USER, orgDomains: [ORG], intel });
    const hit = r.signals.find(s => s.kind === 'attachment-on-list');
    assert.ok(hit && hit.weight === 5, JSON.stringify(r.signals.map(s => [s.kind, s.weight])));
    assert.match(hit.text, /Invoice\.pdf is a file MalwareBazaar recent files \(abuse\.ch\) knows as malware/);
    assert.ok(r.confirmedBy.includes('an attached file is on a malware list'), JSON.stringify(r.confirmedBy));
    assert.deepEqual(r.attachmentShas, [sha]);
    assert.ok(!JSON.stringify(r.signals).includes(sha), 'the record\'s words never show the fingerprint');
});

test('the re-check: a file listed later finds the email it came in (the fingerprint hashed again, nothing readable kept)', () => {
    const sha = crypto.createHash('sha256').update(fakePe()).digest('hex');
    const [h] = R.entryHashes(E, 'hash', sha.toUpperCase());
    const idx = R.indexOf(E, { urls: [], sender: 'billing@vendor-notices.example', orgDomains: [ORG], attachmentShas: [sha] });
    assert.ok(idx.includes(h), 'the list\'s new entry finds the delivered email');
    assert.ok(idx.every(x => !x.includes(sha)), 'only one-way hashes are kept');
    const want = R.lookFor(E, [{ name: 'MalwareBazaar recent files (abuse.ch)', kind: 'hash', entries: [sha] }]);
    assert.deepEqual(want.get(h), { site: 'an attached file', list: 'MalwareBazaar recent files (abuse.ch)', kind: 'hash', source: 'lists' });
});
