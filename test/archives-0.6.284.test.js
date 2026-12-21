'use strict';
// 0.6.284: archives other than zip (RAR 4 and 5, 7-Zip, cabinet, gzip, tar). Every archive here is made up, built byte by
// byte in the test from the formats' published layouts; none is a real file, and none is unpacked.
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { readAttachments, archiveKind, archiveNames } = require('../src/engine/attachments');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { createFakeIntel } = require('../src/demo/fake-intel');

const ORG = 'maple-schools.example', USER = `reader@${ORG}`;
const file = (name, content, type = '') => ({ name, type, size: content.length, content: Buffer.from(content), inline: false });
const kinds = (r) => r.signals.map(s => [s.kind, s.weight]).sort();

// RAR 5's numbers: 7 bits a byte, the high bit saying another follows.
function vint(n) { const out = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; out.push(b); } while (n); return out; }
function rar5Block(body) {               // CRC32 (not checked), header size, then the header from its type on
    return Buffer.from([0, 0, 0, 0, ...vint(body.length), ...body]);
}
function rar5({ names, encryptedFile = false, encryptedHeaders = false }) {
    const parts = [Buffer.from('Rar!\x1a\x07\x01\x00', 'latin1'), rar5Block([1, 0, 0])];   // main header: type 1, no flags
    if (encryptedHeaders) { parts.push(rar5Block([4, 0, 0, 0, 0, ...Array(16).fill(7), ...Array(16).fill(9)])); return Buffer.concat(parts); }
    for (const n of names) {
        const name = [...Buffer.from(n, 'utf8')];
        // file flags 0, unpacked size 5, attributes 0x20, compression 0, host 0, name; an extra record of type 1 (encryption)
        const fields = [0, 5, 0x20, 0, 0, ...vint(name.length), ...name];
        const extra = encryptedFile ? [...vint(1 + 4), 1, 0, 0, 0, 0] : [];
        const head = [2, encryptedFile ? 0x03 : 0x02, ...(encryptedFile ? vint(extra.length) : []), ...vint(3), ...fields, ...extra];
        parts.push(rar5Block(head), Buffer.from('abc'));
    }
    return Buffer.concat(parts);
}
function rar4({ names, encryptedFile = false, encryptedHeaders = false }) {
    const parts = [Buffer.from('Rar!\x1a\x07\x00', 'latin1')];
    const main = Buffer.alloc(13); main[2] = 0x73; main.writeUInt16LE(encryptedHeaders ? 0x80 : 0, 3); main.writeUInt16LE(13, 5);
    parts.push(main);
    if (encryptedHeaders) return Buffer.concat(parts);
    for (const n of names) {
        const name = Buffer.from(n, 'latin1');
        const h = Buffer.alloc(32 + name.length);
        h[2] = 0x74; h.writeUInt16LE(0x8000 | (encryptedFile ? 0x04 : 0), 3); h.writeUInt16LE(h.length, 5);
        h.writeUInt32LE(3, 7);              // packed size
        h.writeUInt16LE(name.length, 26);
        name.copy(h, 32);
        parts.push(h, Buffer.from('abc'));
    }
    return Buffer.concat(parts);
}
function cab(names) {
    const head = Buffer.alloc(36 + 8);
    head.write('MSCF', 0, 'latin1'); head.writeUInt32LE(head.length, 16); head[24] = 3; head[25] = 1;
    head.writeUInt16LE(1, 26); head.writeUInt16LE(names.length, 28);
    const entries = names.map(n => { const e = Buffer.alloc(16 + n.length + 1); e.writeUInt32LE(5, 0); Buffer.from(n, 'latin1').copy(e, 16); return e; });
    return Buffer.concat([head, ...entries]);
}
function gzipNamed(name, text) {        // gzip with the original file's name (FNAME), as a gzip program writes it
    const body = zlib.gzipSync(Buffer.from(text));
    return Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3]), Buffer.from(name + '\0', 'latin1'), body.slice(10)]);
}
function tar(entries) {
    const parts = [];
    for (const [name, text] of entries) {
        const h = Buffer.alloc(512);
        h.write(name, 0, 'latin1'); h.write(text.length.toString(8).padStart(11, '0'), 124, 'latin1'); h.write('ustar', 257, 'latin1');
        const data = Buffer.alloc(Math.ceil(text.length / 512) * 512); data.write(text);
        parts.push(h, data);
    }
    return Buffer.concat([...parts, Buffer.alloc(1024)]);
}
const sevenZip = () => Buffer.concat([Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]), Buffer.alloc(40, 1)]);

test('archiveKind: each format by its first bytes; a zip, a PDF or text is none of them', () => {
    assert.equal(archiveKind(rar5({ names: ['a.txt'] })), 'rar');
    assert.equal(archiveKind(rar4({ names: ['a.txt'] })), 'rar');
    assert.equal(archiveKind(sevenZip()), '7z');
    assert.equal(archiveKind(cab(['a.txt'])), 'cab');
    assert.equal(archiveKind(gzipNamed('a.txt', 'x')), 'gzip');
    assert.equal(archiveKind(tar([['a.txt', 'x']])), 'tar');
    for (const other of ['PK\x03\x04rest', '%PDF-1.7', 'Hello there', '']) assert.equal(archiveKind(Buffer.from(other, 'latin1')), null);
});

test('archiveNames: the names inside RAR 4 and 5, cabinet, gzip and tar; encryption is noticed', () => {
    assert.deepEqual(archiveNames(rar5({ names: ['Remittance/Scan_0042.pdf.exe', 'notes.txt'] }), 'rar'), { names: ['Remittance/Scan_0042.pdf.exe', 'notes.txt'], encrypted: false });
    assert.deepEqual(archiveNames(rar4({ names: ['Invoice_4471.js'] }), 'rar'), { names: ['Invoice_4471.js'], encrypted: false });
    assert.equal(archiveNames(rar5({ names: ['a.txt'], encryptedFile: true }), 'rar').encrypted, true);
    assert.deepEqual(archiveNames(rar5({ encryptedHeaders: true }), 'rar'), { names: [], encrypted: true });
    assert.equal(archiveNames(rar4({ names: ['a.txt'], encryptedFile: true }), 'rar').encrypted, true);
    assert.deepEqual(archiveNames(rar4({ encryptedHeaders: true }), 'rar'), { names: [], encrypted: true });
    assert.deepEqual(archiveNames(cab(['Statement.vbs', 'readme.txt']), 'cab').names, ['Statement.vbs', 'readme.txt']);
    assert.deepEqual(archiveNames(gzipNamed('Scan_0042.js', 'x'), 'gzip').names, ['Scan_0042.js']);
    assert.deepEqual(archiveNames(tar([['docs/notes.txt', 'a'], ['docs/Remittance.hta', 'b']]), 'tar').names, ['docs/notes.txt', 'docs/Remittance.hta']);
    // Broken or cut-off headers give what could be read, never an error.
    const cut = rar5({ names: ['a.txt', 'b.exe'] });
    for (let n = 0; n < cut.length; n += 3) assert.doesNotThrow(() => archiveNames(cut.slice(0, n), 'rar'));
    assert.doesNotThrow(() => archiveNames(Buffer.from('Rar!\x1a\x07\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff', 'latin1'), 'rar'));
});

test('a RAR or 7-Zip archive is a sign (2); disguised under another name, 3; a program inside, archive-risky-file 3', async () => {
    assert.deepEqual(kinds(await readAttachments([file('Statement.rar', rar5({ names: ['Statement.pdf'] }))])), [['odd-archive', 2]]);
    assert.deepEqual(kinds(await readAttachments([file('Order_7731.7z', sevenZip())])), [['odd-archive', 2]]);
    assert.deepEqual(kinds(await readAttachments([file('Invoice.rar', rar4({ names: ['Invoice.pdf.exe'] }))])), [['archive-risky-file', 3], ['odd-archive', 2]]);
    assert.deepEqual(kinds(await readAttachments([file('Invoice.rar', rar5({ names: ['Invoice.pdf'], encryptedFile: true }))])), [['encrypted-archive', 2], ['odd-archive', 2]]);
    assert.deepEqual(kinds(await readAttachments([file('Scan.cab', cab(['Scan.pdf.scr']))])), [['archive-risky-file', 3], ['odd-archive', 2]]);
    // A RAR sent as a .pdf (to get past a check on the name): 3.
    assert.deepEqual(kinds(await readAttachments([file('Remittance.pdf', rar5({ names: ['Remittance.txt'] }), 'application/pdf')])), [['odd-archive', 3]]);
    // Too big to read: the name still says it.
    assert.deepEqual(kinds(await readAttachments([{ name: 'Payment.rar', type: '', size: 9e7, content: Buffer.alloc(0), inline: false }])), [['odd-archive', 2]]);
});

test('gzip and tar are common (DMARC reports, logs): only a program inside them is a sign', async () => {
    assert.deepEqual(kinds(await readAttachments([file('google.example!maple-schools.example!1765000000!1765086400.xml.gz', gzipNamed('report.xml', '<feedback/>'), 'application/gzip')])), []);
    assert.deepEqual(kinds(await readAttachments([file('logs.tar', tar([['logs/a.txt', 'x']]))])), []);
    assert.deepEqual(kinds(await readAttachments([file('Scan_0042.gz', gzipNamed('Scan_0042.js', 'var x;'))])), [['archive-risky-file', 3]]);
    assert.deepEqual(kinds(await readAttachments([file('docs.tar', tar([['docs/Remittance.hta', 'x']]))])), [['archive-risky-file', 3]]);
});

test('in the checks: a stranger\'s invoice in a RAR holding a program is flagged', async () => {
    const b = 'b_rar';
    const raw = Buffer.from([
        'From: Accounts <accounts@supply-notice.example>', `To: ${USER}`, 'Subject: Invoice 4471 overdue', 'Message-ID: <rar1@supply-notice.example>',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@supply-notice.example; spf=pass; dmarc=pass header.from=supply-notice.example',
        'MIME-Version: 1.0', `Content-Type: multipart/mixed; boundary="${b}"`, '',
        `--${b}`, 'Content-Type: text/plain; charset=utf-8', '', 'Please see the attached invoice and pay today.', '',
        `--${b}`, 'Content-Type: application/x-rar-compressed; name="Invoice_4471.rar"', 'Content-Disposition: attachment; filename="Invoice_4471.rar"', 'Content-Transfer-Encoding: base64', '',
        rar5({ names: ['Invoice_4471.pdf.exe'] }).toString('base64'), '',
        `--${b}--`, ''].join('\r\n'));
    const r = await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], intel: createFakeIntel() });
    const got = r.signals.map(s => s.kind);
    assert.ok(got.includes('odd-archive') && got.includes('archive-risky-file'), JSON.stringify(got));
    assert.equal(r.status, 'flagged');
});
