'use strict';
// (0.6.209) The email's window, for an admin: its original, and its attachments and pictures inspected (src/file-inspect.js).
// Every file here is made up and does nothing.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const zlib = require('zlib');
const { zipSync, strToU8 } = require('fflate');
const { inspectFiles, contentKind } = require('../src/file-inspect');
const { createApp, moderatorMay } = require('../src/server');
const { loadConfig } = require('../src/config');
const { buildDemo, directoryNames } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');
const { QR_PNG_BASE64 } = require('../src/demo/qr-sample');

const ORG = 'maple-schools.example';
const PNG = Buffer.from(QR_PNG_BASE64, 'base64');
const file = (name, type, content, inline = false) => ({ name, type, size: content.length, content: Buffer.from(content), inline });
const one = async (f) => (await inspectFiles([f])).files[0];
const says = (r, re) => r.findings.some(x => re.test(x.text));
// A made-up Windows program header: "MZ", the PE header's place at 0x3c, then "PE\0\0" there.
const fakeExe = () => { const b = Buffer.alloc(256); b.write('MZ', 0, 'latin1'); b.writeUInt32LE(128, 0x3c); b.write('PE\0\0', 128, 'latin1'); return b; };

test('0.6.209: a plain picture, PDF and text file: nothing unusual found, with what each is and its SHA-256', async () => {
    const r = await one(file('class-photo.png', 'image/png', PNG));
    assert.equal(r.verdict, 'none', JSON.stringify(r.findings));
    assert.equal(r.is, 'a PNG picture');
    assert.match(r.sha256, /^[0-9a-f]{64}$/);
    const pdf = await one(file('menu.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF'));
    assert.equal(pdf.verdict, 'none', JSON.stringify(pdf.findings));
    assert.equal((await one(file('notes.txt', 'text/plain', 'Bring a coat on Friday.'))).verdict, 'none');
});

test('0.6.209: names that hide what a file is: a double ending, a program, reversed text, padding', async () => {
    assert.ok(says(await one(file('Invoice.pdf.exe', 'application/octet-stream', fakeExe())), /pretends it is a \.pdf/));
    const exe = await one(file('setup.exe', 'application/octet-stream', fakeExe()));
    assert.equal(exe.verdict, 'danger');
    assert.ok(says(exe, /program, script, shortcut/));
    const rlo = await one(file('report\u202Efdp.exe', 'application/octet-stream', 'x'));
    assert.ok(says(rlo, /hidden characters that reverse the text/));
    assert.ok(says(await one(file('photo.jpg          .scr', 'image/jpeg', 'x')), /long run of spaces or dots/));
});

test('0.6.209: content that isn\'t what its name or type says, and programs hidden inside', async () => {
    const asPdf = await one(file('statement.pdf', 'application/pdf', fakeExe()));
    assert.equal(asPdf.verdict, 'danger');
    assert.ok(says(asPdf, /content is a Windows program, though its name ends in \.pdf/));
    const page = await one(file('scan.png', 'image/png', '<!doctype html><html><body>hi</body></html>'));
    assert.ok(says(page, /ends in \.png, but its content is a web page/));
    assert.equal(page.verdict, 'danger');
    const typed = await one(file('chart', 'image/png', Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.from('%%EOF')])));
    assert.ok(says(typed, /sent as image\/png, but its content is a PDF/));
    const hidden = await one(file('readme.txt', 'text/plain', Buffer.concat([Buffer.from('hello '), Buffer.from('This program cannot be run in DOS mode')])));
    assert.ok(says(hidden, /Windows program is hidden inside/));
});

test('0.6.209: pictures: data after the end, an archive joined to it, code-like text', async () => {
    const tail = await one(file('logo.png', 'image/png', Buffer.concat([PNG, Buffer.from('made-up extra bytes that follow the end of the picture')])));
    assert.ok(says(tail, /bytes of other data come after the end of the picture/));
    const zip = await one(file('logo.png', 'image/png', Buffer.concat([PNG, Buffer.from('PK\x03\x04 made-up archive part after the end')])));
    assert.ok(says(zip, /archive \(a ZIP\) is joined to the picture/));
    assert.equal(zip.verdict, 'danger');
    const code = await one(file('logo.png', 'image/png', Buffer.concat([PNG.slice(0, 40), Buffer.from('<?php echo 1; ?>'), PNG.slice(40)])));
    assert.ok(says(code, /text that looks like code/));
});

test('0.6.209: PDFs that act: JavaScript (also in compressed streams and #-escaped names), launch, embedded files', async () => {
    assert.ok(says(await one(file('a.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF')), /contains JavaScript/));
    assert.ok(says(await one(file('b.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /J#61vaScript (x) >> endobj\n%%EOF')), /contains JavaScript/), 'a #-escaped name');
    const packed = zlib.deflateSync(Buffer.from('<< /S /Launch /F (calc) >>'));
    const c = await one(file('c.pdf', 'application/pdf', Buffer.concat([Buffer.from('%PDF-1.4\n2 0 obj << /Filter /FlateDecode /Length 9 >>\nstream\n'), packed, Buffer.from('\nendstream endobj\n%%EOF')])));
    assert.ok(says(c, /start a program or open a file/), JSON.stringify(c.findings));
    assert.ok(says(await one(file('d.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /Type /Filespec /F (inside.exe) /EF << /F 2 0 R >> /EmbeddedFile 1 >> endobj\n%%EOF')), /carries other files inside: inside\.exe/));
});

test('0.6.209: Office files: macros, remote templates, DDE; old Office macros; RTF objects', async () => {
    const docm = zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/document.xml': strToU8('<w:document/>'), 'word/vbaProject.bin': strToU8('made up') });
    assert.ok(says(await one(file('form.docx', 'application/octet-stream', Buffer.from(docm))), /has macros/));
    const remote = zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/document.xml': strToU8('<w:document/>'),
        'word/_rels/settings.xml.rels': strToU8('<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://templates-madeup.example/t.dotm" TargetMode="External"/></Relationships>') });
    assert.ok(says(await one(file('letter.docx', 'application/octet-stream', Buffer.from(remote))), /loads a template from the internet \(https:\/\/templates-madeup\.example\/t\.dotm\)/));
    const dde = zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/document.xml': strToU8('<w:document><w:instrText> DDEAUTO c:\\\\x "y" </w:instrText></w:document>') });
    assert.ok(says(await one(file('memo.docx', 'application/octet-stream', Buffer.from(dde))), /DDE field/));
    const ole = Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(100), Buffer.from('_VBA_PROJECT', 'utf16le')]);
    assert.ok(says(await one(file('old.doc', 'application/msword', ole)), /has macros/));
    assert.ok(says(await one(file('note.rtf', 'application/rtf', '{\\rtf1 {\\object\\objupdate {\\*\\objclass Equation.3}}}')), /update itself when opened/));
});

test('0.6.209: archives: what is inside, a password, a script inside, an archive inside, paths that escape; others can\'t be looked into', async () => {
    const z = await one(file('files.zip', 'application/zip', Buffer.from(zipSync({ 'docs/agenda.pdf.js': strToU8('// made up'), 'inner.zip': strToU8('x'), '../up.txt': strToU8('x') }))));
    assert.deepEqual(z.inside.sort(), ['../up.txt', 'docs/agenda.pdf.js', 'inner.zip']);
    assert.ok(says(z, /holds a program, script or web page: agenda\.pdf\.js/));
    assert.ok(says(z, /holds another archive/));
    assert.ok(says(z, /points outside the folder/));
    const enc = Buffer.from(zipSync({ 'a.txt': strToU8('x') }));
    for (let i = 0; i + 4 <= enc.length; i++) if (enc.readUInt32LE(i) === 0x02014b50) enc.writeUInt16LE(enc.readUInt16LE(i + 8) | 1, i + 8);
    assert.ok(says(await one(file('locked.zip', 'application/zip', enc)), /needs a password/));
    assert.ok(says(await one(file('files.7z', 'application/x-7z-compressed', Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]))), /can't look inside/));
    const iso = Buffer.alloc(0x8010); iso.write('CD001', 0x8001, 'latin1');
    assert.equal((await one(file('disk.img', 'application/octet-stream', iso))).verdict, 'danger');
    assert.equal(contentKind(file('x', '', iso)), 'iso');
});

test('0.6.209: web pages and SVGs: the checks\' own reader is included (sign-in forms, scripts)', async () => {
    const r = await one(file('Invoice.html', 'text/html', '<html><body><form action="https://login-madeup.example/p"><input type="password"></form></body></html>'));
    assert.ok(says(r, /asks for a password/));
    assert.equal(r.verdict, 'danger');
    const svg = await one(file('badge.svg', 'image/svg+xml', '<svg xmlns="http://www.w3.org/2000/svg"><script>location="https://x-madeup.example"</script></svg>'));
    assert.ok(says(svg, /contains a script or a form/));
});

test('0.6.209: at most 30 files; a large file is listed, not inspected; an empty one said so', async () => {
    const many = await inspectFiles(Array.from({ length: 33 }, (_, i) => file(`n${i}.txt`, 'text/plain', 'hi')));
    assert.equal(many.files.length, 30);
    assert.equal(many.more, 3);
    assert.ok(says(await one(file('big.bin', 'application/octet-stream', Buffer.alloc(16 * 1024 * 1024))), /Too large to inspect/));
    assert.ok(says(await one(file('empty.txt', 'text/plain', '')), /empty/));
});

async function serve(app) {
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    return { base: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise(r => srv.close(r)) };
}

test('0.6.209: /api/message/original and /api/message/inspect: admins only, read from Gmail now, nothing stored, noted in Activity', async () => {
    assert.equal(moderatorMay('POST /api/message/original'), false, 'not for moderators');
    assert.equal(moderatorMay('POST /api/message/inspect'), false, 'not for moderators');
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: ORG });
    const { store, raws, staff } = await buildDemo({ cfg, now: Date.now() });
    const gm = { labelId: async (u, n) => `L_${n}`, modify: async () => ({}), userNames: async () => directoryNames(staff),
        raw: async (u, id) => { const b = raws.get(id); if (!b) throw Object.assign(new Error('not found'), { status: 404 }); return { id, raw: b }; } };
    const service = new Service({ cfg, store, gmail: gm });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) });
    try {
        const rec = (await store.listRecords({ sinceMs: 0 })).find(r => r.messageId === 'demo-invoice-0');
        assert.ok(rec, 'the demo\'s invoice email');
        const before = JSON.stringify(await store.getRecord(rec.key));
        const o = await post('/api/message/original', { key: rec.key });
        assert.equal(o.status, 200);
        const od = await o.json();
        assert.match(od.original, /^Delivered-To: /);
        assert.match(od.original, /Content-Disposition: attachment; filename="Invoice_2450\.pdf\.html"/, 'every part, as Gmail has it');
        assert.equal(od.bytes, raws.get('demo-invoice-0').length);
        assert.equal(od.cut, false);
        assert.equal((await post('/api/message/original', { key: rec.key })).status, 429, 'not twice within seconds');
        const i = await (await post('/api/message/inspect', { key: rec.key })).json();
        const by = Object.fromEntries(i.files.map(f => [f.name, f]));
        assert.deepEqual(Object.keys(by).sort(), ['Invoice_2450.pdf.html', 'Payment_details.zip', 'Remittance_Advice.docm', 'statement.png']);
        assert.ok(i.files.every(f => f.verdict === 'danger'), JSON.stringify(i.files.map(f => [f.name, f.verdict])));
        assert.ok(!JSON.stringify(i).includes('padding padding'), 'no file content is sent to the page');
        assert.equal(JSON.stringify(await store.getRecord(rec.key)), before, 'nothing stored on the record');
        const ev = (await store.listEvents()).map(e => e.text);
        assert.ok(ev.some(t => /viewed the original of an email/.test(t)), 'noted in Activity');
        assert.ok(ev.some(t => /inspected the attachments and pictures \(4\).*4 dangerous, 0 suspicious/.test(t)), 'noted in Activity');
        raws.delete('demo-invoice-1');
        const gone = (await store.listRecords({ sinceMs: 0 })).find(r => r.messageId === 'demo-invoice-1');
        assert.equal((await post('/api/message/inspect', { key: gone.key })).status, 404);
    } finally { await close(); }
});

test('0.6.264: an open action alone (a page or zoom to show first) is a plain note, not a warning; with code it is dangerous', async () => {
    const plain = await one(file('scan.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /OpenAction [3 0 R /Fit] >> endobj\n%%EOF'));
    assert.equal(plain.verdict, 'none');
    assert.ok(says(plain, /open action .* as many ordinary PDFs do\. No code and no Launch action/), JSON.stringify(plain.findings));
    assert.ok(!says(plain, /does something by itself/));
    const code = await one(file('a.pdf', 'application/pdf', '%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF'));
    assert.equal(code.verdict, 'danger');
    assert.ok(says(code, /does something by itself .* code or a Launch action that this could run/));
});
