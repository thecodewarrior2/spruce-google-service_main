'use strict';
// 0.6.102: files built to stall or exhaust the service are read in bounded time and memory. Every file is made up here.
const test = require('node:test');
const assert = require('node:assert');
const A = require('../src/engine/attachments');
const { zipSync, strToU8 } = require('fflate');

const quick = (fn, ms = 1500) => { const t0 = Date.now(); const r = fn(); assert.ok(Date.now() - t0 < ms, `took ${Date.now() - t0} ms`); return r; };

test('the SVG sniff reads a file of many comments in one pass, and still knows an SVG', () => {
    assert.equal(quick(() => A.startsAsSvg(`${'<!---->'.repeat(290)}x`)), false);
    assert.equal(A.startsAsSvg('<?xml version="1.0"?>\n<!-- made with a tool -->\n<svg xmlns="http://www.w3.org/2000/svg">'), true);
    assert.equal(A.kindOf({ name: 'notes.txt', type: 'text/plain', content: Buffer.from(`${'<!---->'.repeat(290)}x`) }), 'other');
    assert.equal(A.kindOf({ name: 'pic', type: '', content: Buffer.from('<!-- a --><svg width="1"></svg>') }), 'svg');
});

test('Office text and links are read in one pass: a part of millions of "<" costs little', () => {
    assert.equal(quick(() => A.xmlText('<'.repeat(3e6))), '');
    assert.equal(A.xmlText('<w:p><w:r><w:t xml:space="preserve">Dear Pat,</w:t></w:r></w:p><w:p><w:r><w:t>Your invoice &amp; receipt</w:t><w:tab/><w:t>is ready</w:t></w:r></w:p>'), 'Dear Pat,\nYour invoice & receipt is ready');
    assert.equal(A.xmlText('<si><t>cell one</t></si><si><t/></si><si><t>cell two</t></si>'), 'cell one\ncell two');
    assert.deepEqual(quick(() => A.relsLinks('<Relationship '.repeat(1e6))), []);
    assert.deepEqual(A.relsLinks('<Relationships><Relationship Id="r1" Type="x" Target="https://files.vendor.example/a?b=1&amp;c=2" TargetMode="External"/><Relationship Id="r2" Target="media/image1.png"/></Relationships>'), ['https://files.vendor.example/a?b=1&c=2']);
});

test('a zip whose directory states billions of entries (zip64) or entries outside the file is not unpacked', () => {
    const real = Buffer.from(zipSync({ 'word/document.xml': strToU8('<w:t>Hello</w:t>'), '[Content_Types].xml': strToU8('<Types/>') }));
    assert.equal(A.zipDirectoryOk(real), true);
    // A local header, then a zip64 EOCD record and locator, then an EOCD saying "see zip64".
    const z64 = Buffer.alloc(30 + 56 + 20 + 22);
    z64.writeUInt32LE(0x04034b50, 0);
    z64.writeUInt32LE(0x06064b50, 30); z64.writeBigUInt64LE(0xffffffffn, 30 + 24); z64.writeBigUInt64LE(0xffffffffn, 30 + 32);
    z64.writeUInt32LE(0x07064b50, 86); z64.writeBigUInt64LE(30n, 86 + 8);
    z64.writeUInt32LE(0x06054b50, 106); z64.writeUInt16LE(0xffff, 106 + 8); z64.writeUInt16LE(0xffff, 106 + 10); z64.writeUInt32LE(0xffffffff, 106 + 16);
    assert.equal(A.zipDirectoryOk(z64), false);
    const outside = Buffer.from(real); outside.writeUInt32LE(0x7fffffff, outside.length - 22 + 16);
    assert.equal(A.zipDirectoryOk(outside), false);
});

test('a small PNG declaring a 20,000 by 20,000 picture, or an interlaced one, is not decoded; reading stays bounded', async () => {
    const png = (w, h, interlace = 0) => { const b = Buffer.alloc(64); Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(b); b.writeUInt32BE(13, 8); b.write('IHDR', 12); b.writeUInt32BE(w, 16); b.writeUInt32BE(h, 20); b[24] = 8; b[25] = 0; b[28] = interlace; return b; };
    const t0 = Date.now();
    const out = await A.readAttachments([{ name: 'big.png', type: 'image/png', content: png(20000, 20000) }, { name: 'il.png', type: 'image/png', content: png(100, 100, 1) }]);
    assert.ok(Date.now() - t0 < 5000);
    assert.deepEqual(out.links, []);
});

test('a document\'s text is kept to 2,000 characters per file in the memo, and Word text still reaches the AI\'s input', async () => {
    const big = Buffer.from(zipSync({ 'word/document.xml': strToU8(`<w:p><w:t>${'a'.repeat(300000)}</w:t></w:p>`), '[Content_Types].xml': strToU8('<Types/>') }));
    const calls = await A.decodeFile('office', { name: 'r.docx', content: big }, Date.now() + 5000);
    assert.ok(calls.filter(c => c[0] === 'text').every(c => c[1][0].length <= 2000));
    const out = await A.readAttachments([{ name: 'r.docx', type: '', content: big }]);
    assert.equal(out.attachmentText.length, 2000);
});

test('0.6.104: past the twelfth file, names are still checked, and attachments are read before inline pictures', async () => {
    const pixel = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000', 'hex');
    const pics = Array.from({ length: 12 }, (_, i) => ({ name: `p${i}.png`, type: 'image/png', inline: true, content: pixel }));
    const page = { name: 'Invoice.pdf.html', type: 'text/html', content: Buffer.from('<html><form action="https://evil-login.example/p"><input type="password"></form></html>') };
    const out = await A.readAttachments([...pics, page]);
    const kinds = out.signals.map(s => s.kind);
    assert.ok(kinds.includes('double-extension'), kinds.join());
    assert.ok(kinds.includes('attachment-login-form'), 'the attachment is read first');
    assert.ok(out.links.some(l => /evil-login/.test(l.href)));
});
