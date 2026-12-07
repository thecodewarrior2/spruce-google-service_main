'use strict';
// 0.6.179: a picture is decoded only at the size its whole file says (a second PNG size header, a JPEG fill byte), within
// a memory budget, and a stopped reader keeps its slot until it has stopped. All pictures here are made up.
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { PNG } = require('pngjs');
const A = require('../src/engine/attachments');

function crc32(buf) { let c, crc = 0xFFFFFFFF; for (const b of buf) { c = (crc ^ b) & 0xFF; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; } return (crc ^ 0xFFFFFFFF) >>> 0; }
const chunk = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type, 'latin1'), data]); const c = Buffer.alloc(4); c.writeUInt32BE(crc32(td)); return Buffer.concat([len, td, c]); };
const ihdr = (w, h, depth = 8, color = 6) => { const d = Buffer.alloc(13); d.writeUInt32BE(w, 0); d.writeUInt32BE(h, 4); d[8] = depth; d[9] = color; return chunk('IHDR', d); };
const SIG = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
const realPng = (w, h) => { const p = new PNG({ width: w, height: h }); p.data.fill(200); return PNG.sync.write(p); };

test('a PNG with a second size header is refused before it is decoded (1.5 MB took 1.3 GB)', () => {
    const bomb = Buffer.concat([SIG, ihdr(100, 100), ihdr(20000, 20000), chunk('IDAT', zlib.deflateSync(Buffer.alloc(1000))), chunk('IEND', Buffer.alloc(0))]);
    assert.strictEqual(A.pngInfo(bomb), null);
    assert.strictEqual(A.pictureSize('png', bomb), null);
    const ok = A.pngInfo(realPng(300, 100));
    assert.strictEqual(ok.width, 300);
    assert.strictEqual(ok.height, 100);
    assert.strictEqual(A.pngInfo(realPng(300, 100).subarray(0, 60)), null, 'cut short: no IEND');
});

test('a PNG that would take more memory than the budget is refused (a 16-bit 24-megapixel one took about 500 MB)', () => {
    const big = Buffer.concat([SIG, ihdr(6000, 4000, 16, 6), chunk('IDAT', zlib.deflateSync(Buffer.alloc(10))), chunk('IEND', Buffer.alloc(0))]);
    assert.ok(A.pngInfo(big).bytes > A.LIMITS.pngBytes);
    const screen = Buffer.concat([SIG, ihdr(3840, 2160, 8, 6), chunk('IDAT', zlib.deflateSync(Buffer.alloc(10))), chunk('IEND', Buffer.alloc(0))]);
    assert.ok(A.pngInfo(screen).bytes <= A.LIMITS.pngBytes, 'a 4K screenshot is still read');
});

test('a JPEG\'s size is read as the decoder reads it: fill bytes skipped, not taken for a segment', () => {
    const sof = (h, w) => Buffer.from([0xFF, 0xC0, 0x00, 0x11, 0x08, h >> 8, h & 255, w >> 8, w & 255, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    const jpg = Buffer.concat([Buffer.from([0xFF, 0xD8, 0xFF]), Buffer.from([0xFF, 0xFE, 0x00, 0x15]), sof(8, 2000).subarray(0, 19), sof(50, 100), Buffer.alloc(32)]);
    assert.deepStrictEqual(A.pictureSize('jpeg', jpg), { width: 100, height: 50 });
});

test('pieces put back together only at the sizes their headers gave', () => {
    const piece = (w, h, claimW = w, claimH = h) => ({ kind: 'png', width: claimW, height: claimH, f: { content: realPng(w, h) } });
    const whole = A.stitch([piece(400, 100), piece(400, 100), piece(400, 100)]);
    assert.ok(whole && A.pngInfo(whole).height === 300);
    assert.strictEqual(A.stitch([piece(400, 100), piece(400, 160, 400, 8), piece(400, 100)]), null, 'a piece larger than its header');
});
