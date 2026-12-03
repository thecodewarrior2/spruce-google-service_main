'use strict';
// 0.6.115: the picture-only lure. A fake invoice with a number to call, sent as a dozen picture pieces stacked into what
// looks like one page, no text in the email, and a PDF named after the reader. Every name, address and email here is
// made up; the picture is the made-up OCR fixture.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { PNG } = require('pngjs');
const { readAttachments, sliceGroup, stitch } = require('../src/engine/attachments');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const ocr = require('../src/engine/ocr');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const fixture = PNG.sync.read(fs.readFileSync(path.join(__dirname, 'fixtures', 'ocr-made-up.png')));
// The fixture cut into n horizontal pieces, each a PNG.
function slicesOf(img, n) {
    const out = [];
    const h = Math.ceil(img.height / n);
    for (let y = 0; y < img.height; y += h) {
        const rows = Math.min(h, img.height - y);
        const p = new PNG({ width: img.width, height: rows });
        img.data.copy(p.data, 0, y * img.width * 4, (y + rows) * img.width * 4);
        out.push(PNG.sync.write(p));
    }
    return out;
}
const blank = (w, hgt) => { const p = new PNG({ width: w, height: hgt }); p.data.fill(255); return PNG.sync.write(p); };

test('a picture cut into pieces: the pieces found, put back together and read as one picture', async () => {
    const pieces = slicesOf(fixture, 4);
    assert.ok(pieces.every(b => PNG.sync.read(b).height < 60), 'each piece too small to read on its own');
    const files = pieces.map((content, i) => ({ name: `SNAP_${i}.png`, type: 'image/png', content, inline: true }));
    assert.equal(sliceGroup(files).length, 4);
    const whole = PNG.sync.read(stitch(sliceGroup(files)));
    assert.deepEqual([whole.width, whole.height], [fixture.width, fixture.height]);
    assert.ok(whole.data.equals(fixture.data), 'exactly the picture they were cut from');
    const proxy = process.env.HTTPS_PROXY;
    process.env.HTTPS_PROXY = 'http://127.0.0.1:9';   // nothing may be downloaded
    try {
        const r = await readAttachments(files, { readPictures: true });
        assert.equal(r.slices, 4);
        assert.match(r.pictureText, /mailbox is almost full/i);
        assert.match(r.pictureText, /Sign in today/i);
        assert.equal((await readAttachments(files)).pictureText, '', 'on arrival, read only when the email is pictures only (readPictures)');
    } finally { if (proxy === undefined) delete process.env.HTTPS_PROXY; else process.env.HTTPS_PROXY = proxy; await ocr.stop(); }
    // Not pieces: two pictures, pictures of different widths, attachments rather than pictures in the email.
    assert.deepEqual(sliceGroup(files.slice(0, 2)), []);
    assert.equal(sliceGroup([...files.slice(0, 2), { name: 'logo.png', content: blank(120, 40), inline: true }, { name: 'banner.png', content: blank(900, 100), inline: true }]).length, 0);
    assert.equal(sliceGroup(files.map(f => Object.assign({}, f, { inline: false }))).length, 0);
});

// The lure's shape: a personal account, an HTML part that is only <img src="cid:…"> pieces, and a PDF named after the reader.
function lure({ from = 'Billing Desk <someone@gmail.com>', pieces = 6, pdfName = 'Pat Fakewell.pdf', dmarc = 'pass', toName = 'Pat Fakewell' } = {}) {
    const b = 'rel_b', m = 'mix_b';
    const imgs = Array.from({ length: pieces }, (_, i) => `<img src="cid:p${i}@x" width="600">`).join('');
    const parts = Array.from({ length: pieces }, (_, i) => [`--${b}`, 'Content-Type: image/png', 'Content-Transfer-Encoding: base64', `Content-ID: <p${i}@x>`, `Content-Disposition: inline; filename="SCAN_${i}.png"`, '', blank(600, 90).toString('base64'), '']).flat();
    return Buffer.from([`From: ${from}`, `To: "${toName}" <${USER}>`, 'Subject: Zone log for the package, movement folio approaching your area', 'Message-ID: <l1@mail.gmail.com>',
        `Authentication-Results: mx.google.com; dkim=${dmarc}; spf=${dmarc}; dmarc=${dmarc} header.from=${from.replace(/.*@|>.*/g, '')}`, 'MIME-Version: 1.0', `Content-Type: multipart/mixed; boundary="${m}"`, '',
        `--${m}`, `Content-Type: multipart/related; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html; charset=utf-8', '', `<html><body>${imgs}</body></html>`, '', ...parts, `--${b}--`, '',
        `--${m}`, `Content-Type: application/pdf; name="${pdfName}"`, 'Content-Transfer-Encoding: base64', `Content-Disposition: attachment; filename="${pdfName}"`, '', Buffer.from('%PDF-1.4 made up').toString('base64'), '',
        `--${m}--`, ''].join('\r\n'));
}

test('the lure\'s tricks count: a message of picture pieces with no text, and a file named after the reader', async (t) => {
    t.after(() => ocr.stop());
    const ctx = { mailbox: USER, orgDomains: [ORG] };
    const r = await analyze(await readMessage(lure()), ctx);
    const k = r.signals.filter(s => ['sliced-picture-body', 'file-named-for-reader'].includes(s.kind)).map(s => [s.kind, s.weight]);
    assert.deepEqual(k, [['sliced-picture-body', 3], ['file-named-for-reader', 3]], JSON.stringify(r.signals.map(s => [s.kind, s.weight])));
    assert.match(r.signals.find(s => s.kind === 'sliced-picture-body').text, /6 picture pieces and no text/);
    assert.match(r.signals.find(s => s.kind === 'file-named-for-reader').text, /named after you \(Pat Fakewell\.pdf\), from a personal account \(gmail\.com\)/);
    assert.equal(r.status, 'flagged');
    // The address's name in the file's name counts too; a company Gmail confirmed: 1 (payslips are named after their reader).
    const byAddress = await analyze(await readMessage(lure({ pdfName: 'invoice_patfakewell_1130.pdf', toName: '' })), ctx);
    assert.ok(byAddress.signals.some(s => s.kind === 'file-named-for-reader'));
    const company = await analyze(await readMessage(lure({ from: 'Payroll <statements@payroll-vendor.example>', pieces: 2 })), ctx);
    assert.deepEqual(company.signals.filter(s => s.kind === 'file-named-for-reader').map(s => s.weight), [1]);
    assert.ok(!company.signals.some(s => s.kind === 'sliced-picture-body'), 'two pictures aren\'t pieces');
    // A file named for someone else, or nothing named at all: nothing.
    const other = await analyze(await readMessage(lure({ pdfName: 'Statement 1130.pdf' })), ctx);
    assert.ok(!other.signals.some(s => s.kind === 'file-named-for-reader'));
});

test('0.6.118: a reply with photos isn\'t a picture lure, and a tall photo isn\'t a blank gap hiding filler', async (t) => {
    t.after(() => ocr.stop());
    const { readHtml } = require('../src/engine/html');
    const quote = `<blockquote>${'On Monday the site crew poured the east wing slab and set the forms for the gym walls. '.repeat(5)}</blockquote>`;
    // A tall photo between the short message and the quoted conversation: content, not a spacer.
    const photos = readHtml(`<p>Here are 9 photos from the last two weeks.</p><img src="cid:a" width="1920" height="1440"><img src="cid:b" width="1920" height="1440">${quote}`, { reply: true });
    assert.ok(!photos.layout.includes('text after a large blank gap'), JSON.stringify(photos.layout));
    // A real empty spacer still is one.
    const spacer = readHtml(`<p>Hello</p><div style="height:1400px"></div><p>${'unrelated words to fool a filter '.repeat(10)}</p>`);
    assert.ok(spacer.layout.includes('text after a large blank gap'));
    // Photos of one camera share a width, but they aren't strips of one picture (nor are big files).
    const photo = blank(600, 450);
    assert.equal(sliceGroup(Array.from({ length: 6 }, (_, i) => ({ name: `image00${i}.png`, content: photo, inline: true }))).length, 0);
    assert.equal(sliceGroup(Array.from({ length: 6 }, (_, i) => ({ name: `s${i}.png`, content: blank(600, 90), inline: true }))).length, 6, 'strips still are');
    // The whole email: an answer in a real conversation, with its earlier messages quoted: no picture-trick sign.
    const b = 'rel_r';
    const imgs = Array.from({ length: 6 }, (_, i) => `<img src="cid:r${i}@x" width="600">`).join('');
    const parts = Array.from({ length: 6 }, (_, i) => [`--${b}`, 'Content-Type: image/png', 'Content-Transfer-Encoding: base64', `Content-ID: <r${i}@x>`, `Content-Disposition: inline; filename="image00${i}.png"`, '', blank(600, 90).toString('base64'), '']).flat();
    const raw = Buffer.from(['From: Site Manager <site.manager@builder-firm.example>', `To: "Pat Fakewell" <${USER}>`, 'Subject: RE: Monthly report: east wing', 'Message-ID: <r2@builder-firm.example>',
        'In-Reply-To: <r1@maple-schools.example>', 'References: <r1@maple-schools.example>', 'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=builder-firm.example',
        'MIME-Version: 1.0', `Content-Type: multipart/related; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html; charset=utf-8', '', `<p>Here are 6 photos.</p>${imgs}${quote}`, '', ...parts, `--${b}--`, ''].join('\r\n'));
    const r = await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], threadSize: 2 });
    assert.ok(!r.signals.some(s => ['sliced-picture-body', 'hidden-filler'].includes(s.kind)), JSON.stringify(r.signals.map(s => [s.kind, s.weight])));
    // The outside sign names where it came from, not your own domain.
    assert.match(r.signals.find(s => s.kind === 'outside-org').text, /outside your organization \(from builder-firm\.example\)/);
});

test('(0.6.150) heavy work: two at a time, one at a time while the instance\'s memory is high', async () => {
    const { heavy, setMemoryLimit } = require('../src/engine/attachments');
    const peak = async () => {
        let now = 0, most = 0;
        const job = () => heavy(async () => { now++; most = Math.max(most, now); await new Promise(r => setTimeout(r, 20)); now--; });
        await Promise.all([job(), job(), job(), job()]);
        return most;
    };
    try {
        setMemoryLimit(1e15);                      // far from the limit
        assert.equal(await peak(), 2);
        setMemoryLimit(1);                         // over it
        assert.equal(await peak(), 1);
    } finally { setMemoryLimit(null); }
});

// 0.6.154: the picture reader's memory goes back only when it stops: while the instance is over its memory line it stops
// after each read (and is made again for the next picture); otherwise it stays for the next one.
test('the picture reader stops after a read while memory is high, and stays otherwise', async (t) => {
    const { setMemoryLimit } = require('../src/engine/attachments');
    t.after(async () => { setMemoryLimit(null); await ocr.stop(); });
    const png = fs.readFileSync(path.join(__dirname, 'fixtures', 'ocr-made-up.png'));
    setMemoryLimit(1e15);                                     // far from the line
    await ocr.textIn(png, { timeoutMs: 20000 });
    assert.equal(ocr.alive(), true, 'kept for the next picture');
    setMemoryLimit(1);                                        // over it
    const text = await ocr.textIn(png, { timeoutMs: 20000 });
    assert.ok(text.length > 0, 'the picture is still read');
    assert.equal(ocr.alive(), false, 'stopped after the read');
});
