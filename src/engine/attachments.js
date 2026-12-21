'use strict';
const crypto = require('crypto');
// Attachments and pictures, read in the service (0.5.34). Before, only their names and types were seen.
//
// - QR codes ("quishing": a QR code hides its link from every link check) in pictures (PNG, JPEG; attached,
//   or inline in the email), in PDFs and in Word, Excel and PowerPoint files. Each code's link is checked like
//   any link in the email (security services, phishing lists, site age, look-alikes).
// - Links in PDFs (link annotations and written-out addresses) and in Office files (hyperlinks).
// - Web pages and SVG pictures sent as files: a page asking for a password, a script that builds the page
//   from hidden data or sends the reader elsewhere ("HTML smuggling"), an SVG with a script or a form. Their
//   links are checked too.
// - The file itself: a double extension ("Invoice.pdf.html"), a program, script, shortcut or disk image, an
//   archive or PDF that needs a password (nothing can check inside), a document with macros.
//
// Nothing is stored: the files are read in memory and dropped; the record keeps what was found (a host, a
// sign), never a file. Limits keep a large or crafted file from costing much: LIMITS below, a time budget per
// email (LIMITS.budgetMs), and at most HEAVY_AT_ONCE files decoded at a time per instance. (0.6.7) What a decoded
// picture, PDF or Office file gave is remembered by its content (readMemo), so the same file isn't decoded again.
const LIMITS = {
    files: 12,                     // attachments and inline pictures read per email
    fileBytes: 15 * 1024 * 1024,   // a bigger file is skipped (Gmail allows 25 MB per email)
    pdfPages: 5,
    pdfImages: 12,
    imagePixels: 24e6,             // a bigger picture is skipped (24 megapixels)
    qrSide: 1600,                  // pictures are scaled down to this before looking for a QR code
    zipEntries: 400,
    zipBytes: 40 * 1024 * 1024,    // unpacked, for an Office file
    htmlBytes: 2 * 1024 * 1024,
    budgetMs: 10000,
    ocrPictures: 2,                // (0.6.85) pictures read for words per email (readPictures: the retraining export)
    ocrPicturesFull: 6,            // (0.6.191) with the full picture check (pictureChecks: 'full')
    adultPictures: 6,              // (0.6.192) pictures the adult-picture check looks at per email (adultPictures: true)
    adultSide: 100,                // (0.6.192) …at least this wide and high (icons and pixels aren't looked at)
    ocrMs: 4000,
    // (0.6.115) An email whose message is one picture cut into pieces (inline pictures of one width, stacked): put back
    // together and read for words as one picture, when there are at least sliceMin pieces, at most slicePixels in all.
    sliceMin: 3,
    // (0.6.122) 4 megapixels at most (a sliced invoice page is about 2): reading a 12-megapixel picture took about 600 MB,
    // and the retraining export (1 GB, several emails at a time) ran out of memory (HTTP 503).
    slicePixels: 4e6,
    // (0.6.122) A single picture is read for words only up to this size: a camera photo of 24 megapixels took more memory
    // than an instance has, and photos rarely carry a lure's words.
    ocrPixels: 8e6,
    // (0.6.118) A piece is a strip: no taller than slicesTall × its width, at most sliceBytes (photos of one camera share a
    // width too: 17 photos of a building site, a megabyte each, were taken for a cut-up picture).
    sliceTall: 0.5,
    sliceBytes: 400 * 1024,
    sliceOcrMs: 8000,
    // (0.6.179) What decoding one picture may take: a PNG's unpacked rows and its RGBA copy (a 16-bit 24-megapixel PNG took
    // about 500 MB), and jpeg-js's own limit for a JPEG.
    pngBytes: 80 * 1024 * 1024,
    jpegMemoryMb: 200
};
const HEAVY_AT_ONCE = 2;

let pdfjs = null;
const loadPdfjs = async () => (pdfjs = pdfjs || await import('pdfjs-dist/legacy/build/pdf.mjs'));

// At most HEAVY_AT_ONCE decodes at a time on this instance (memory: a 24-megapixel picture is ~100 MB). (0.6.150) One at a
// time while the instance uses more than MEMORY_HIGH of its memory limit (the container's, src/resources.js): a worker
// with 1 GiB reached 99% with two pictures being decoded beside the other emails' bytes, and Cloud Run stops an instance
// at 100%. Its emails wait their turn instead (each within its own time budget, as before).
const MEMORY_HIGH = 0.75;
let memLimit = null;
function memoryHigh() {
    if (memLimit === null) { try { memLimit = require('../resources').memoryLimit(); } catch (e) { memLimit = 0; } }
    return memLimit > 0 && process.memoryUsage.rss() > MEMORY_HIGH * memLimit;
}
const setMemoryLimit = (bytes) => { memLimit = bytes; };   // (tests)
let running = 0;
const waiting = [];
async function heavy(fn) {
    let turn = 0;
    while (running >= (memoryHigh() ? 1 : HEAVY_AT_ONCE)) await new Promise(r => (turn++ ? waiting.unshift(r) : waiting.push(r)));
    running++;
    try { return await fn(); } finally { running--; const next = waiting.shift(); if (next) next(); }
}

// (0.6.7) What a picture, PDF or Office file gave (its QR codes, links and signs), kept by its content's hash: the
// same logo in every newsletter, the same attachment in every copy of a campaign, is decoded once per instance
// (a large picture took up to seconds, holding up the instance's other emails). The same bytes always give the same
// answer; a file read only in part (the time budget ran out) isn't kept. The key also has the kind, the file's name
// and whether it is inline (the findings name the file); at most READ_MEMO_MAX, the least recently used dropped first.
const READ_MEMO_MAX = 2000;
const readMemo = new Map();
const memoKey = (kind, name, buf) => `${kind}|${name}|${crypto.createHash('sha256').update(buf).digest('hex')}`;
function memoGet(k) { const v = readMemo.get(k); if (v) { readMemo.delete(k); readMemo.set(k, v); } return v; }
function memoSet(k, calls) { if (readMemo.size >= READ_MEMO_MAX) readMemo.delete(readMemo.keys().next().value); readMemo.set(k, calls); }
// (0.6.102) A picture, PDF or Office file decoded: its calls (link, qr, sign, text), to be replayed on the email's out (and
// kept in readMemo). A text is kept to TEXT_MAX characters per call (the email keeps no more in all): a 15 MB Word
// document's text was kept whole in the memo, and a few such files filled the instance's memory.
async function decodeFile(kind, f, deadline) {
    const calls = [];
    const rec = { link: (...a) => calls.push(['link', a]), qr: (...a) => calls.push(['qr', a]), sign: (...a) => calls.push(['sign', a]), text: (x) => calls.push(['text', [String(x || '').slice(0, TEXT_MAX)]]) };
    if (kind === 'png' || kind === 'jpeg' || kind === 'gif') {
        const code = qrInImage(kind, f.content, { quick: !!f.quick });
        if (code) rec.qr(code, f.inline ? 'a QR code in a picture in the email' : `a QR code in ${f.name}`);
        else if (f.quick) calls.push(['glanced', []]);   // (0.6.189) only the quick look: read in full if the email turns out to need it
    } else if (kind === 'pdf') await readPdf(f, rec, deadline);
    else if (kind === 'office') readOffice(f, rec);
    return calls;
}

// (0.6.102) Decoding runs in worker threads (src/engine/attachment-worker.js), HEAVY_AT_ONCE at most, never on the
// instance's own event loop: a crafted file (a picture or document built to take hours or gigabytes) stalled every
// other email on the instance, and its retries stalled the next ones. A file still being read after WORKER_MS (or the
// email's time budget), or while the instance's memory grows by more than workerGrowthMb() while it reads, has its
// worker stopped: the file counts as unread, with a small sign. ATTACHMENTS_IN_WORKERS=0 decodes on the event loop.
// (0.6.106) Growth only, ATTACHMENT_MEMORY_GROWTH_MB (100 to 4000, default 400): the 900 MB total of 0.6.102 stopped every
// file on an instance already busy with other mail, and each such email got the "took too much memory" sign.
const WORKER_MS = 8000;
function workerGrowthMb() {
    const n = Number(process.env.ATTACHMENT_MEMORY_GROWTH_MB);
    return Number.isFinite(n) && n > 0 ? Math.min(4000, Math.max(100, n)) : 400;
}
const idleWorkers = [];
let jobIds = 1;
// (0.6.153) The readers alive (busy or idle), for Health → Resources: their JavaScript heaps (threadMemory).
const liveWorkers = new Set();
let threadMem = { count: 0, bytes: 0 }, threadMemReading = null;
function newWorker() {
    const { Worker } = require('worker_threads');
    const w = new Worker(require('path').join(__dirname, 'attachment-worker.js'), { resourceLimits: { maxOldGenerationSizeMb: 512 } });
    w.unref();
    liveWorkers.add(w);
    w.once('exit', () => liveWorkers.delete(w));
    return w;
}
// The readers' heaps as last read ({ count, bytes }), and a new reading started (each reader answers on its own thread).
const ocrAlive = () => { try { return require('./ocr').alive(); } catch (e) { return false; } };
function threadMemory() {
    if (!threadMemReading) {
        const ws = [...liveWorkers];
        threadMemReading = Promise.all(ws.map(w => (w.getHeapStatistics ? w.getHeapStatistics().then(h => h.total_heap_size || 0, () => 0) : Promise.resolve(0))))
            .then(sizes => { threadMem = { count: ws.length, bytes: sizes.reduce((a, b) => a + b, 0), ocr: ocrAlive() }; }, () => {})
            .finally(() => { threadMemReading = null; });
    }
    return threadMem;
}
function inWorker(job, timeoutMs) {
    return new Promise((resolve, reject) => {
        let w;
        try { w = idleWorkers.pop() || newWorker(); } catch (e) { reject(e); return; }
        const id = jobIds++, rss0 = process.memoryUsage.rss(), growth = workerGrowthMb() * 1048576;
        let done = false, timer = null, watch = null;
        const finish = (err, calls, keep) => {
            if (done) return;
            done = true; clearTimeout(timer); clearInterval(watch);
            w.off('message', onMessage); w.off('error', onError); w.off('exit', onExit);
            // (0.6.150) No idle reader kept while memory is high: a reader's memory goes back only when it stops.
            // (0.6.179) A reader that is stopped is waited for: its heavy() slot was given to the next file at once while the
            // stopped thread still held (and kept taking) its memory.
            let stopped = Promise.resolve();
            if (keep && idleWorkers.length < (memoryHigh() ? 0 : HEAVY_AT_ONCE)) { w.unref(); idleWorkers.push(w); } else stopped = w.terminate().catch(() => {});
            stopped.then(() => { if (err) reject(err); else resolve(calls); });
        };
        const onMessage = (m) => { if (m && m.id === id) finish(m.error ? new Error(m.error) : null, m.calls, true); };
        const onError = (e) => finish(e, null, false);
        const onExit = () => finish(new Error('the reader stopped'), null, false);
        timer = setTimeout(() => finish(Object.assign(new Error('took too long'), { stalled: 'time' }), null, false), Math.max(500, timeoutMs));
        watch = setInterval(() => {
            const rss = process.memoryUsage.rss();
            if (rss - rss0 > growth) finish(Object.assign(new Error('took too much memory'), { stalled: 'memory' }), null, false);
        }, 50);
        w.on('message', onMessage); w.on('error', onError); w.on('exit', onExit);
        w.ref();
        if (job.pieces) {
            // (0.6.150) A picture cut into pieces, put back together there (stitch): copies of the pieces handed over.
            const pieces = job.pieces.map(p => ({ kind: p.kind, width: p.width, height: p.height, content: new Uint8Array(p.f.content) }));
            w.postMessage({ id, kind: 'stitch', deadline: job.deadline, pieces }, pieces.map(p => p.content.buffer));
            return;
        }
        const content = new Uint8Array(job.content);   // a copy, handed over to the worker
        w.postMessage({ id, kind: job.kind, name: job.name, inline: job.inline, quick: !!job.quick, deadline: job.deadline, content }, [content.buffer]);
    });
}
const inWorkers = () => process.env.ATTACHMENTS_IN_WORKERS !== '0';

const extOf = (name) => (/\.([a-z0-9]{1,8})$/i.exec(String(name || '')) || [])[1]?.toLowerCase() || '';
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } };
const RISKY_EXT = new Set(['exe', 'scr', 'com', 'pif', 'lnk', 'iso', 'img', 'vhd', 'vhdx', 'hta', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'ps1', 'bat', 'cmd', 'msi', 'msix', 'jar', 'cpl', 'reg', 'xll', 'iqy', 'one', 'url', 'appx', 'application', 'msc', 'library-ms', 'search-ms']);
const PAGE_EXT = new Set(['html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml']);
const DOC_EXT = new Set(['pdf', 'doc', 'docx', 'docm', 'xls', 'xlsx', 'xlsm', 'ppt', 'pptx', 'pptm', 'txt', 'rtf', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'zip', 'odt', 'eml']);

// (0.6.102) Whether a file's start (lower-case, at most 2 KB) is an SVG picture: an XML declaration and comments, then
// <svg. Read in one pass: a pattern with a repeated comment group took exponential time on a file of many comments not
// followed by <svg, and stalled the instance.
function startsAsSvg(head) {
    let h = String(head || '');
    if (h.startsWith('<?xml')) { const e = h.indexOf('>'); if (e < 0) return false; h = h.slice(e + 1).trimStart(); }
    for (let n = 0; n < 64 && h.startsWith('<!--'); n++) { const e = h.indexOf('-->', 4); if (e < 0) return false; h = h.slice(e + 3).trimStart(); }
    return /^<svg[\s>]/.test(h);
}

// What a file is, by its content first (a name can lie), then its type and name.
// (0.6.217) Also a program by its content (an EXE or DLL renamed "invoice.pdf": the MZ header and its PE record, or ELF
// and Mach-O magic) and an old-format Office file (OLE, the D0 CF 11 E0 header: .doc, .xls, .ppt, .msg), whose macros
// src/file-inspect.js already read for Inspect but the scanning never saw. And every macro-capable Office ending (.dotm,
// .xltm, .potm, .ppsm, .xlsb and the rest) opens as an Office file, not a plain zip, so its vbaProject.bin is seen.
const OFFICE_ZIP_EXT = ['docx', 'docm', 'dotx', 'dotm', 'xlsx', 'xlsm', 'xltx', 'xltm', 'xlsb', 'pptx', 'pptm', 'potx', 'potm', 'ppsx', 'ppsm'];
function kindOf(f) {
    const b = f.content || Buffer.alloc(0), type = String(f.type || '').toLowerCase(), ext = extOf(f.name);
    if (b.length >= 8 && b.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
    if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
    if (b.slice(0, 5).toString('latin1') === '%PDF-') return 'pdf';
    if (b.length >= 6 && /^GIF8[79]a$/.test(b.slice(0, 6).toString('latin1'))) return 'gif';   // (0.6.275) read for QR codes
    // A Windows program: MZ, confirmed by its PE record or the DOS stub's words (a text that merely starts "MZ" isn't one).
    if (b.length >= 64 && b[0] === 0x4d && b[1] === 0x5a) {
        const pe = b.readUInt32LE(60);
        if ((pe > 0 && pe + 4 <= b.length && b.slice(pe, pe + 4).toString('latin1') === 'PE\0\0') || b.includes('This program cannot be run in DOS mode')) return 'program';
    }
    if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'program';   // ELF
    if (b.length >= 4 && [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe]].some(s => s.every((x, i) => b[i] === x))) return 'program';   // Mach-O
    if (b.length >= 8 && b.slice(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))) return 'ole';
    const head = b.slice(0, 2048).toString('utf8').replace(/^﻿/, '').trimStart().toLowerCase();
    if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) return OFFICE_ZIP_EXT.includes(ext) ? 'office' : 'zip';
    // (0.6.284) The other archives, by their first bytes: RAR (4 and 5), 7-Zip, Windows cabinet, ACE, ARJ, LZH; gzip and tar
    // only for the name of what they hold (DMARC reports come as .gz).
    const odd = archiveKind(b);
    if (odd) return odd;
    if (type === 'image/svg+xml' || ext === 'svg' || startsAsSvg(head)) return 'svg';
    if (type === 'text/html' || PAGE_EXT.has(ext) || /^(<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<form[\s>])/.test(head)) return 'html';
    if (type === 'application/pdf' || ext === 'pdf') return 'pdf';
    // (0.6.275) A calendar invitation (.ics, text/calendar): its description, location and links are read.
    if (type === 'text/calendar' || type === 'application/ics' || ext === 'ics' || ext === 'ical' || /^begin:vcalendar\b/.test(head)) return 'calendar';
    return 'other';
}

// A QR code in a picture's pixels (RGBA), or null. Big pictures are scaled down first (nearest pixel, made
// opaque; codes survive it). Its text is kept to 4,096 characters.
function qrIn(rgba, width, height) {
    const jsQR = require('jsqr');
    const scale = Math.max(width, height) > LIMITS.qrSide ? LIMITS.qrSide / Math.max(width, height) : 1;
    let data = rgba, w = width, h = height;
    if (scale < 1) {
        w = Math.max(1, Math.round(width * scale)); h = Math.max(1, Math.round(height * scale));
        data = new Uint8ClampedArray(w * h * 4);
        for (let y = 0; y < h; y++) {
            const sy = Math.min(height - 1, Math.floor(y / scale));
            for (let x = 0; x < w; x++) {
                const sx = Math.min(width - 1, Math.floor(x / scale)), s = (sy * width + sx) * 4, d = (y * w + x) * 4;
                data[d] = rgba[s]; data[d + 1] = rgba[s + 1]; data[d + 2] = rgba[s + 2]; data[d + 3] = 255;
            }
        }
    }
    const code = jsQR(data instanceof Uint8ClampedArray ? data : new Uint8ClampedArray(data), w, h, { inversionAttempts: 'attemptBoth' });
    return code && code.data ? String(code.data).slice(0, 4096) : null;
}
// (0.6.189) The quick look for a QR code (qrLikely): about a twentieth of qrIn's work. Every QR code has three finder
// patterns, squares that read dark, light, dark, light, dark in the ratio 1:1:3:1:1 along any line through their centre,
// at three corners of a square. The picture is scaled as qrIn scales it, made black and white by the mean of each 8-pixel
// block's neighbourhood, and searched row by row for that ratio, confirmed down the column; the centres found are grouped,
// and a code is likely when three of the same module size sit at the corners of a right angle (two equal sides at least 14
// modules long, the third about 1.41 times as long). Both ways round (dark on light, light on dark), as qrIn reads them.
// Tolerant on purpose: a false "likely" costs only the full read (qrIn), a missed code a link unchecked.
const QUICK_BLOCK = 8;
function qrLikely(rgba, width, height) {
    const scale = Math.max(width, height) > LIMITS.qrSide ? LIMITS.qrSide / Math.max(width, height) : 1;
    const w = Math.max(1, Math.round(width * scale)), h = Math.max(1, Math.round(height * scale));
    if (w < 21 || h < 21) return false;
    const grey = new Uint8Array(w * h);
    for (let y = 0; y < h; y++) {
        const sy = scale < 1 ? Math.min(height - 1, Math.floor(y / scale)) : y;
        for (let x = 0; x < w; x++) {
            const sx = scale < 1 ? Math.min(width - 1, Math.floor(x / scale)) : x, i = (sy * width + sx) * 4;
            const a = rgba[i + 3] === undefined ? 255 : rgba[i + 3];
            // Transparent pixels read as white (as a mail reader shows them on a white page).
            grey[y * w + x] = ((rgba[i] * 77 + rgba[i + 1] * 150 + rgba[i + 2] * 29) * a + 255 * 256 * (255 - a)) / (256 * 255);
        }
    }
    // Each block's mean, then each block's threshold: the mean of its 5 by 5 blocks around it.
    const bw = Math.ceil(w / QUICK_BLOCK), bh = Math.ceil(h / QUICK_BLOCK), mean = new Float32Array(bw * bh), thr = new Float32Array(bw * bh);
    for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
        let sum = 0, n = 0;
        for (let y = by * QUICK_BLOCK; y < Math.min(h, (by + 1) * QUICK_BLOCK); y++) for (let x = bx * QUICK_BLOCK; x < Math.min(w, (bx + 1) * QUICK_BLOCK); x++) { sum += grey[y * w + x]; n++; }
        mean[by * bw + bx] = sum / n;
    }
    for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
        let sum = 0, n = 0;
        for (let yy = Math.max(0, by - 2); yy <= Math.min(bh - 1, by + 2); yy++) for (let xx = Math.max(0, bx - 2); xx <= Math.min(bw - 1, bx + 2); xx++) { sum += mean[yy * bw + xx]; n++; }
        thr[by * bw + bx] = sum / n;
    }
    const dark = new Uint8Array(w * h);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) dark[y * w + x] = grey[y * w + x] < thr[((y / QUICK_BLOCK) | 0) * bw + ((x / QUICK_BLOCK) | 0)] ? 1 : 0;
    const ratioOk = (r) => {
        const total = r[0] + r[1] + r[2] + r[3] + r[4];
        if (total < 7) return 0;
        const u = total / 7, t = u * 0.75;
        return Math.abs(r[0] - u) < t && Math.abs(r[1] - u) < t && Math.abs(r[3] - u) < t && Math.abs(r[4] - u) < t && Math.abs(r[2] - 3 * u) < 2 * t ? u : 0;
    };
    for (const inv of [0, 1]) {
        const on = (x, y) => (dark[y * w + x] ^ inv) === 1;
        const centres = [];
        const vertical = (cx, cy) => {
            if (!on(cx, cy)) return 0;
            let a = cy; while (a > 0 && on(cx, a - 1)) a--;
            let b = cy; while (b < h - 1 && on(cx, b + 1)) b++;
            let y = a - 1, l1 = 0; while (y >= 0 && !on(cx, y)) { l1++; y--; }
            let d1 = 0; while (y >= 0 && on(cx, y)) { d1++; y--; }
            y = b + 1; let l2 = 0; while (y < h && !on(cx, y)) { l2++; y++; }
            let d2 = 0; while (y < h && on(cx, y)) { d2++; y++; }
            return ratioOk([d1, l1, b - a + 1, l2, d2]) ? (a + b) / 2 : 0;
        };
        for (let y = 0; y < h; y++) {
            // The runs along the row: [dark, light, dark, light, dark], each a length.
            const runs = [];
            let x = 0;
            while (x < w && !on(x, y)) x++;
            while (x < w) {
                const d = on(x, y);
                let n = 0; while (x < w && on(x, y) === d) { n++; x++; }
                runs.push(n);
                if (runs.length >= 5 && runs.length % 2 === 1) {
                    const r = runs.slice(-5), u = ratioOk(r);
                    if (u) {
                        const cx = Math.round(x - r[4] - r[3] - r[2] / 2);
                        const cy = vertical(Math.min(w - 1, Math.max(0, cx)), y);
                        if (cy) {
                            const near = centres.find(c => Math.abs(c.x - cx) < 2 * c.u && Math.abs(c.y - cy) < 2 * c.u && u / c.u < 1.6 && c.u / u < 1.6);
                            if (near) { near.x = (near.x * near.n + cx) / (near.n + 1); near.y = (near.y * near.n + cy) / (near.n + 1); near.u = (near.u * near.n + u) / (near.n + 1); near.n++; }
                            else if (centres.length < 400) centres.push({ x: cx, y: cy, u, n: 1 });
                        }
                    }
                }
            }
        }
        // A real finder pattern's centre square is 3 modules tall: confirmed on about as many rows (scattered noise isn't).
        const firm = centres.filter(c => c.n >= Math.max(2, Math.floor(c.u)));
        for (let i = 0; i < firm.length; i++) for (let j = i + 1; j < firm.length; j++) for (let k = j + 1; k < firm.length; k++) {
            const p = [firm[i], firm[j], firm[k]], u = (p[0].u + p[1].u + p[2].u) / 3;
            if (p.some(c => c.u / u > 1.5 || u / c.u > 1.5)) continue;
            const d = [[0, 1], [0, 2], [1, 2]].map(([a, b]) => Math.hypot(p[a].x - p[b].x, p[a].y - p[b].y)).sort((a, b) => a - b);
            if (d[0] < 12 * u) continue;
            if (d[1] / d[0] > 1.25) continue;
            const hyp = Math.hypot(d[0], d[1]);
            if (Math.abs(d[2] - hyp) / hyp < 0.2) return true;
        }
    }
    return false;
}
// (0.6.192) The adult-picture check's score of one picture (0 to 1), or null when it can't be read; the same picture (a
// logo in every newsletter) is scored once an instance (by its SHA-256, the last 500 kept).
const adultMemo = new Map();
function adultWorthReading(kind, buf) {
    const d = pictureSize(kind, buf);
    return !!d && d.width >= LIMITS.adultSide && d.height >= LIMITS.adultSide && d.width * d.height <= LIMITS.imagePixels;
}
async function adultScore(kind, buf) {
    const AP = require('./adult-pictures');
    if (!AP.available()) return null;
    const key = require('crypto').createHash('sha256').update(buf).digest('hex');
    if (adultMemo.has(key)) return adultMemo.get(key);
    const score = await heavy(async () => {
        try { const img = decodeImage(kind, buf); return img ? await AP.scoreOf(img.data, img.width, img.height) : null; } catch (e) { return null; }
    });
    if (adultMemo.size >= 500) adultMemo.delete(adultMemo.keys().next().value);
    adultMemo.set(key, score);
    return score;
}
// PNG or JPEG → { width, height, data: RGBA }; jpeg-js refuses a picture over LIMITS.imagePixels itself.
function decodeImage(kind, buf) {
    if (kind === 'png') {
        // (0.6.102) Its size from the header first: a small file can declare a 20,000 by 20,000 picture, and pngjs
        // allocated it before the size was checked (an interlaced one is also unpacked with no limit: skipped).
        // (0.6.179) Its size from the whole file's chunks (pngInfo): pngjs takes the last of several size headers, and a 1.5 MB
        // file whose second one said 20,000 by 20,000 took 1.3 GB (an instance has 1.5). And the memory decoding takes.
        const info = pngInfo(buf);
        if (!info || info.interlace || info.width * info.height > LIMITS.imagePixels || info.bytes > LIMITS.pngBytes) return null;
        const p = require('pngjs').PNG.sync.read(buf);
        if (p.width !== info.width || p.height !== info.height) return null;
        return { width: p.width, height: p.height, data: p.data };
    }
    if (kind === 'jpeg') return require('jpeg-js').decode(buf, { useTArray: true, formatAsRGBA: true, maxResolutionInMP: LIMITS.imagePixels / 1e6, maxMemoryUsageInMB: LIMITS.jpegMemoryMb });
    if (kind === 'gif') return require('./gif').decodeGif(buf, LIMITS.imagePixels);   // (0.6.275) its first frame
    return null;
}
function qrInImage(kind, buf, { quick = false } = {}) {
    const img = decodeImage(kind, buf);
    if (!img || img.width * img.height > LIMITS.imagePixels) return null;
    // (0.6.189) quick: read in full only when the quick look finds a code's three corner squares.
    if (quick && !qrLikely(img.data, img.width, img.height)) return null;
    return qrIn(img.data, img.width, img.height);
}

// A pdf.js image (kind 1: 1-bit grey, 2: RGB, 3: RGBA) as RGBA.
function pdfImageRgba(im) {
    const n = im.width * im.height;
    if (!im.data || !n || n > LIMITS.imagePixels) return null;
    if (im.kind === 3) return im.data;
    const out = new Uint8ClampedArray(n * 4);
    if (im.kind === 2) { for (let j = 0, k = 0; k < out.length; j += 3, k += 4) { out[k] = im.data[j]; out[k + 1] = im.data[j + 1]; out[k + 2] = im.data[j + 2]; out[k + 3] = 255; } return out; }
    if (im.kind === 1) {
        const rowBytes = (im.width + 7) >> 3;
        for (let y = 0; y < im.height; y++) for (let x = 0; x < im.width; x++) {
            const v = (im.data[y * rowBytes + (x >> 3)] >> (7 - (x & 7))) & 1 ? 255 : 0, k = (y * im.width + x) * 4;
            out[k] = out[k + 1] = out[k + 2] = v; out[k + 3] = 255;
        }
        return out;
    }
    return null;
}

const URL_IN_TEXT = /\bhttps?:\/\/[^\s<>"'()\\]{4,2000}/gi;

// A PDF: whether it needs a password, a script in it, then its first LIMITS.pdfPages pages (until the deadline):
// link annotations, addresses written in its text, and QR codes in up to LIMITS.pdfImages pictures a page.
async function readPdf(f, out, deadline) {
    const lib = await loadPdfjs();
    let pdf;
    try {
        pdf = await lib.getDocument({ data: new Uint8Array(f.content), isEvalSupported: false, disableFontFace: true, useSystemFonts: false, verbosity: 0, stopAtErrors: false, maxImageSize: LIMITS.imagePixels }).promise;   // (0.6.102) pictures over the limit aren't decoded
    } catch (e) {
        if (e && e.name === 'PasswordException') out.sign('encrypted-pdf', 2, `The PDF ${f.name} needs a password to open, so nothing inside it can be checked. Sending the password in the email is a way to get malware or a phishing page past filters.`);
        return;
    }
    try {
        // JavaScript in a PDF (opening, or a document action): rare in a real one.
        let js = null;
        try { js = await pdf.getJSActions(); } catch (e) { js = null; }
        if (js && Object.keys(js).length) out.sign('pdf-script', 2, `The PDF ${f.name} runs a script when it is opened.`);
        for (let n = 1; n <= Math.min(pdf.numPages, LIMITS.pdfPages) && Date.now() < deadline; n++) {
            const page = await pdf.getPage(n);
            for (const a of await page.getAnnotations().catch(() => [])) if (a && a.url) out.link(a.url, `a link in ${f.name}`);
            const text = await page.getTextContent().catch(() => ({ items: [] }));
            const words = text.items.map(i => i.str || '').join(' ');
            for (const m of words.match(URL_IN_TEXT) || []) out.link(m, `an address written in ${f.name}`);
            out.text(words);
            const ops = await page.getOperatorList().catch(() => null);
            if (!ops) continue;
            let images = 0;
            for (let i = 0; i < ops.fnArray.length && images < LIMITS.pdfImages && Date.now() < deadline; i++) {
                const fn = ops.fnArray[i];
                let im = null;
                if (fn === lib.OPS.paintImageXObject) {
                    const name = ops.argsArray[i][0];
                    // (pdf.js: a page's own images, or shared ones, named "g_…")
                    const objs = String(name).startsWith('g_') ? page.commonObjs : page.objs;
                    im = await new Promise((res) => { const t = setTimeout(() => res(null), 3000); try { objs.get(name, (v) => { clearTimeout(t); res(v); }); } catch (e) { clearTimeout(t); res(null); } });
                } else if (fn === lib.OPS.paintInlineImageXObject) im = ops.argsArray[i][0];
                if (!im) continue;
                images++;
                const rgba = pdfImageRgba(im);
                const code = rgba ? qrIn(rgba, im.width, im.height) : null;
                if (code) out.qr(code, `a QR code in ${f.name} (page ${n})`);
            }
        }
    } finally { try { await pdf.destroy(); } catch (e) { /* gone */ } }
}

// (0.6.85) The words of an Office XML part: its text runs (Word's w:t, PowerPoint's a:t, Excel's shared strings' t), a
// paragraph or a cell a line.
const XML_ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const XML_TEXT_MAX = 20000;
// (0.6.102) Read in one pass (indexOf), at most XML_TEXT_MAX characters: patterns over the whole part took time growing
// with the square of its length on a part of many "<", and a 15 KB file stalled the instance for hours.
function xmlText(xml) {
    const s = String(xml || '');
    let out = '', i = 0, inRun = false;
    while (i < s.length && out.length < XML_TEXT_MAX) {
        const lt = s.indexOf('<', i);
        const end = lt < 0 ? s.length : lt;
        if (inRun && end > i) out += s.slice(i, Math.min(end, i + XML_TEXT_MAX));
        if (lt < 0) break;
        const gt = s.indexOf('>', lt + 1);
        if (gt < 0) break;
        const tag = s.slice(lt + 1, Math.min(gt, lt + 256));
        const close = tag[0] === '/';
        const name = (close ? tag.slice(1) : tag).split(/[\s/]/)[0];
        if (name === 'w:t' || name === 'a:t' || name === 't') inRun = !close && !s.slice(lt, gt + 1).endsWith('/>');
        else if (close && (name === 'w:p' || name === 'a:p' || name === 'si')) out += '\n';
        else if (!close && (name === 'w:tab' || name === 'w:br')) out += ' ';
        i = gt + 1;
    }
    return out.slice(0, XML_TEXT_MAX).replace(/&(amp|lt|gt|quot|apos);/g, (m, e) => XML_ENTITIES[e]).replace(/&#(\d{1,7});/g, (m, n) => String.fromCodePoint(Math.min(Number(n), 0x10FFFF)))
        .replace(/[^\S\n]+/g, ' ').replace(/\n[^\S\n]*(?:\n[^\S\n]*)+/g, '\n').trim();
}

// (0.6.102) The external hyperlinks of an Office relationship file, read in one pass (at most 1 MB: real ones are a
// few KB). A pattern over the whole file rescanned it from every "<Relationship" with no ">" after it.
function relsLinks(xml) {
    const s = String(xml || '').slice(0, 1024 * 1024), out = [];
    for (let i = s.indexOf('<Relationship'); i >= 0 && out.length < 200; i = s.indexOf('<Relationship', i + 1)) {
        const gt = s.indexOf('>', i);
        if (gt < 0) break;
        const tag = s.slice(i, Math.min(gt + 1, i + 8192));
        if (!/^<Relationship\b/.test(tag) || !/TargetMode="External"/i.test(tag)) continue;
        const target = (/Target="([^"]+)"/i.exec(tag) || [])[1];
        if (target && /^https?:/i.test(target)) out.push(target.replace(/&amp;/g, '&'));
    }
    return out;
}

// (0.6.102) Whether a zip's own directory record is sound enough to unpack: fflate loops over the entry count it
// states (a zip64 record can state 4 billion), so a file stating more than ZIP_DECLARED_MAX entries, a zip64 record
// (an Office file under the size limit never needs one) or a directory outside the file isn't unpacked.
const ZIP_DECLARED_MAX = 5000;
function zipDirectoryOk(b) {
    if (!b || b.length < 22) return false;
    for (let i = b.length - 22, min = Math.max(0, b.length - 65557); i >= min; i--) {
        if (b.readUInt32LE(i) !== 0x06054b50) continue;
        const count = b.readUInt16LE(i + 10), size = b.readUInt32LE(i + 12), offset = b.readUInt32LE(i + 16);
        if (count === 0xffff || size === 0xffffffff || offset === 0xffffffff) return false;
        if (i >= 20 && b.readUInt32LE(i - 20) === 0x07064b50) return false;
        return count <= ZIP_DECLARED_MAX && offset + size <= i;
    }
    return false;
}

// An Office file (a zip): macros (vbaProject.bin, or a .docm/.xlsm/.pptm name), and only what can hold a link or a
// QR code is unpacked: the relationship files (external hyperlinks), Word's document.xml (HYPERLINK fields) and the
// pictures in its media folder. At most LIMITS.zipEntries entries and LIMITS.zipBytes unpacked.
function readOffice(f, out) {
    const { unzipSync } = require('fflate');
    let total = 0, count = 0, macros = false;
    // (0.6.85) and the words: Word's document, Excel's shared strings, PowerPoint's slides (for the AI's next input format)
    const want = (n) => /(^|\/)_rels\/[^/]*\.rels$/.test(n) || /^word\/document\.xml$/.test(n) || /^(word|xl|ppt)\/media\/[^/]+\.(png|jpe?g)$/i.test(n) || /^xl\/sharedStrings\.xml$/.test(n) || /^ppt\/slides\/slide\d{1,3}\.xml$/.test(n);
    let files;
    if (!zipDirectoryOk(Buffer.from(f.content))) return;
    try {
        files = unzipSync(new Uint8Array(f.content), { filter: (e) => {
            count++;
            if (/vbaProject\.bin$/i.test(e.name)) macros = true;
            if (count > LIMITS.zipEntries || !want(e.name)) return false;
            total += e.originalSize || 0;
            return total <= LIMITS.zipBytes && (e.originalSize || 0) <= LIMITS.fileBytes;
        } });
    } catch (e) { return; }
    if (macros || /m$/.test(extOf(f.name))) out.sign('macro-document', 2, `The file ${f.name} has macros (programs inside a document): a common way to deliver malware.`);
    for (const [name, data] of Object.entries(files)) {
        if (/\.rels$/.test(name)) {
            for (const u of relsLinks(Buffer.from(data).toString('utf8'))) out.link(u, `a link in ${f.name}`);
        } else if (/document\.xml$/.test(name)) {
            const xml = Buffer.from(data).toString('utf8');
            for (const m of xml.matchAll(/HYPERLINK\s+(?:&quot;|")(https?:[^"&]+)/gi)) out.link(m[1], `a link in ${f.name}`);
            out.text(xmlText(xml));
        } else if (/\.xml$/.test(name)) {
            out.text(xmlText(Buffer.from(data).toString('utf8')));
        } else {
            const kind = /\.png$/i.test(name) ? 'png' : 'jpeg';
            try { const code = qrInImage(kind, Buffer.from(data)); if (code) out.qr(code, `a QR code in ${f.name}`); } catch (e) { /* not a picture */ }
        }
    }
}

// A web page or SVG sent as a file: its forms, scripts, redirects and links.
function readPage(f, out, svg) {
    const htmlparser2 = require('htmlparser2');
    const text = f.content.slice(0, LIMITS.htmlBytes).toString('utf8');
    let password = false, form = false, script = '', active = false, redirect = null, inScript = false;
    const parser = new htmlparser2.Parser({
        onopentag(name, attrs) {
            const n = name.toLowerCase();
            const href = attrs.href || attrs['xlink:href'] || '';
            if (n === 'form') { form = true; if (attrs.action) out.link(attrs.action, `the form in ${f.name}`); }
            if (n === 'input' && String(attrs.type || '').toLowerCase() === 'password') password = true;
            if (n === 'a' && /^https?:/i.test(href)) out.link(href, `a link in ${f.name}`);
            if ((n === 'iframe' || n === 'embed' || n === 'object') && /^https?:/i.test(attrs.src || attrs.data || '')) out.link(attrs.src || attrs.data, `a frame in ${f.name}`);
            if (n === 'meta' && /refresh/i.test(attrs['http-equiv'] || '')) { const u = (/url\s*=\s*['"]?([^'";\s]+)/i.exec(attrs.content || '') || [])[1]; if (u) { redirect = u; out.link(u, `the redirect in ${f.name}`); } }
            if (svg && (n === 'script' || n === 'foreignobject' || Object.keys(attrs).some(a => /^on[a-z]+$/i.test(a)))) active = true;
            // (0.6.275) A link in an SVG that runs code or opens hidden content (javascript:, data:): as active as a script.
            if (svg && /^\s*(?:javascript|data|vbscript):/i.test(String(href).replace(/[\t\n\r]/g, ''))) active = true;
        },
        ontext(t) { if (inScript && script.length < 400000) script += t.slice(0, 200000); },
        onopentagname(name) { inScript = name.toLowerCase() === 'script'; },
        onclosetag(name) { if (name.toLowerCase() === 'script') inScript = false; }
    }, { decodeEntities: true, lowerCaseTags: true, xmlMode: false });
    parser.write(text); parser.end();
    for (const m of script.match(URL_IN_TEXT) || []) out.link(m, `a script in ${f.name}`);
    // A script that builds the page from hidden data, or sends the reader elsewhere.
    const builds = /\b(atob|unescape|fromCharCode|decodeURIComponent)\s*\(|document\.write\s*\(|\.innerHTML\s*=|new\s+Blob\s*\(|createObjectURL/.test(script) || /[A-Za-z0-9+/=]{2000,}/.test(script);
    const sends = /\b(window\.|document\.|self\.|top\.)?location(\.href)?\s*=|location\.(replace|assign)\s*\(|window\.open\s*\(/.test(script);
    const name = f.name || (svg ? 'an SVG picture' : 'a web page');
    if (svg) {
        if (active || form || password) out.sign('svg-active', 4, `The SVG picture ${name} contains a script or a form: real pictures don't. Opening it can show a sign-in page or send the reader to one.`);
    } else if (password) {
        out.sign('attachment-login-form', 5, `The attached web page ${name} asks for a password. A sign-in page sent as a file is a phishing trick: it never comes from a real sign-in.`);
    } else if (builds || sends || redirect) {
        out.sign('attachment-script', 4, `The attached web page ${name} ${builds ? 'builds itself from hidden data when opened' : 'sends whoever opens it to another site'}: a way to sneak a phishing page past filters.`);
    } else out.sign('html-attachment', 1, `A web page sent as a file (${name}): unusual in real mail.`);
}

// (0.6.275) A calendar invitation (RFC 5545): the event's summary, description and location are read as the attachment's
// text, and every web address in them (and its URL, ATTACH and the HTML description's links) as its links. An invitation's
// description is where QR-code and sign-in lures now hide: before, an .ics file was never read.
function readCalendar(f, out) {
    const text = f.content.slice(0, LIMITS.htmlBytes).toString('utf8').replace(/\r?\n[ \t]/g, '');
    const unescape = (v) => String(v || '').replace(/\\[nN]/g, '\n').replace(/\\([,;\\])/g, '$1');
    const words = [];
    for (const line of text.split(/\r?\n/)) {
        const m = /^([A-Z-]+)(?:;[^:]*)?:(.*)$/i.exec(line);
        if (!m) continue;
        const prop = m[1].toUpperCase(), value = unescape(m[2]);
        if (prop === 'SUMMARY' || prop === 'DESCRIPTION' || prop === 'LOCATION' || prop === 'COMMENT') {
            words.push(value.slice(0, 4000));
            for (const u of value.match(URL_IN_TEXT) || []) out.link(u, `the invitation ${f.name}`);
        } else if (prop === 'URL' || prop === 'ATTACH' || prop === 'CONFERENCE') {
            if (/^https?:/i.test(value.trim())) out.link(value.trim(), `the invitation ${f.name}`);
        } else if (prop === 'X-ALT-DESC') {
            for (const h of value.match(/href\s*=\s*["']?(https?:[^"'\s>]+)/gi) || []) out.link(h.replace(/^href\s*=\s*["']?/i, ''), `the invitation ${f.name}`);
        }
    }
    if (words.length) out.text(words.join('\n').replace(/<[^>]+>/g, ' ').slice(0, 6000));
}

// A plain zip: entries that need a password, and what is inside (no unpacking). The bytes are scanned for the
// central directory's entries (signature PK\1\2): bit 0 of the flags at +8 is "encrypted", the name's length is
// at +28 and the name at +46.
function readZip(f, out) {
    const b = f.content;
    let encrypted = false, risky = null, seen = 0;
    for (let i = 0; i + 46 <= b.length && seen < LIMITS.zipEntries; i++) {
        if (b.readUInt32LE(i) !== 0x02014b50) continue;   // central directory entry
        seen++;
        if (b.readUInt16LE(i + 8) & 1) encrypted = true;
        const nameLen = b.readUInt16LE(i + 28);
        const inner = b.slice(i + 46, i + 46 + nameLen).toString('utf8');
        const ext = extOf(inner);
        if (!risky && (RISKY_EXT.has(ext) || PAGE_EXT.has(ext))) risky = inner.split('/').pop();
        i += 45 + nameLen;
    }
    if (encrypted) out.sign('encrypted-archive', 2, `The archive ${f.name} needs a password, so nothing inside it can be checked: a common way to get malware past filters.`);
    if (risky) out.sign('archive-risky-file', 3, `The archive ${f.name} holds ${risky}, a program, script or web page.`);
}

// (0.6.284) Archives other than zip. RAR, 7-Zip, cabinet, ACE, ARJ and LZH files are what malware campaigns send when zip
// files are read by filters: none came in the district's 44,851 emails replayed (2026-12-21), gzip files (DMARC reports)
// did. Their first bytes say which (archiveKind); the names inside are read where the format keeps them plain (RAR 4 and 5
// unless the headers are encrypted, cabinet, gzip's stored name, tar), never unpacked.
const ODD_ARCHIVES = new Set(['rar', '7z', 'cab', 'ace', 'arj', 'lzh']);
const ODD_ARCHIVE_EXT = new Set(['rar', '7z', 'cab', 'ace', 'arj', 'lzh', 'lha', 'alz', 'egg', 'r00', 'r01', 'uue', 'xxe']);
const ARCHIVE_NAMES = { rar: 'RAR', '7z': '7-Zip', cab: 'cabinet', ace: 'ACE', arj: 'ARJ', lzh: 'LZH', gzip: 'gzip', tar: 'tar' };
function archiveKind(b) {
    const at = (o, s) => b.length >= o + s.length && b.slice(o, o + s.length).toString('latin1') === s;
    if (at(0, 'Rar!\x1a\x07')) return 'rar';
    if (b.length >= 6 && [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c].every((x, i) => b[i] === x)) return '7z';
    if (at(0, 'MSCF') && b.length >= 36 && b.readUInt32LE(4) === 0) return 'cab';
    if (at(7, '**ACE**')) return 'ace';
    if (b.length >= 10 && b[0] === 0x60 && b[1] === 0xea && b.readUInt16LE(2) > 0 && b.readUInt16LE(2) <= 2600) return 'arj';
    if (b.length >= 7 && /^-lh[0-7d]-$/.test(b.slice(2, 7).toString('latin1'))) return 'lzh';
    if (b.length >= 10 && b[0] === 0x1f && b[1] === 0x8b && b[2] === 8) return 'gzip';
    if (at(257, 'ustar')) return 'tar';
    return null;
}
// RAR 5's numbers: 7 bits a byte, the high bit saying another byte follows. [value, next offset] or null.
function vint(b, i) {
    let v = 0, mul = 1;
    for (let k = 0; k < 10 && i < b.length; k++, i++) {
        v += (b[i] & 0x7f) * mul; mul *= 128;
        if (!(b[i] & 0x80)) return [v, i + 1];
    }
    return null;
}
// The names an archive's headers give, as far as they can be read: { names, encrypted }.
function archiveNames(b, kind) {
    const names = [], max = LIMITS.zipEntries;
    let encrypted = false;
    try {
        if (kind === 'rar' && b[6] === 0x01 && b[7] === 0x00) {
            // RAR 5: blocks of CRC32, header size, type, flags, [extra size], [data size], then the type's fields.
            let i = 8;
            while (i + 7 < b.length && names.length < max) {
                const hs = vint(b, i + 4); if (!hs) break;
                const start = hs[1], end = start + hs[0];
                let t = vint(b, start); if (!t) break;
                const type = t[0];
                let fl = vint(b, t[1]); if (!fl) break;
                let j = fl[1], data = 0, extra = 0;
                if (fl[0] & 1) { const x = vint(b, j); if (!x) break; extra = x[0]; j = x[1]; }
                if (fl[0] & 2) { const x = vint(b, j); if (!x) break; data = x[0]; j = x[1]; }
                if (type === 4) { encrypted = true; break; }   // the archive's headers are encrypted: no names
                if (type === 2) {
                    const ff = vint(b, j); if (!ff) break; j = ff[1];
                    for (let k = 0; k < 2; k++) { const x = vint(b, j); if (!x) break; j = x[1]; }   // size, attributes
                    if (ff[0] & 2) j += 4;
                    if (ff[0] & 4) j += 4;
                    for (let k = 0; k < 2; k++) { const x = vint(b, j); if (!x) break; j = x[1]; }   // compression, host
                    const nl = vint(b, j); if (!nl) break;
                    names.push(b.slice(nl[1], Math.min(nl[1] + nl[0], b.length)).toString('utf8'));
                    // The extra area's records (size, type, ...): type 1 says the file is encrypted.
                    for (let r = end - extra; extra && r < end; ) {
                        const rs = vint(b, r); if (!rs || !rs[0]) break;
                        const rt = vint(b, rs[1]); if (!rt) break;
                        if (rt[0] === 1) { encrypted = true; break; }
                        r = rs[1] + rs[0];
                    }
                }
                if (end + data <= i) break;
                i = end + data;
            }
        } else if (kind === 'rar') {
            // RAR 4: blocks of CRC (2), type (1), flags (2), size (2); a file block (0x74) gives its packed size and name.
            let i = 7;
            while (i + 7 <= b.length && names.length < max) {
                const type = b[i + 2], flags = b.readUInt16LE(i + 3), size = b.readUInt16LE(i + 5);
                if (size < 7) break;
                let add = 0;
                if (type === 0x73 && (flags & 0x80)) { encrypted = true; break; }   // headers encrypted
                if ((flags & 0x8000) && i + 11 <= b.length) add = b.readUInt32LE(i + 7);
                if (type === 0x74 && i + 32 <= b.length) {
                    if (flags & 0x04) encrypted = true;
                    const nl = b.readUInt16LE(i + 26), off = i + 32 + ((flags & 0x100) ? 8 : 0);
                    const raw = b.slice(off, Math.min(off + nl, b.length));
                    // (flag 0x200: a Unicode name; when it holds no NUL it is UTF-8, else an ASCII name comes first)
                    names.push((flags & 0x200) && raw.indexOf(0) < 0 ? raw.toString('utf8') : raw.toString('latin1').split('\0')[0]);
                }
                i += size + add;
            }
        } else if (kind === 'cab') {
            // Cabinet: the file entries start where the header says; each ends in its NUL-ended name.
            let i = b.readUInt32LE(16);
            const count = b.readUInt16LE(28);
            for (let k = 0; k < count && k < max && i + 16 < b.length; k++) {
                const z = b.indexOf(0, i + 16);
                if (z < 0) break;
                names.push(b.slice(i + 16, z).toString('latin1'));
                i = z + 1;
            }
        } else if (kind === 'gzip') {
            if (b[3] & 8) {   // FNAME: the original file's name, after the optional extra field
                let i = 10;
                if (b[3] & 4) i += 2 + b.readUInt16LE(10);
                const z = b.indexOf(0, i);
                if (z > i) names.push(b.slice(i, Math.min(z, i + 255)).toString('latin1'));
            }
        } else if (kind === 'tar') {
            for (let i = 0; i + 512 <= b.length && names.length < max; ) {
                const name = b.slice(i, i + 100).toString('latin1').split('\0')[0];
                if (!name) break;
                names.push(name);
                const size = parseInt(b.slice(i + 124, i + 136).toString('latin1').replace(/\0.*$/, '').trim(), 8) || 0;
                i += 512 + Math.ceil(size / 512) * 512;
            }
        }
    } catch (e) { /* a broken header: what was read stands */ }
    return { names, encrypted };
}
function readArchive(f, kind, ext, out) {
    const { names, encrypted } = archiveNames(f.content, kind);
    const risky = names.map(n => String(n).split(/[\\/]/).pop()).find(n => { const e = extOf(n); return RISKY_EXT.has(e) || PAGE_EXT.has(e); });
    const what = ARCHIVE_NAMES[kind] || kind;
    if (risky) out.sign('archive-risky-file', 3, `The ${what} archive ${f.name} holds ${risky}, a program, script or web page.`);
    if (!ODD_ARCHIVES.has(kind)) return;
    if (encrypted) out.sign('encrypted-archive', 2, `The ${what} archive ${f.name} is encrypted, so what is inside it can't be checked: a common way to get malware past filters.`);
    const named = ODD_ARCHIVE_EXT.has(ext) || (kind === 'lzh' && ext === 'lha');
    out.sign('odd-archive', named ? 2 : 3, named
        ? `The attachment ${f.name} is a ${what} archive: real mail rarely sends one, and malware is often sent that way because filters read zip files.`
        : `The attachment ${f.name} is a ${what} archive though its name ends in .${ext || '?'}: a disguised archive is a common way to deliver malware.`);
}

// files: [{ name, type, size, content: Buffer, inline }]. Options: { outside (an outside sender; a forged inside
// address counts as outside), budgetMs }. Returns { links: [{ href, text, from }] (at most 60), signals (each kind
// once), found: [{ name, what }] (at most 20), skipped (too big, past the time budget, or unreadable), skippedPictures (of
// those, inline pictures past the first LIMITS.files) }.
// (0.6.85) Also the words in documents (attachmentText: PDF, Word, Excel, PowerPoint), and with readPictures the words in up
// to LIMITS.ocrPictures pictures (pictureText, OCR: src/engine/ocr.js), each at most TEXT_MAX characters, for the AI's next
// input format. Never stored: only the retraining export reads them.
const TEXT_MAX = 2000;
const SHA_MAX = 10;                                      // (0.6.217) attached files fingerprinted per email
// (0.6.189) inlinePictures: false gives the pictures shown in the email (inline PNG and JPEG: logos, banners) only the quick
// look for a QR code (qrLikely); one that finds its corner squares is read in full. deferred counts those the quick look
// passed over; analyze.js reads them all when a QR code was found, the email is only pictures, or it turns out suspicious
// or worse. Attached files (pictures, PDFs, Office files) are always read in full.
// (0.6.225) keepBytes: each fingerprinted file also gives its bytes (buf), for the YARA scan (src/intel/yara.js); never kept.
async function readAttachments(files, { outside = true, budgetMs = LIMITS.budgetMs, readPictures = false, inlinePictures = true, ocrMax = LIMITS.ocrPictures, adultPictures = false, keepBytes = false } = {}) {
    const deadline = Date.now() + budgetMs;
    const links = [], signals = [], found = [], seenLinks = new Set(), seenSigns = new Set();
    const sha256s = [];                                  // (0.6.217) attached files' fingerprints: [{ name, sha256 }]
    let skipped = 0, skippedPictures = 0, deferred = 0, qrs = 0, qrText = '', attachmentText = '', pictureText = '', pictureTextAi = '', ocrRead = 0, adultRead = 0, adultMax = 0;
    const sliceFiles = new Set();
    const addText = (cur, t) => { const x = String(t || '').replace(/[^\S\n]+/g, ' ').trim(); return !x || cur.length >= TEXT_MAX ? cur : (cur ? `${cur}\n${x}` : x).slice(0, TEXT_MAX); };
    // (0.6.104) Every file's name is checked (a double extension, a program); the first LIMITS.files are read, attachments
    // before inline pictures. Before, only the first 12 files were looked at at all, so 12 tiny inline pictures put an
    // attached sign-in page past every check.
    const ordered = [...(files || []).filter(f => !f.inline), ...(files || []).filter(f => f.inline)].slice(0, 200);
    // (0.6.115) A message cut into picture pieces (a fake invoice in 12 slices, so that no one picture reads as a lure and
    // only the first two would have been read for words): the pieces of one width, in their order, put back together and
    // read as one picture. slices: how many pieces there were (analyze.js counts the trick itself).
    const slices = sliceGroup(files || []);
    if (readPictures && slices.length >= LIMITS.sliceMin && deadline - Date.now() > 2000) {
        // (0.6.122) With the other heavy work (at most HEAVY_AT_ONCE at a time on an instance): decoding the pieces and the
        // whole picture's words take memory.
        const words = await heavy(async () => {
            // (0.6.150) Put back together in a reader thread: decoding the pieces and writing the whole picture took the
            // instance's own thread for seconds, holding up every other email on it.
            const whole = inWorkers()
                ? await inWorker({ pieces: slices, deadline }, Math.min(WORKER_MS, deadline - Date.now())).then(c => { const u = c && c[0] && c[0][1] && c[0][1][0]; return u ? Buffer.from(u.buffer, u.byteOffset, u.byteLength) : null; }).catch(() => null)
                : stitch(slices);
            return whole ? require('./ocr').textIn(whole, { timeoutMs: Math.min(LIMITS.sliceOcrMs, deadline - Date.now() - 500) }) : null;
        });
        if (words !== null) {
            pictureText = addText(pictureText, words);
            pictureTextAi = addText(pictureTextAi, words);
            // (0.6.179) Counted as one read; its pieces aren't read one by one as well (sliceFiles). It took the whole budget, so
            // blank strips kept another picture (the lure) from being read.
            ocrRead++;
            for (const s of slices) sliceFiles.add(s.f);
        }
    }
    for (const [index, f] of ordered.entries()) {
        const name = String(f.name || '').slice(0, 120) || (f.inline ? 'a picture in the email' : 'an attachment');
        const ext = extOf(f.name);
        const out = {
            link(u, from) {
                const url = String(u || '').trim().slice(0, 8192);
                if (!/^https?:\/\//i.test(url) || seenLinks.has(url) || links.length >= 60) return;
                seenLinks.add(url); links.push({ href: url, text: '', from });
                found.push({ name, what: `${from}: ${hostOf(url)}` });
            },
            qr(code, from) {
                qrs++;
                const c = String(code || '').trim();
                if (/^https?:\/\//i.test(c)) { this.link(c, from); return; }
                // (0.6.228) A web address written without http(s):// (www.site.example, site.example/pay) is a link too: a phone
                // opens it as one.
                const bare = qrWebAddress(c);
                if (bare) { this.link(bare, from); return; }
                found.push({ name, what: `${from}: ${c.slice(0, 80)}` });
                // (0.6.228) Anything else a QR code holds (a number to call or text, an email address, words) is read with the
                // email: added to the attachments' text (the rules and the AI read it) and kept apart for the web addresses
                // written in it (analyze.js mentionLinks). Wi-Fi details are left out (a network's name and key, nothing to judge).
                const said = qrSays(c);
                if (said) { attachmentText = addText(attachmentText, said); qrText = addText(qrText, said); }
            },
            sign(kind, weight, text) { if (!seenSigns.has(kind)) { seenSigns.add(kind); signals.push({ weight, kind, text }); found.push({ name, what: text }); } },
            text(t) { attachmentText = addText(attachmentText, t); },
            glanced() { deferred++; }
        };
        // The name, whatever is inside.
        const parts = String(f.name || '').toLowerCase().split('.');
        if (parts.length >= 3 && DOC_EXT.has(parts[parts.length - 2]) && (RISKY_EXT.has(ext) || PAGE_EXT.has(ext) || ext === 'svg'))
            out.sign('double-extension', 3, `The attachment ${name} pretends to be a ${parts[parts.length - 2].toUpperCase()} but is a ${ext.toUpperCase()} file.`);
        // (0.6.275) A file name with an invisible direction mark ("Scan_\u202Efdp.html" shows as "Scan_lmth.pdf"): it shows another
        // ending than the one it has. Nothing genuine needs one.
        if (/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/.test(String(f.name || '')))
            out.sign('rtlo-filename', 4, `The attachment's name holds an invisible character that reverses how it is shown, so it seems to end in something it doesn't (it really ends in .${ext || '?'}): a way to dress up a program or web page as a document.`);
        else if (RISKY_EXT.has(ext)) out.sign('risky-attachment', 3, `The attachment ${name} is a program, script, shortcut or disk image (.${ext}): real mail rarely sends one.`);
        // (0.6.284) An archive other than zip, by its name, whether or not its content can be read (too big, past the first
        // files): the content, when read below, adds what is inside it and a disguised one (an archive under another name).
        else if (ODD_ARCHIVE_EXT.has(ext)) out.sign('odd-archive', 2, `The attachment ${name} is a .${ext} archive: real mail rarely sends one, and malware is often sent that way because filters read zip files.`);
        const buf = f.content;
        if (!buf || !buf.length) continue;
        if (index >= LIMITS.files || buf.length > LIMITS.fileBytes || Date.now() > deadline) {
            skipped++;
            // (0.6.106) Inline pictures left unread only for being past the first LIMITS.files (logos, icons, pixels: a
            // vendor's newsletter has dozens), counted apart: the training match (src/simulations.js) doesn't count them.
            if (f.inline && index >= LIMITS.files && buf.length <= LIMITS.fileBytes && /^(png|jpeg|gif)$/.test(pictureKind(buf))) skippedPictures++;
            continue;
        }
        const kind = kindOf(f);
        // (0.6.217) Attached files' fingerprints (SHA-256), for the known-malware list (src/intel/feeds.js hashHit) and
        // the re-check index (src/recheck.js): the hash of the bytes, nothing else; never stored readable.
        if (!f.inline && sha256s.length < SHA_MAX) sha256s.push(Object.assign({ name, sha256: crypto.createHash('sha256').update(buf).digest('hex') }, keepBytes ? { buf } : {}));
        // (0.6.217) A program by its content (kindOf: an EXE renamed "invoice.pdf", an ELF, a Mac program). A name that
        // already says a program got its sign above (risky-attachment, double-extension); the content check catches the
        // name that lies.
        if (kind === 'program' && !RISKY_EXT.has(ext))
            out.sign('program-content', 4, `The attachment ${name} is a program by its content${ext ? `, though its name ends in .${ext}` : ', though its name doesn\'t say so'}: a renamed program is almost always malware.`);
        // (0.6.217) An old-format Office file (OLE: .doc, .xls, .ppt): its macro streams, read as Inspect reads them
        // (src/file-inspect.js). Before, an old-format macro document was never seen by the scanning.
        if (kind === 'ole' && (buf.indexOf('_VBA_PROJECT') >= 0 || buf.indexOf(Buffer.from('_VBA_PROJECT', 'utf16le')) >= 0 || buf.indexOf(Buffer.from('Macros', 'utf16le')) >= 0))
            out.sign('macro-document', 2, `The file ${name} has macros (programs inside a document): a common way to deliver malware.`);
        const quick = !inlinePictures && !!f.inline && (kind === 'png' || kind === 'jpeg' || kind === 'gif') && !sliceFiles.has(f);
        // (0.6.192) The adult-picture check (off by default): up to LIMITS.adultPictures pictures an email, shown or attached,
        // whatever Picture checks is set to; only the largest score is kept.
        if (adultPictures && (kind === 'png' || kind === 'jpeg') && adultRead < LIMITS.adultPictures && deadline - Date.now() > 1000 && adultWorthReading(kind, buf)) {
            adultRead++;
            const score = await adultScore(kind, buf);
            if (score !== null) adultMax = Math.max(adultMax, score);
        }
        if (readPictures && (kind === 'png' || kind === 'jpeg') && !sliceFiles.has(f) && ocrRead < ocrMax && deadline - Date.now() > 1000 && pictureWorthReading(kind, buf, LIMITS.ocrPixels)) {
            ocrRead++;
            // (0.6.150) With the decodes while memory is high (OCR takes as much as one). (0.6.179) Always: a picture read for
            // words took about 220 MB beside two decodes, with no watch on its memory.
            const read = () => require('./ocr').textIn(buf, { timeoutMs: Math.min(LIMITS.ocrMs, deadline - Date.now()) });
            const words = await heavy(read);
            pictureText = addText(pictureText, words);
            // (0.6.191) The AI is given the words of the first LIMITS.ocrPictures pictures only, as before, also when the
            // full picture check (pictureChecks: 'full') reads more of them for the other checks.
            if (ocrRead <= LIMITS.ocrPictures) pictureTextAi = addText(pictureTextAi, words);
        }
        try {
            const decoded = kind === 'png' || kind === 'jpeg' || kind === 'gif' || kind === 'pdf' || kind === 'office';
            const key = decoded ? memoKey(kind, `${name}|${f.inline ? 1 : 0}${quick ? '|q' : ''}`, buf) : '';
            const hit = decoded ? memoGet(key) : null;
            if (hit) { for (const [m, a] of hit) out[m](...a); continue; }
            if (decoded) {
                let calls;
                try {
                    calls = await heavy(() => (inWorkers()
                        ? inWorker({ kind, name, inline: !!f.inline, quick, content: buf, deadline }, Math.min(WORKER_MS, deadline - Date.now()))
                        : decodeFile(kind, { name, inline: !!f.inline, quick, content: buf }, deadline)));
                } catch (e) {
                    // (0.6.102) Stopped for taking too long or too much memory: unread, and a small sign from outside.
                    if (e && e.stalled && outside) out.sign('attachment-stalled', 1, `The file ${name} took ${e.stalled === 'time' ? 'too long' : 'too much memory'} to read, so it couldn't be checked. Files are sometimes built to stall the checks.`);
                    throw e;
                }
                for (const [m, a] of calls) out[m](...a);
                if (Date.now() <= deadline) memoSet(key, calls);
            }
            else if (kind === 'html') readPage(Object.assign({}, f, { name }), out, false);
            else if (kind === 'svg') readPage(Object.assign({}, f, { name }), out, true);
            else if (kind === 'zip') readZip(Object.assign({}, f, { name }), out);
            else if (ODD_ARCHIVES.has(kind) || kind === 'gzip' || kind === 'tar') readArchive(Object.assign({}, f, { name }), kind, ext, out);
            else if (kind === 'calendar') readCalendar(Object.assign({}, f, { name }), out);
        } catch (e) { skipped++; }
    }
    // A QR code from outside is a sign on its own (small): its link is judged like the others. From inside, a web
    // page sent as a file (1) doesn't count: staff send them. (0.6.227) Its weight and words are decided in analyze.js
    // (qrCodeSign) once its link is judged: counted only when where it leads isn't known to be safe.
    if (qrs && outside) signals.push({ weight: 1, kind: 'qr-code', text: `It has ${qrs === 1 ? 'a QR code' : `${qrs} QR codes`}: a QR code hides its link from the reader (and from most checks) until a phone opens it.` });
    if (!outside) for (let i = signals.length - 1; i >= 0; i--) if (signals[i].kind === 'html-attachment') signals.splice(i, 1);
    return { links, signals, found: found.slice(0, 20), skipped, skippedPictures, deferred, qrs, qrText, attachmentText, pictureText, pictureTextAi, slices: slices.length, sha256s,
        ...(adultRead ? { adultPicture: { read: adultRead, score: adultMax } } : {}) };
}
// (0.6.228) A QR code that is only a web address written without http(s):// (www.site.example, site.example/pay): the address
// to check, https://…; '' for anything else.
function qrWebAddress(code) {
    const m = /^((?:www\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d{2,5})?([\/?#]\S*)?$/i.exec(String(code || '').trim());
    if (!m) return '';
    return require('./mentions').webTld(m[1], /^www\./i.test(m[1]) || !!m[2]) ? `https://${m[0]}` : '';
}
// (0.6.228) What a QR code that isn't a web link says, as text the email's checks read: a number to call or text, an email
// address with its subject and words, or its own words. '' for Wi-Fi details (WIFI:…) and other configuration codes.
function qrSays(code) {
    const c = String(code || '').trim().slice(0, 2000);
    if (!c || /^(WIFI|geo):/i.test(c)) return '';
    // (a contact card or an event: its fields as words, a number or an address in them read like any)
    if (/^(MECARD:|BEGIN:(VCARD|VCALENDAR|VEVENT))/i.test(c)) return `QR code: ${c.replace(/[;\r\n]+/g, ' ').replace(/\s+/g, ' ').trim()}`;
    let m;
    if ((m = /^tel:(.+)$/i.exec(c))) return `QR code: call ${decodeSafe(m[1])}`;
    if ((m = /^(?:smsto|sms):([^:?]+)(?:[:?](?:body=)?(.*))?$/i.exec(c))) return `QR code: text ${decodeSafe(m[1])}${m[2] ? `: ${decodeSafe(m[2])}` : ''}`;
    if ((m = /^mailto:([^?]+)(?:\?(.*))?$/i.exec(c))) {
        const q = new URLSearchParams(m[2] || '');
        return `QR code: email ${decodeSafe(m[1])}${q.get('subject') ? `, subject: ${q.get('subject')}` : ''}${q.get('body') ? `: ${q.get('body')}` : ''}`;
    }
    if ((m = /^(?:matmsg):to:([^;]*);sub:([^;]*);body:([^;]*)/i.exec(c))) return `QR code: email ${m[1]}, subject: ${m[2]}: ${m[3]}`;
    return `QR code: ${c}`;
}
const decodeSafe = (s) => { try { return decodeURIComponent(String(s)); } catch (e) { return String(s); } };

// A picture's format by its first bytes ('' when it isn't one).
function pictureKind(b) {
    if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
    if (b.length >= 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'jpeg';
    if (b.length >= 6 && b.slice(0, 3).toString('latin1') === 'GIF') return 'gif';
    return '';
}

// A picture that can hold words worth reading: not a logo, an icon or a tracking pixel (at least 200 by 60 pixels).
// (0.6.115) The inline PNG and JPEG pictures that look like one picture cut into pieces: the largest group of the same width
// (within 2 pixels; 200 to 2,000 wide), in the email's order, when it has at least LIMITS.sliceMin and at most
// LIMITS.slicePixels in all. [] otherwise.
function sliceGroup(files) {
    const pics = [];
    for (const f of files) {
        if (!f || !f.inline || !f.content || !f.content.length || f.content.length > LIMITS.fileBytes) continue;
        const kind = pictureKind(f.content);
        if (kind !== 'png' && kind !== 'jpeg') continue;
        const d = pictureSize(kind, f.content);
        if (d && d.width >= 200 && d.width <= 2000 && d.height >= 8 && d.height <= LIMITS.sliceTall * d.width && f.content.length <= LIMITS.sliceBytes) pics.push({ f, kind, width: d.width, height: d.height });
    }
    const groups = new Map();
    for (const p of pics) { const k = Math.round(p.width / 4); groups.set(k, (groups.get(k) || []).concat([p])); }
    let best = [];
    for (const g of groups.values()) if (g.length > best.length) best = g;
    const width = best.length ? Math.max(...best.map(p => p.width)) : 0;
    if (best.length < LIMITS.sliceMin || best.some(p => Math.abs(p.width - width) > 2)) return [];
    if (width * best.reduce((a, p) => a + p.height, 0) > LIMITS.slicePixels) return [];
    return best;
}
// The pieces stacked into one PNG (narrower ones padded with white), or null when one can't be read.
function stitch(pieces) {
    const { PNG } = require('pngjs');
    const jpeg = require('jpeg-js');
    const width = Math.max(...pieces.map(p => p.width));
    const decoded = [];
    // (0.6.179) Each piece decoded at the size its header gave (sliceGroup checked those), or none is: a JPEG whose size
    // the header reader took from a comment, or a PNG with a second size header, decoded far larger (8 pieces of 84 KB took
    // 4.5 GB). And the whole within LIMITS.slicePixels before it is made.
    let total = 0;
    for (const p of pieces) {
        try {
            if (p.kind === 'png') { const info = pngInfo(p.f.content); if (!info || info.interlace || info.width !== p.width || info.height !== p.height || info.bytes > LIMITS.pngBytes) return null; }
            const img = p.kind === 'png' ? PNG.sync.read(p.f.content) : jpeg.decode(p.f.content, { useTArray: true, formatAsRGBA: true, maxResolutionInMP: (p.width * p.height) / 1e6 + 1e-6, maxMemoryUsageInMB: LIMITS.jpegMemoryMb });
            if (!img || img.width !== p.width || img.height !== p.height) return null;
            total += img.width * img.height;
            if (total > LIMITS.slicePixels) return null;
            decoded.push(img);
        } catch (e) { return null; }
    }
    const height = decoded.reduce((a, d) => a + d.height, 0);
    if (!width || width * height > LIMITS.slicePixels) return null;
    const out = new PNG({ width, height });
    out.data.fill(255);
    let y = 0;
    for (const d of decoded) {
        for (let r = 0; r < d.height; r++) d.data.copy ? d.data.copy(out.data, ((y + r) * width) * 4, r * d.width * 4, (r + 1) * d.width * 4)
            : out.data.set(d.data.subarray(r * d.width * 4, (r + 1) * d.width * 4), ((y + r) * width) * 4);
        y += d.height;
    }
    return PNG.sync.write(out);
}
function pictureWorthReading(kind, buf, maxPixels = LIMITS.imagePixels) {
    const d = pictureSize(kind, buf);
    return !!d && d.width >= 200 && d.height >= 60 && d.width * d.height <= maxPixels;
}
// A PNG's or JPEG's size from its header (nothing decoded), or null.
// (0.6.179) A PNG's only from pngInfo (all its chunks); a JPEG's read as jpeg-js reads it: fill bytes (0xFF) skipped one at
// a time, markers with no length stepped over (a run of fill bytes was taken for a segment, and a comment's fake size read).
function pictureSize(kind, b) {
    if (kind === 'png') { const info = pngInfo(b); return info ? { width: info.width, height: info.height } : null; }
    for (let i = 2; i + 9 < b.length;) {
        if (b[i] !== 0xFF) return null;
        if (b[i + 1] === 0xFF) { i++; continue; }
        if (b[i + 1] === 0x01 || (b[i + 1] >= 0xD0 && b[i + 1] <= 0xD7)) { i += 2; continue; }
        const m = b[i + 1], len = b.readUInt16BE(i + 2);
        if (len < 2) return null;
        if (m >= 0xC0 && m <= 0xCF && m !== 0xC4 && m !== 0xC8 && m !== 0xCC) return { width: b.readUInt16BE(i + 7), height: b.readUInt16BE(i + 5) };
        i += 2 + len;
    }
    return null;
}

// (0.6.179) A PNG's header read from every chunk, or null: the signature, one IHDR and only as the first chunk (pngjs uses
// the last of several), chunk lengths inside the file, an IEND. { width, height, bitDepth, colorType, interlace, bytes }:
// bytes, what decoding it takes (its unpacked rows and the RGBA copy).
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
const PNG_CHANNELS = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
function pngInfo(b) {
    if (!b || b.length < 45 || !Buffer.from(b.buffer, b.byteOffset, 8).equals(PNG_SIG)) return null;
    if (b.readUInt32BE(8) !== 13 || b.toString('latin1', 12, 16) !== 'IHDR') return null;
    const width = b.readUInt32BE(16), height = b.readUInt32BE(20), bitDepth = b[24], colorType = b[25], interlace = b[28];
    const channels = PNG_CHANNELS[colorType];
    if (!width || !height || !channels || ![1, 2, 4, 8, 16].includes(bitDepth)) return null;
    let i = 33, n = 0, end = false;
    while (i + 12 <= b.length && n++ < 100000) {
        const len = b.readUInt32BE(i), type = b.toString('latin1', i + 4, i + 8);
        if (len > b.length - i - 12) return null;
        if (type === 'IHDR') return null;
        if (type === 'IEND') { end = true; break; }
        i += 12 + len;
    }
    if (!end) return null;
    const rowBytes = Math.ceil(width * channels * bitDepth / 8) + 1;
    return { width, height, bitDepth, colorType, interlace, bytes: height * rowBytes + width * height * 4 };
}

// (0.6.154) Registered as this module loads (0.6.153 waited for the first reader: an instance that only read pictures with
// the picture reader reported nothing).
try { require('../resources').setThreadSource(threadMemory); } catch (e) { /* (no monitor) */ }
module.exports = { archiveKind, archiveNames, qrLikely, threadMemory, readAttachments, sliceGroup, stitch, pngInfo, pictureSize, kindOf, memoryHigh, heavy, MEMORY_HIGH, setMemoryLimit, qrIn, LIMITS, decodeFile, xmlText, relsLinks, zipDirectoryOk, startsAsSvg, workerGrowthMb };
