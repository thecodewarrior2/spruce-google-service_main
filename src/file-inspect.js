'use strict';
// (0.6.209) An email's attachments and pictures, inspected for an admin who asked (the email's window: "Inspect the
// attachments"). Each file is checked for what makes a file suspicious: a name that hides what it is, content that isn't
// what the name or type says, a program or script hidden inside, macros, a PDF that acts when opened, an archive that
// can't be looked into, data after a picture's end. Nothing is opened, shown, run or stored: the files are read in memory
// here and dropped, and the page gets only the findings, each file's size and its SHA-256 (to look it up elsewhere).
//
// This informs an admin; it judges nothing (the checks use src/engine/attachments.js, whose findings are included here
// too). (0.6.210) With a saved key, each file's SHA-256 (only that) is looked up in MalwareBazaar and AlienVault OTX
// (src/intel/hash-lookup.js). "Nothing unusual found" is still not a promise that a file is safe: a file those services
// don't know may be new.
const crypto = require('crypto');
const zlib = require('zlib');
const { readAttachments, kindOf, pictureSize, LIMITS } = require('./engine/attachments');

const MAX_FILES = 30;
const MAX_BYTES = 15 * 1024 * 1024;          // a bigger file is listed, not inspected
const PDF_STREAMS = 300, PDF_INFLATED = 20 * 1024 * 1024;
const ZIP_LISTED = 60;
const RISKY_EXT = new Set(['exe', 'scr', 'com', 'pif', 'lnk', 'iso', 'img', 'vhd', 'vhdx', 'hta', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'ps1',
    'psm1', 'bat', 'cmd', 'msi', 'msix', 'msp', 'jar', 'cpl', 'reg', 'xll', 'iqy', 'slk', 'one', 'url', 'appx', 'appxbundle', 'application', 'msc',
    'library-ms', 'search-ms', 'settingcontent-ms', 'dll', 'sys', 'scf', 'chm', 'inf', 'gadget', 'apk', 'dmg', 'pkg', 'app', 'sh', 'command', 'py']);
const PAGE_EXT = new Set(['html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml', 'svg']);
const ARCHIVE_EXT = new Set(['zip', '7z', 'rar', 'gz', 'tgz', 'tar', 'cab', 'arj', 'ace', 'lzh', 'xz', 'bz2', 'z']);
const DOC_EXT = new Set(['pdf', 'doc', 'docx', 'docm', 'xls', 'xlsx', 'xlsm', 'xlsb', 'ppt', 'pptx', 'pptm', 'txt', 'rtf', 'csv', 'odt', 'ods',
    'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'tif', 'tiff', 'heic', 'mp3', 'mp4', 'mov', 'wav', 'eml', 'msg', 'ics']);
const OFFICE_EXT = new Set(['docx', 'docm', 'dotx', 'dotm', 'xlsx', 'xlsm', 'xltx', 'xltm', 'pptx', 'pptm', 'potx', 'potm', 'ppsx', 'ppsm']);
const OLE_EXT = new Set(['doc', 'dot', 'xls', 'xlt', 'ppt', 'pot', 'pps', 'msg', 'msi', 'msp']);
const PICTURE_EXT = new Set(['png', 'jpg', 'jpeg', 'jpe', 'gif', 'webp']);
// What each kind of content is called on the page.
const LABEL = { png: 'a PNG picture', jpeg: 'a JPEG picture', gif: 'a GIF picture', webp: 'a WebP picture', pdf: 'a PDF', office: 'a Word, Excel or PowerPoint file',
    ole: 'an older Office file (or an installer)', rtf: 'an RTF document', zip: 'a ZIP archive', '7z': 'a 7-Zip archive', rar: 'a RAR archive', gzip: 'a gzip archive',
    cab: 'a Windows cabinet archive', iso: 'a disk image', exe: 'a Windows program', elf: 'a Linux program', macho: 'a Mac program', script: 'a script',
    lnk: 'a Windows shortcut', html: 'a web page', svg: 'an SVG picture', text: 'text', empty: 'an empty file', other: 'a file of another kind' };
const PROGRAM_KINDS = new Set(['exe', 'elf', 'macho', 'script', 'lnk']);

const extOf = (name) => { const m = /\.([a-z0-9-]{1,20})$/i.exec(String(name || '').trim()); return m ? m[1].toLowerCase() : ''; };
const has = (b, s, from = 0) => b.indexOf(typeof s === 'string' ? Buffer.from(s, 'latin1') : s, from);
const startsWith = (b, bytes, at = 0) => b.length >= at + bytes.length && bytes.every((x, i) => b[at + i] === x);

// What the content is, by its first bytes (a name and a type can lie).
function contentKind(f) {
    const b = f.content || Buffer.alloc(0);
    if (!b.length) return 'empty';
    if (startsWith(b, [0x4d, 0x5a])) return 'exe';
    if (startsWith(b, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
    if ([[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe]].some(s => startsWith(b, s))) return 'macho';
    if (startsWith(b, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return 'lnk';
    if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
    if (b.slice(0, 5).toString('latin1') === '{\\rtf') return 'rtf';
    if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
    if (b.slice(0, 4).toString('latin1') === 'Rar!') return 'rar';
    if (startsWith(b, [0x1f, 0x8b])) return 'gzip';
    if (b.slice(0, 4).toString('latin1') === 'MSCF') return 'cab';
    if ([0x8001, 0x8801, 0x9001].some(at => b.slice(at, at + 5).toString('latin1') === 'CD001')) return 'iso';
    if (/^GIF8[79]a/.test(b.slice(0, 6).toString('latin1'))) return 'gif';
    if (b.slice(0, 4).toString('latin1') === 'RIFF' && b.slice(8, 12).toString('latin1') === 'WEBP') return 'webp';
    if (b.slice(0, 2).toString('latin1') === '#!') return 'script';
    const k = kindOf(f);                                 // png, jpeg, pdf, office, zip, svg, html, other (by content first)
    if (k === 'office' || k === 'zip') return has(b.slice(0, Math.min(b.length, 64 * 1024)), '[Content_Types].xml') >= 0 || OFFICE_EXT.has(extOf(f.name)) ? 'office' : 'zip';
    // kindOf also trusts the type and the name for a page or a PDF; here only the content counts.
    if (k === 'pdf') return b.slice(0, 1024).toString('latin1').includes('%PDF-') ? 'pdf' : 'other';
    if (k === 'html' || k === 'svg') {
        const head = b.slice(0, 2048).toString('utf8').replace(/^﻿/, '').trimStart().toLowerCase();
        if (k === 'svg' && /<svg[\s>]/.test(head)) return 'svg';
        if (/^(<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<form[\s>]|<meta[\s>]|<!--)/.test(head) || /<(html|script|form|iframe)[\s>]/.test(head)) return 'html';
    }
    if (k === 'png' || k === 'jpeg') return k;
    const sample = b.slice(0, 4096);
    const printable = [...sample].filter(c => c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 128).length;
    return printable / sample.length > 0.95 ? 'text' : 'other';
}

// What the name, the type Gmail was given and the content each say, and whether they agree.
function expectedKinds(ext) {
    if (PICTURE_EXT.has(ext)) return [ext === 'jpg' || ext === 'jpe' ? 'jpeg' : ext];
    if (ext === 'pdf') return ['pdf'];
    if (OFFICE_EXT.has(ext)) return ['office'];
    if (OLE_EXT.has(ext)) return ['ole'];
    if (ext === 'rtf') return ['rtf'];
    if (ext === 'zip') return ['zip', 'office'];
    if (ext === 'htm' || ext === 'html') return ['html', 'text'];
    if (ext === 'svg') return ['svg', 'text'];
    if (['txt', 'csv', 'ics', 'eml', 'json', 'xml', 'log'].includes(ext)) return ['text', 'html', 'other'];
    return null;
}
function typeKinds(type) {
    const t = String(type || '').toLowerCase().split(';')[0].trim();
    if (t === 'image/png') return ['png'];
    if (t === 'image/jpeg' || t === 'image/jpg' || t === 'image/pjpeg') return ['jpeg'];
    if (t === 'image/gif') return ['gif'];
    if (t === 'image/webp') return ['webp'];
    if (t === 'application/pdf') return ['pdf'];
    if (t.startsWith('image/') && t !== 'image/svg+xml') return ['png', 'jpeg', 'gif', 'webp', 'other'];
    return null;
}

// The entries of a zip, from its central directory (no unpacking): name, sizes, whether it needs a password.
function zipEntries(b) {
    const out = [];
    for (let i = 0; i + 46 <= b.length && out.length < 5000; i++) {
        if (b.readUInt32LE(i) !== 0x02014b50) continue;
        const nameLen = b.readUInt16LE(i + 28), extraLen = b.readUInt16LE(i + 30), commentLen = b.readUInt16LE(i + 32);
        out.push({ name: b.slice(i + 46, i + 46 + nameLen).toString('utf8'), encrypted: !!(b.readUInt16LE(i + 8) & 1),
            packed: b.readUInt32LE(i + 20), size: b.readUInt32LE(i + 24) });
        i += 45 + nameLen + extraLen + commentLen;
    }
    return out;
}

// A PDF's words that matter (/JavaScript, /Launch…), in the file and in its compressed streams. Names may be written with
// #xx escapes (/J#61vaScript) to hide them: those are decoded first.
function pdfNames(b) {
    const found = new Map(), files = [];
    const scan = (text) => {
        const t = text.replace(/#([0-9a-f]{2})/gi, (m, x) => String.fromCharCode(parseInt(x, 16)));
        for (const n of ['JavaScript', 'JS', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'SubmitForm', 'ImportData', 'RichMedia', 'XFA', 'Encrypt', 'URI', 'GoToR', 'GoToE']) {
            const m = t.match(new RegExp(`/${n}(?![A-Za-z])`, 'g'));
            if (m) found.set(n, (found.get(n) || 0) + m.length);
        }
        for (const m of t.matchAll(/\/Type\s*\/Filespec[\s\S]{0,300}?\/(?:UF|F)\s*\(([^)]{1,200})\)/g)) if (files.length < 20) files.push(m[1]);
    };
    scan(b.toString('latin1'));
    let streams = 0, inflated = 0, unread = 0;
    const raw = b.toString('latin1');
    for (const m of raw.matchAll(/\/FlateDecode[\s\S]{0,200}?stream\r?\n/g)) {
        if (++streams > PDF_STREAMS || inflated > PDF_INFLATED) { unread++; continue; }
        const start = m.index + m[0].length, end = raw.indexOf('endstream', start);
        if (end < 0) continue;
        try {
            const out = zlib.inflateSync(b.slice(start, end), { maxOutputLength: 4 * 1024 * 1024 });
            inflated += out.length;
            scan(out.toString('latin1'));
        } catch (e) { /* damaged or not deflate: left as it is */ }
    }
    return { found, files, unread };
}

// One file's findings: [{ level: 'danger' | 'warn' | 'info', text }], and for an archive what is inside.
async function inspectOne(f, engineFound) {
    const findings = [], add = (level, text) => { if (!findings.some(x => x.text === text)) findings.push({ level, text }); };
    const name = String(f.name || '');
    const shown = name || (f.inline ? 'a picture in the email' : 'an attachment with no name');
    const ext = extOf(name), b = f.content || Buffer.alloc(0);
    const kind = contentKind(f);
    let inside = null;
    // The name.
    if (/[‪-‮⁦-⁩‎‏]/.test(name)) add('danger', 'Its name has hidden characters that reverse the text, so the ending you see isn\'t its real one (a trick to make a program look like a document).');
    const parts = name.toLowerCase().split('.');
    if (parts.length >= 3 && DOC_EXT.has(parts[parts.length - 2].trim()) && (RISKY_EXT.has(ext) || PAGE_EXT.has(ext)))
        add('danger', `Its name pretends it is a .${parts[parts.length - 2].trim()} file, but it ends in .${ext}.`);
    else if (RISKY_EXT.has(ext)) add('danger', `It is a program, script, shortcut or disk image by its name (.${ext}). Real mail rarely sends one.`);
    if (/\s{4,}\.[a-z0-9]{1,8}$/i.test(name) || /\.{3,}[a-z0-9]{1,8}$/i.test(name)) add('warn', 'Its name has a long run of spaces or dots before the ending, to push the real ending out of view.');
    if (!b.length) { add('info', 'The file is empty.'); return { kind, findings, inside }; }
    if (b.length > MAX_BYTES) { add('warn', `Too large to inspect here (${Math.round(b.length / 1048576)} MB).`); return { kind, findings, inside }; }
    // What it really is.
    if (PROGRAM_KINDS.has(kind)) add('danger', `Its content is ${LABEL[kind]}${ext && !RISKY_EXT.has(ext) ? `, though its name ends in .${ext}` : ''}.`);
    else {
        const want = expectedKinds(ext);
        if (want && !want.includes(kind)) add(kind === 'html' || kind === 'svg' || kind === 'iso' ? 'danger' : 'warn', `Its name ends in .${ext}, but its content is ${LABEL[kind]}.`);
        const typed = typeKinds(f.type);
        if (typed && !typed.includes(kind) && !(want && !want.includes(kind))) add('warn', `It was sent as ${String(f.type).split(';')[0]}, but its content is ${LABEL[kind]}.`);
    }
    // A program hidden inside a file that isn't one.
    if (!PROGRAM_KINDS.has(kind)) {
        const dos = has(b, 'This program cannot be run in DOS mode');
        if (dos >= 0) add('danger', 'A Windows program is hidden inside it.');
        else {
            for (let i = has(b, 'MZ', 1); i > 0 && i < b.length - 64; i = has(b, 'MZ', i + 2)) {
                const pe = b.readUInt32LE(i + 60);
                if (pe > 0 && pe < 4096 && i + pe + 4 <= b.length && b.slice(i + pe, i + pe + 4).toString('latin1') === 'PE\0\0') { add('danger', 'A Windows program is hidden inside it.'); break; }
            }
        }
        if (has(b, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]), 1) > 0 || has(b, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x01]), 1) > 0) add('warn', 'Something that looks like a Linux program is inside it.');
    }
    // Pictures: data after the picture ends, code-like text, a second file joined to it, a picture too big to open safely.
    if (['png', 'jpeg', 'gif', 'webp'].includes(kind)) {
        let end = -1;
        if (kind === 'png') { const i = has(b, 'IEND'); if (i >= 0) end = i + 8; }
        else if (kind === 'jpeg') { const i = b.lastIndexOf(Buffer.from([0xff, 0xd9])); if (i >= 0) end = i + 2; }
        else if (kind === 'webp') end = 8 + b.readUInt32LE(4);
        else { const i = b.lastIndexOf(0x3b); if (i >= 0) end = i + 1; }
        if (end > 0 && end < b.length) {
            const tail = b.slice(end), real = [...tail].filter(x => x !== 0).length;
            if (real > 16) add(has(tail, 'PK\x03\x04') >= 0 || has(tail, 'MZ') >= 0 || has(tail, '%PDF') >= 0 || has(tail, '<') >= 0 ? 'danger' : 'warn',
                `${tail.length.toLocaleString('en-US')} bytes of other data come after the end of the picture: a way to hide a file or code in one.`);
        }
        const text = b.toString('latin1');
        if (/<script[\s>]|<\?php|<html[\s>]|<iframe[\s>]|javascript:|\beval\s*\(|powershell|cmd\.exe|wscript\.|mshta|frombase64string|document\.write/i.test(text))
            add('danger', 'It carries text that looks like code (a script or commands), which a picture never needs.');
        if (has(b, 'PK\x03\x04', 4) > 0) add('danger', 'An archive (a ZIP) is joined to the picture: one file that opens as two.');
        try { const s = kind === 'gif' ? { width: b.readUInt16LE(6), height: b.readUInt16LE(8) } : kind === 'png' || kind === 'jpeg' ? pictureSize(kind, b) : null; if (s && s.width * s.height > LIMITS.imagePixels) add('warn', `It says it is ${s.width.toLocaleString('en-US')} × ${s.height.toLocaleString('en-US')} pixels: big enough to stall whatever opens it.`); } catch (e) { /* unreadable size */ }
    }
    if (kind === 'pdf') {
        const { found, files, unread } = pdfNames(b);
        if (found.has('JavaScript') || found.has('JS')) add('danger', 'It contains JavaScript (code that runs in a PDF reader).');
        if (found.has('Launch')) add('danger', 'It can start a program or open a file on the computer (a Launch action).');
        // (0.6.264) An open action alone is in many ordinary PDFs (which page or zoom to show first, a scanner's or form
        // maker's settings); the danger is what it runs, so it is named with the code or the Launch action it can start.
        if (found.has('OpenAction') || found.has('AA')) {
            if (found.has('JavaScript') || found.has('JS') || found.has('Launch')) add('danger', 'It does something by itself when opened or when its pages are shown, and it has code or a Launch action that this could run.');
            else add('info', 'It has an open action (which page or zoom to show first, or a step when a page is shown), as many ordinary PDFs do. No code and no Launch action was found that it could run.');
        }
        if (found.has('EmbeddedFile')) add('warn', `It carries other files inside${files.length ? `: ${files.slice(0, 10).join(', ')}` : ''}.`);
        if (found.has('SubmitForm') || found.has('ImportData')) add('warn', 'It has a form that sends what is typed into it somewhere.');
        if (found.has('RichMedia')) add('warn', 'It has embedded media or Flash content.');
        if (found.has('GoToR') || found.has('GoToE')) add('info', 'It links to another file.');
        if (found.has('Encrypt')) add('warn', 'It is encrypted, so not everything in it could be read.');
        if (unread) add('info', `${unread} of its compressed parts weren't read (too many or too large).`);
    }
    if (kind === 'office') {
        const entries = zipEntries(b);
        const names = entries.map(e => e.name);
        if (names.some(n => /vbaProject\.bin$/i.test(n)) || /m$/.test(ext)) add('danger', 'It has macros (programs inside a document): a common way to deliver malware.');
        if (names.some(n => /activeX/i.test(n))) add('warn', 'It has ActiveX controls (programs that can run inside the document).');
        const embedded = names.filter(n => /\/embeddings\//i.test(n));
        if (embedded.length) add('warn', `Other files are embedded in it: ${embedded.slice(0, 10).map(n => n.split('/').pop()).join(', ')}.`);
        try {
            const { unzipSync } = require('fflate');
            let total = 0;
            const files = unzipSync(new Uint8Array(b), { filter: (e) => {
                if (!/(\.rels$|^word\/document\.xml$)/i.test(e.name)) return false;
                total += e.originalSize || 0; return total <= 20 * 1024 * 1024;
            } });
            for (const [n, data] of Object.entries(files)) {
                const xml = Buffer.from(data).toString('utf8');
                if (/\.rels$/.test(n)) {
                    for (const m of xml.matchAll(/<Relationship\b[^>]*>/gi)) {
                        const r = m[0];
                        if (!/TargetMode\s*=\s*"External"/i.test(r)) continue;
                        const type = (/Type\s*=\s*"([^"]+)"/i.exec(r) || [])[1] || '';
                        const target = ((/Target\s*=\s*"([^"]+)"/i.exec(r) || [])[1] || '').slice(0, 200);
                        if (/attachedTemplate|oleObject|frame|subDocument/i.test(type)) add('danger', `When opened, it loads ${/attachedTemplate/i.test(type) ? 'a template' : 'content'} from the internet (${target}): a way to fetch macros or an exploit after the file is checked.`);
                    }
                } else if (/\bDDEAUTO\b|\bDDE\b/.test(xml.replace(/<[^>]+>/g, ''))) add('danger', 'It has a DDE field: it can start a program when opened.');
            }
        } catch (e) { add('info', 'Part of it couldn\'t be unpacked.'); }
    }
    if (kind === 'ole') {
        if (has(b, '_VBA_PROJECT') >= 0 || has(b, Buffer.from('_VBA_PROJECT', 'utf16le')) >= 0 || has(b, Buffer.from('Macros', 'utf16le')) >= 0) add('danger', 'It has macros (programs inside a document): a common way to deliver malware.');
        if (has(b, Buffer.from('Ole10Native', 'utf16le')) >= 0 || has(b, Buffer.from('ObjectPool', 'utf16le')) >= 0) add('warn', 'Other files or objects are embedded in it.');
        if (ext === 'msi' || ext === 'msp') add('danger', 'It is a Windows installer.');
    }
    if (kind === 'rtf') {
        const t = b.toString('latin1');
        if (/\\objupdate/.test(t) || /equation\.3/i.test(t)) add('danger', 'It has an embedded object made to update itself when opened, the way a known Word exploit works.');
        else if (/\\objdata|\\object\b/.test(t)) add('warn', 'Other files or objects are embedded in it.');
    }
    if (kind === 'zip') {
        const entries = zipEntries(b);
        inside = entries.slice(0, ZIP_LISTED).map(e => e.name);
        if (entries.length > ZIP_LISTED) inside.push(`…and ${entries.length - ZIP_LISTED} more`);
        if (entries.some(e => e.encrypted)) add('warn', 'It needs a password, so nothing inside it can be checked: a common way to get malware past filters.');
        const risky = entries.filter(e => RISKY_EXT.has(extOf(e.name)) || PAGE_EXT.has(extOf(e.name)));
        if (risky.length) add('danger', `It holds ${risky.length === 1 ? 'a program, script or web page' : `${risky.length} programs, scripts or web pages`}: ${risky.slice(0, 5).map(e => e.name.split('/').pop()).join(', ')}.`);
        if (entries.some(e => ARCHIVE_EXT.has(extOf(e.name)))) add('warn', 'It holds another archive (archives inside archives hide what they carry).');
        if (entries.some(e => /(^|[\\/])\.\.([\\/]|$)|^[\\/]|^[a-z]:/i.test(e.name))) add('danger', 'An entry\'s name points outside the folder it is unpacked to.');
        const packed = entries.reduce((s, e) => s + e.packed, 0), size = entries.reduce((s, e) => s + e.size, 0);
        if (size > 200 * 1024 * 1024 && packed > 0 && size / packed > 50) add('danger', `It unpacks to ${Math.round(size / 1048576).toLocaleString('en-US')} MB from ${Math.round(b.length / 1024).toLocaleString('en-US')} KB: built to swamp whatever opens it.`);
        if (!entries.length) add('warn', 'Its list of contents couldn\'t be read.');
    }
    if (['7z', 'rar', 'gzip', 'cab'].includes(kind)) add('warn', `It is ${LABEL[kind]}, which this service can't look inside.`);
    if (kind === 'iso') add('danger', 'It is a disk image: opening it shows its files as a drive, past some of Windows\' warnings.');
    // What the checks' own reader found (sign-in forms and scripts in web pages and SVGs, links and QR codes).
    for (const x of engineFound) {
        const t = String(x.what || '');
        if (/pretends to be|is a program, script|is a program by its content|has macros|needs a password|holds .* a program/.test(t)) continue;   // said above (0.6.217: the content checks moved into the scanning say these too)
        const level = /asks for a password|builds itself|sends whoever|contains a script or a form|holds/.test(t) ? 'danger'
            : /couldn't be checked|took too/.test(t) ? 'warn' : 'info';
        add(level, t.endsWith('.') ? t : `${t}.`);
    }
    return { kind, findings, inside };
}

// files: [{ name, type, size, content: Buffer, inline }] (src/engine/mime.js attachmentFiles). Returns, per file: name,
// type, size, inline, what it is, its SHA-256, a verdict ('danger' | 'warn' | 'none') and the findings.
// (0.6.210) lookup: src/intel/hash-lookup.js lookup(shas) (MalwareBazaar, OTX), or null: each file's fingerprint is looked up, a
// known one is dangerous, and every file says what each service answered (lookups).
async function inspectFiles(files, { lookup = null } = {}) {
    const list = (files || []).slice(0, MAX_FILES);
    const out = [];
    for (const f of list) {
        let engineFound = [];
        try {
            const r = await readAttachments([f], { outside: true, budgetMs: 5000 });
            engineFound = r.found || [];
        } catch (e) { /* the inspection below still runs */ }
        const { kind, findings, inside } = await inspectOne(f, engineFound);
        const b = f.content || Buffer.alloc(0);
        const verdict = findings.some(x => x.level === 'danger') ? 'danger' : findings.some(x => x.level === 'warn') ? 'warn' : 'none';
        findings.sort((a, c) => ['danger', 'warn', 'info'].indexOf(a.level) - ['danger', 'warn', 'info'].indexOf(c.level));
        out.push({ name: String(f.name || '').slice(0, 300), type: String(f.type || '').slice(0, 100), size: b.length || f.size || 0, inline: !!f.inline,
            is: LABEL[kind] || LABEL.other, sha256: b.length ? crypto.createHash('sha256').update(b).digest('hex') : null,
            verdict, findings: findings.slice(0, 30), inside });
    }
    if (lookup) {
        let answers = new Map();
        try { answers = await lookup(out.map(f => f.sha256).filter(Boolean)); } catch (e) { /* said per file below */ }
        for (const f of out) {
            if (!f.sha256) continue;
            const a = answers.get(f.sha256) || { malwarebazaar: { state: 'error', error: 'couldn\'t be asked' }, otx: { state: 'error', error: 'couldn\'t be asked' } };
            f.lookups = a;
            const mb = a.malwarebazaar, ox = a.otx, known = [];
            if (mb && mb.state === 'found') known.push({ level: 'danger', text: `MalwareBazaar knows this file as malware${mb.family ? `: ${mb.family}` : ''}${mb.firstSeen ? `, first seen ${mb.firstSeen.slice(0, 10)}` : ''}${mb.tags && mb.tags.length ? ` (${mb.tags.join(', ')})` : ''}.` });
            if (ox && ox.state === 'found') known.push({ level: 'danger', text: `AlienVault OTX: ${ox.pulses} community report${ox.pulses === 1 ? '' : 's'} name${ox.pulses === 1 ? 's' : ''} this file${ox.families && ox.families.length ? ` (${ox.families.join(', ')})` : ''}.` });
            if (known.length) { f.findings = [...known, ...f.findings].slice(0, 30); f.verdict = 'danger'; f.known = true; }
        }
    }
    return { files: out, more: Math.max(0, (files || []).length - list.length) };
}

module.exports = { inspectFiles, contentKind, zipEntries, pdfNames, extOf };
