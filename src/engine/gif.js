'use strict';
// (0.6.275) A GIF picture's first frame as RGBA, for the QR-code reader: QR codes sent as GIF pictures were never read (only
// PNG and JPEG were decoded). No dependency: the format's header, colour tables and LZW-packed pixels (GIF89a), at most
// maxPixels (the canvas's size is checked before anything is allocated). Transparent pixels are white. null when the bytes
// aren't a GIF this can read.
function decodeGif(buf, maxPixels = 16e6) {
    const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || []);
    if (b.length < 13 || b.slice(0, 3).toString('latin1') !== 'GIF') return null;
    const width = b.readUInt16LE(6), height = b.readUInt16LE(8);
    if (!width || !height || width * height > maxPixels) return null;
    let p = 13;
    const packed = b[10];
    let global = null;
    if (packed & 0x80) { const n = 3 * (1 << ((packed & 7) + 1)); global = b.slice(p, p + n); p += n; }
    let transparent = -1;
    while (p < b.length) {
        const block = b[p++];
        if (block === 0x3B) return null;   // the end, no frame
        if (block === 0x21) {             // an extension: its label, then sub-blocks
            const label = b[p++];
            if (label === 0xF9 && b[p] >= 4) transparent = (b[p + 1] & 1) ? b[p + 4] : -1;
            while (p < b.length && b[p] !== 0) p += b[p] + 1;
            p++;
            continue;
        }
        if (block !== 0x2C) return null;
        if (p + 9 > b.length) return null;
        const left = b.readUInt16LE(p), top = b.readUInt16LE(p + 2), w = b.readUInt16LE(p + 4), h = b.readUInt16LE(p + 6), flags = b[p + 8];
        p += 9;
        let table = global;
        if (flags & 0x80) { const n = 3 * (1 << ((flags & 7) + 1)); table = b.slice(p, p + n); p += n; }
        if (!table || !w || !h || w * h > maxPixels) return null;
        const minSize = b[p++];
        if (minSize < 2 || minSize > 11) return null;
        const parts = [];
        while (p < b.length && b[p] !== 0) { parts.push(b.slice(p + 1, p + 1 + b[p])); p += b[p] + 1; }
        const indices = lzw(Buffer.concat(parts), minSize, w * h);
        if (!indices) return null;
        const data = new Uint8ClampedArray(width * height * 4).fill(255);
        const rows = (flags & 0x40) ? interlacedRows(h) : null;
        for (let i = 0; i < w * h; i++) {
            const ry = Math.floor(i / w), x = left + (i % w), y = top + (rows ? rows[ry] : ry);
            if (x >= width || y >= height) continue;
            const c = indices[i];
            if (c === transparent || c * 3 + 2 >= table.length) continue;
            const k = (y * width + x) * 4;
            data[k] = table[c * 3]; data[k + 1] = table[c * 3 + 1]; data[k + 2] = table[c * 3 + 2]; data[k + 3] = 255;
        }
        return { width, height, data };
    }
    return null;
}

// Interlaced rows (every 8th from 0, every 8th from 4, every 4th from 2, every 2nd from 1): the n-th row written → its row.
function interlacedRows(h) {
    const out = [];
    for (const [start, step] of [[0, 8], [4, 8], [2, 4], [1, 2]]) for (let y = start; y < h; y += step) out.push(y);
    return out;
}

// GIF's LZW: variable-length codes (least significant bit first), a clear and an end code, at most 4096 entries.
function lzw(data, minSize, count) {
    const out = new Uint8Array(count);
    const clear = 1 << minSize, end = clear + 1;
    let size = minSize + 1, next = end + 1, prev = -1, n = 0;
    const prefix = new Int16Array(4096), suffix = new Uint8Array(4096), stack = new Uint8Array(4097);
    for (let i = 0; i < clear; i++) { prefix[i] = -1; suffix[i] = i; }
    let bits = 0, acc = 0, pos = 0;
    const first = (code) => { while (prefix[code] !== -1) code = prefix[code]; return suffix[code]; };
    while (n < count) {
        while (bits < size) { if (pos >= data.length) return n ? out : null; acc |= data[pos++] << bits; bits += 8; }
        const code = acc & ((1 << size) - 1);
        acc >>>= size; bits -= size;
        if (code === clear) { size = minSize + 1; next = end + 1; prev = -1; continue; }
        if (code === end) break;
        let c = code, top = 0;
        if (prev === -1) { if (code >= clear) return null; out[n++] = code; prev = code; continue; }
        if (code > next) return null;
        if (code === next) { stack[top++] = first(prev); c = prev; }
        while (c >= clear) { if (top >= 4096) return null; stack[top++] = suffix[c]; c = prefix[c]; }
        stack[top++] = c;
        if (next < 4096) { prefix[next] = prev; suffix[next] = c; next++; if (next === (1 << size) && size < 12) size++; }
        while (top && n < count) out[n++] = stack[--top];
        prev = code;
    }
    return out;
}

module.exports = { decodeGif };
