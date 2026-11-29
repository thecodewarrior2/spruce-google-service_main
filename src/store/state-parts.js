'use strict';
// (0.6.107) A shared state that has grown large, kept in parts. Firestore refuses a document past 1 MiB or 20,000 index
// entries, and every field inside a map is indexed (about two entries each): a list of a few thousand entries kept as a
// map, like the company domains a few instances prove, passed the limit and every write of it failed from then on.
//
// A state whose JSON passes INLINE_MAX_BYTES, or that has more than INLINE_MAX_FIELDS fields, is gzipped and cut into parts
// of PART_BYTES. Each part is one bytes field (a single index entry), in its own document state/{name}~{gen}~{i}; the
// state's own document state/{name} holds { parts, gen, bytes, count, at } instead of { value }. Every part and the state's
// document are written in one batch (all or nothing), under a new gen, and the old gen's parts are deleted in the same
// batch: a reader that read the old state's document just before finds its parts gone and reads again. Smaller states,
// and every state written before 0.6.107, keep { value }.
const zlib = require('zlib');

const INLINE_MAX_BYTES = 32 * 1024, INLINE_MAX_FIELDS = 2000;
const PART_BYTES = 900 * 1024;
// One batch: at most 500 writes and about 10 MiB; MAX_PARTS of PART_BYTES (and the deletions of an old gen's) stay within.
const MAX_PARTS = 8;
const MAX_BYTES = MAX_PARTS * PART_BYTES;

// The number of fields a value would be indexed by, counted to at most limit + 1.
function fieldCount(v, limit = INLINE_MAX_FIELDS) {
    let n = 0;
    const walk = (x) => {
        if (n > limit || x === null || typeof x !== 'object') return;
        for (const k of Object.keys(x)) { n++; if (n > limit) return; walk(x[k]); }
    };
    walk(v);
    return n;
}
// How many entries a list has (its keys, or its length), for the dashboard's warning.
const entriesOf = (v) => (Array.isArray(v) ? v.length : v && typeof v === 'object' ? Object.keys(v).length : 0);

// { inline: true } when the value is kept as { value }; else { inline: false, parts: [Buffer], bytes, count }.
// Throws when even gzipped it is past MAX_BYTES (the caller keeps what it had).
function encode(value) {
    const json = JSON.stringify(value === undefined ? null : value);
    if (Buffer.byteLength(json) <= INLINE_MAX_BYTES && fieldCount(value) <= INLINE_MAX_FIELDS) return { inline: true };
    const gz = zlib.gzipSync(Buffer.from(json), { level: 6 });
    if (gz.length > MAX_BYTES) throw new Error(`the shared list is too large to keep (${Math.round(gz.length / 1048576)} MB compressed, at most ${Math.round(MAX_BYTES / 1048576)} MB)`);
    const parts = [];
    for (let i = 0; i < gz.length; i += PART_BYTES) parts.push(gz.subarray(i, i + PART_BYTES));
    return { inline: false, parts, bytes: gz.length, count: entriesOf(value) };
}
// The value from its parts (Buffers, in order).
function decode(parts) {
    return JSON.parse(zlib.gunzipSync(Buffer.concat(parts.map(p => Buffer.from(p)))).toString('utf8'));
}
const partId = (name, gen, i) => `${name}~${gen}~${i}`;
const newGen = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

module.exports = { encode, decode, partId, newGen, fieldCount, entriesOf, INLINE_MAX_BYTES, INLINE_MAX_FIELDS, PART_BYTES, MAX_PARTS, MAX_BYTES };
