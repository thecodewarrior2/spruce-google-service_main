'use strict';
// (0.6.102) Decodes one attachment (a picture, PDF or Office file) off the service's event loop: src/engine/attachments.js
// sends { id, kind, name, inline, deadline, content } and gets back { id, calls } (or { id, error }). A worker that takes
// too long or too much memory is stopped by the sender; nothing here is stored.
const { parentPort } = require('worker_threads');
const { decodeFile, stitch } = require('./attachments');

parentPort.on('message', async (job) => {
    try {
        // (0.6.150) A picture cut into pieces: put back together here, the whole PNG sent back.
        if (job.kind === 'stitch') {
            const png = stitch(job.pieces.map(p => ({ kind: p.kind, width: p.width, height: p.height, f: { content: Buffer.from(p.content.buffer, p.content.byteOffset, p.content.byteLength) } })));
            const out = png ? new Uint8Array(png) : null;
            parentPort.postMessage({ id: job.id, calls: [['stitched', [out]]] }, out ? [out.buffer] : []);
            return;
        }
        const content = Buffer.from(job.content.buffer, job.content.byteOffset, job.content.byteLength);
        const calls = await decodeFile(job.kind, { name: job.name, inline: job.inline, quick: !!job.quick, content }, job.deadline);
        parentPort.postMessage({ id: job.id, calls });
    } catch (e) {
        parentPort.postMessage({ id: job.id, error: String((e && e.message) || e).slice(0, 200) });
    }
});
