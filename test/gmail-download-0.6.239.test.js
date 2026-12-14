'use strict';
// 0.6.239: a large email whose download takes longer than the first try's limit is no longer lost to "The operation was
// aborted due to timeout": the first-try limit covers only the wait for Gmail to start answering; the body then has the
// full limit, and a body that stalls past it is tried again like a hang (and said in Gmail's own words if every try fails).
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { GmailClient } = require('../src/gmail/client');

// A server that answers at once and sends the rest of the body after `ms` (the n-th request gets delays[n] or the last).
function slowBody(delays) {
    let n = 0;
    const srv = http.createServer((req, res) => {
        const ms = delays[Math.min(n++, delays.length - 1)];
        res.writeHead(200, { 'content-type': 'application/json' });
        res.write('{"id":"m1","raw":"');
        const t = setTimeout(() => res.end('aGVsbG8"}'), ms);
        res.on('close', () => clearTimeout(t));
    });
    return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, count: () => n, base: `http://127.0.0.1:${srv.address().port}` })));
}
const client = (base, o) => new GmailClient({ tokenFor: async () => 'tok' }, Object.assign({ fetch: (url, init) => fetch(url.replace(/^https:\/\/gmail\.googleapis\.com\/gmail\/v1\/users/, base), init) }, o));

test('a download that takes longer than the first-try limit finishes on the first try', async () => {
    const s = await slowBody([1200]);   // (0.6.240) roomier: under a busy test run the headers alone once took more than 80 ms
    try {
        const r = await client(s.base, { firstTryMs: 500, timeoutMs: 5000 }).raw('pat.madeup@maple-schools.example', 'm1');
        assert.equal(r.raw.toString(), 'hello');
        assert.equal(s.count(), 1, 'one request: the body was not cut off at the first-try limit');
    } finally { s.srv.close(); }
});

test('a body that stalls past the full limit is tried again, and named as Gmail\'s download if every try stalls', async () => {
    const s = await slowBody([1500, 10]);
    try {
        const r = await client(s.base, { firstTryMs: 50, timeoutMs: 200 }).raw('pat.madeup@maple-schools.example', 'm1');
        assert.equal(r.raw.toString(), 'hello', 'the second try answers');
        assert.equal(s.count(), 2);
    } finally { s.srv.close(); }
    const t = await slowBody([1500]);
    try {
        await assert.rejects(client(t.base, { firstTryMs: 50, timeoutMs: 150 }).raw('pat.madeup@maple-schools.example', 'm1'),
            (e) => e.status === 504 && /took more than/.test(e.message) && !/operation was aborted/.test(e.message));
        assert.equal(t.count(), 3, 'tried 3 times');
    } finally { t.srv.close(); }
});
