'use strict';
// (0.6.295) domutils 4.1.2 or later everywhere, the mail parser's own copy too (package.json "overrides"): earlier versions
// take excessive CPU or overflow the call stack on deeply nested pages. Nothing here calls the affected functions, but
// email HTML comes from strangers, so no old copy may come back with another update. Everything here is made up.
const test = require('node:test');
const assert = require('node:assert');
const lock = require('../package-lock.json');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const FIXED = [4, 1, 2];
const atLeast = (v) => { const p = v.split('.').map(Number); for (let i = 0; i < 3; i++) if (p[i] !== FIXED[i]) return p[i] > FIXED[i]; return true; };

test('every installed copy of domutils is a fixed version', () => {
    const copies = Object.entries(lock.packages).filter(([k]) => /(^|\/)node_modules\/domutils$/.test(k));
    assert.ok(copies.length, 'domutils is in the lock file');
    for (const [k, p] of copies) assert.ok(atLeast(p.version), `${k} ${p.version}`);
});

const email = (html) => Buffer.from(['From: Pat Madeup <pat@supplier-madeup.example>', 'To: lee.testwood@maple-schools.example', 'Subject: Hello',
    'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', html].join('\r\n'));

test('an email nested tens of thousands of tags deep, or very wide, is read and judged without a crash or a long wait', async () => {
    for (const html of ['<div>'.repeat(50000) + 'hello' + '</div>'.repeat(50000), '<blockquote><table><tr><td>'.repeat(20000) + 'hello', '<p>x</p>'.repeat(50000)]) {
        const t = Date.now();
        const m = await readMessage(email(html), { ownDomains: ['maple-schools.example'] });
        const r = await analyze(m, { mailbox: 'lee.testwood@maple-schools.example', orgDomains: ['maple-schools.example'], intel: null, firstTime: true });
        assert.ok(r.status, 'judged');
        assert.ok(Date.now() - t < 20000, `${Date.now() - t} ms`);
    }
});
