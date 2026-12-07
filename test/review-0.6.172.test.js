'use strict';
// 0.6.172: an email's links followed at once, and a page's own redirect found in one pass. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { pageRedirect } = require('../src/intel/follow');
const { followLinks } = require('../src/engine/analyze');

test('a page\'s redirect is found in one pass (64 KB of "<meta " took 0.45 s)', () => {
    let t0 = Date.now();
    assert.strictEqual(pageRedirect('<meta '.repeat(10922), 'https://page.example/'), null);
    assert.strictEqual(pageRedirect('<script>a'.repeat(7000), 'https://page.example/'), null);
    assert.ok(Date.now() - t0 < 100, `took ${Date.now() - t0} ms`);
    t0 = Date.now();
    assert.strictEqual(pageRedirect('<html><META http-equiv="refresh" content="0; url=https://to.example/a"></html>', 'https://page.example/'), 'https://to.example/a');
    assert.strictEqual(pageRedirect('<p>x</p><script type="text/javascript">window.location.href = "https://js.example/b";</script>', 'https://page.example/'), 'https://js.example/b');
    assert.strictEqual(pageRedirect('<metadata http-equiv=refresh content="0;url=https://no.example/">', 'https://page.example/'), null);
    assert.strictEqual(pageRedirect('<meta charset="utf-8"><meta http-equiv="refresh" content="1;URL=\'/next\'">', 'https://page.example/start'), 'https://page.example/next');
});

test('an email\'s links are followed at once, one request per address, answers in the email\'s order', async () => {
    const asked = [];
    const follower = {
        PER_EMAIL: 5,
        eligible: () => true,
        follow: async (url) => { asked.push(url); await new Promise(r => setTimeout(r, 200)); return { final: `${url}-end`, hops: ['a.example'] }; }
    };
    const E = require('../src/engine/spruce').load();
    const judged = ['https://s.example/1', 'https://s.example/2', 'https://s.example/1', 'https://s.example/3'].map(url => ({ url, text: '' }));
    const t0 = Date.now();
    await followLinks(E, judged, follower, {});
    assert.ok(Date.now() - t0 < 600, `took ${Date.now() - t0} ms`);
    assert.deepStrictEqual(asked, ['https://s.example/1', 'https://s.example/2', 'https://s.example/3']);
    assert.deepStrictEqual(judged.map(j => j.finalUrl), ['https://s.example/1-end', 'https://s.example/2-end', 'https://s.example/1-end', 'https://s.example/3-end']);
});
