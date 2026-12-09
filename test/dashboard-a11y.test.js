'use strict';
// (0.6.202) The dashboard's accessibility floor: Review's one-letter keys can be turned off (WCAG 2.1.4), no text below
// 12.5px, checkboxes of 20px, and each small tag's text darkened (light) or lightened (dark) for contrast (WCAG 1.4.3).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
const css = read('app.css').replace(/\/\*[\s\S]*?\*\//g, '');
const js = read('app.js');
const rules = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(m => ({ sel: m[1].trim(), body: m[2] }));

test('0.6.202: Review\'s keys can be turned off, the choice is kept, and off stops every key', () => {
    assert.match(js, /localStorage\.getItem\('spruce\.keys'\) !== 'off'/, 'on unless turned off in this browser');
    assert.match(js, /if \(!keysOn \|\| !reviewKeys/, 'the key handler does nothing while they are off');
    assert.match(js, /'aria-pressed': String\(keysOn\)/, 'the switch says whether it is on');
    assert.ok(rules.some(r => /\.keys-off kbd/.test(r.sel) && /display:\s*none/.test(r.body)), 'off hides the key letters');
});

test('0.6.202: no text smaller than 12.5px (the sort arrows are drawn, not read)', () => {
    const small = rules.filter(r => !/::after/.test(r.sel)).flatMap(r => [...r.body.matchAll(/font(?:-size)?:[^;]*?(\d+(?:\.\d+)?)px/g)]
        .map(m => ({ sel: r.sel, px: Number(m[1]) }))).filter(x => x.px < 12.5);
    assert.deepEqual(small, []);
});

test('0.6.202: checkboxes are 20px, and the small tags\' text is mixed with the page\'s text color', () => {
    assert.ok(rules.some(r => /input\[type="checkbox"\]/.test(r.sel) && /width:\s*20px/.test(r.body) && /height:\s*20px/.test(r.body)));
    for (const sel of ['.kind-tag.adult', '.kind-tag.promotional', '.kind-tag.needs', '.list-label.kept', '.list-label.remembered', '.list-label.brand']) {
        const last = rules.filter(r => r.sel.split(',').map(s => s.trim()).includes(sel) && /(^|;)\s*color:/.test(r.body)).pop();
        assert.ok(last && /color-mix\(in srgb, var\(--[a-z0-9]+\) \d+%, var\(--text\)\)/.test(last.body), `${sel} reads in both themes`);
    }
    assert.ok(rules.some(r => r.sel === '.chip.on' && /color:\s*var\(--accent-ink\)/.test(r.body)), 'a chosen chip uses the accent\'s ink');
});
