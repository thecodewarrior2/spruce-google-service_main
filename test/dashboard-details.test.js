'use strict';
// (0.6.203) Plain words first, the numbers behind them on request: a "Show technical details" switch (off unless turned
// on in this browser), Today rebuilt around what needs you, and the menu's words people use.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
const js = read('app.js'), html = read('index.html');
const css = read('app.css').replace(/\/\*[\s\S]*?\*\//g, '');

test('0.6.203: the technical-details switch is a labelled switch, off by default, kept per browser', () => {
    assert.match(html, /id="detailsToggle" role="switch" aria-checked="false"/);
    assert.match(html, /Show technical details/);
    assert.match(js, /detailsOn = localStorage\.getItem\('spruce\.details'\) === 'on'/, 'off unless turned on');
    assert.match(js, /setAttribute\('aria-checked', String\(detailsOn\)\)/);
    assert.match(css, /\.tech-only\s*\{[^}]*display:\s*none/, 'hidden while off');
    assert.match(css, /body\.details-on[^{]*\.tech-only/, 'shown while on');
});

test('0.6.203: Today: what needs you first, four tiles in plain words, the re-check folded', () => {
    const today = js.slice(js.indexOf('async function overview()'), js.indexOf('function recheckLine'));
    assert.match(today, /text: 'Needs you'/);
    for (const label of ['Emails checked', 'Would be moved', 'Moved to Spam', 'People affected', 'Ready for Enforce?', 'Why mail was flagged']) assert.ok(today.includes(label), label);
    assert.match(today, /techFold\(recheckLine\(d\.recheck\), rc\)/);
    assert.match(today, /periodButtons\(\)/, 'the period chosen beside the chart');
    assert.match(today, /isModerator\(\) \|\| d\.mode === 'enforce' \? null : api\(`\/api\/readiness/, 'readiness only for admins in monitor mode');
});

test('0.6.203: the new words: Safe (false alarm), Found later, People, Ready for Enforce?', () => {
    assert.doesNotMatch(js, /Mark safe|Ready for enforce mode\?|'Re-checked'|\['users', 'Users'\]/);
    assert.match(js, /label: 'Safe \(false alarm\)'/);
    assert.match(js, /\['rechecked', 'Found later'\]/);
    assert.match(js, /\['users', 'People'\]/);
    assert.match(js, /kvRow\('AI false alarms'/);
});
