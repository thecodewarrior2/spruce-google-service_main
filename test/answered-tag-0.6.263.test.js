'use strict';
// (0.6.263) Mail → Emails: an answered email's tag is the answer (Phishing, Spam, Safe); its own page shows what it came in as.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const APP = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
// The page's own functions, taken from app.js: kindOf, KIND, kindTag (a stand-in), originalKindOf, answerKindOf, currentKindOf.
const grab = (start) => { const i = APP.indexOf(start); assert.ok(i >= 0, start); const j = APP.indexOf(';\n', i); return APP.slice(i, j + 2); };
const block = (start, end) => { const i = APP.indexOf(start), j = APP.indexOf(end, i); assert.ok(i >= 0 && j > i, start); return APP.slice(i, j); };
const src = [grab('const kindOf = (m) =>'), block('const KIND = {', '    const kindTag'), 'const kindTag = (k) => k;',
    block('const originalKindOf = (m) =>', '    // The list\'s tag'), 'return { originalKindOf, answerKindOf, currentKindOf, KIND };'].join('\n');
const K = new Function(src)();

test('the list\'s tag: an admin\'s answer when there is one, else what it came in as', () => {
    const flag = { action: 'flag' }, would = { action: 'would-move' }, spamVerdict = { action: 'move', trigger: 'spam' };
    assert.equal(K.currentKindOf(flag), 'unknown');
    assert.equal(K.currentKindOf(Object.assign({}, flag, { markedBy: 'a@maple-schools.example', falseAlarm: false, spam: false })), 'phishing');
    assert.equal(K.currentKindOf(Object.assign({}, would, { markedBy: 'a@maple-schools.example', falseAlarm: true, spam: false })), 'safe');
    assert.equal(K.currentKindOf(Object.assign({}, would, { markedBy: 'a@maple-schools.example', falseAlarm: false, spam: true })), 'spam');
    assert.equal(K.currentKindOf(Object.assign({}, spamVerdict, { markedBy: 'a@maple-schools.example', falseAlarm: false, spam: false })), 'phishing');
    // Not an admin's answer: its reader moving it back, or Not sure.
    assert.equal(K.currentKindOf(Object.assign({}, would, { releasedByUser: true, falseAlarm: true })), 'phishing');
    assert.equal(K.currentKindOf(Object.assign({}, flag, { markedBy: 'a@maple-schools.example', unclear: true, falseAlarm: null })), 'unknown');
    // Adult and sextortion keep their own label when the answer agrees.
    assert.equal(K.currentKindOf({ action: 'would-move', adult: 'sextortion', markedBy: 'a@maple-schools.example', falseAlarm: false }), 'sextortion');
    assert.equal(K.currentKindOf({ action: 'move', adult: 'adult', markedBy: 'a@maple-schools.example', falseAlarm: false, spam: true }), 'adult');
    assert.ok(K.KIND.safe, 'a Safe tag');
});

test('what it came in as: the checks\' verdict, whatever the answer', () => {
    assert.equal(K.originalKindOf({ action: 'would-move', markedBy: 'a@maple-schools.example', falseAlarm: false, spam: true }), 'phishing', 'a Spam answer doesn\'t change it');
    assert.equal(K.originalKindOf({ action: 'flag', markedBy: 'a@maple-schools.example', falseAlarm: true }), 'unknown');
    assert.equal(K.originalKindOf({ action: 'move', trigger: 'spam', markedBy: 'a@maple-schools.example', falseAlarm: true, spam: false }), 'spam');
    // The list uses the answer; the email's page (its card and verdict) what it came in as.
    assert.match(APP, /h\('span', \{ class: 'kind-slot' \}, listKindTag\(m\)\)/);
    assert.match(APP, /kind: originalKindOf\(m\), dmarc/);
    assert.match(APP, /class: 'rv-verdict' \}, kindTag\(originalKindOf\(m\)\)/);
});

test('the list\'s rows carry who answered', () => {
    const server = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    assert.match(server, /markedBy: r\.markedBy \|\| null, autoAnswered: r\.autoAnswered \? true : undefined/);
});
