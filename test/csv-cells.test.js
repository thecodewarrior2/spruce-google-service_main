'use strict';
// 0.6.105: a CSV cell holding ";" is quoted, so a spreadsheet using ";" as its separator doesn't split it into a formula.
const test = require('node:test');
const assert = require('node:assert');
const A = require('../src/dashboard/aggregate');

test('a subject with ";=" stays one quoted cell; a leading "=" is still made text', () => {
    const csv = A.activityCsv([{ at: 0, kind: 'note', text: 'Invoice;=1+1' }, { at: 0, kind: 'note', text: '=HYPERLINK("x")' }]);
    assert.match(csv, /"Invoice;=1\+1"/);
    assert.match(csv, /"'=HYPERLINK\(""x""\)"/);
});
