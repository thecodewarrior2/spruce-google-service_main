'use strict';
// 0.6.165: a sender on a brand's own closed top-level domain (.microsoft, .google, .apple…) is that brand's. Microsoft sends
// Teams notices from teams.mail.microsoft, which the checks read as "the domain is not Microsoft's".
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();

const id = (name, addr) => E.aiSenderIdentity(name, addr, { dmarcPassFor: addr.split('@')[1] }) || {};

test('a brand\'s own top-level domain is the brand\'s', () => {
    assert.equal(id('Microsoft Teams', 'no-reply@teams.mail.microsoft').owner, 'yes');
    assert.equal(id('Microsoft 365', 'no-reply@teams.mail.microsoft').owner, 'yes');
});

test('the same name on another ending, or another brand\'s top-level domain, is not', () => {
    assert.equal(id('Microsoft Teams', 'no-reply@mail.microsoft-teams.example').owner, 'no');
    assert.equal(id('Microsoft Teams', 'no-reply@microsoft.example').owner, 'no');
    assert.equal(id('PayPal', 'no-reply@teams.mail.microsoft').owner, 'no', 'Microsoft\'s domain is not PayPal\'s');
});
