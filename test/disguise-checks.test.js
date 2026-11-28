'use strict';
// 0.6.103: a host shaped like a redirector is judged on its own too; foreign filler or look-alike letters don't make an
// English lure "not English". Every domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { judgeLinks } = require('../src/engine/analyze');
const { detectLanguage, foldDisguised } = require('../src/engine/language');
const E = require('../src/engine/spruce').load();

test('a look-alike host shaped like a redirector is flagged even when it names a real destination', async () => {
    const [j] = await judgeLinks(E, [{ text: 'Sign in to PayPal', href: 'https://go.paypa1-login.example/?url=https://www.paypal.com/signin' }]);
    assert.equal(j.severity, 'danger', JSON.stringify(j));
    assert.match(j.reason, /look-alike domain/);
    const [ok] = await judgeLinks(E, [{ text: 'Read more', href: 'https://www.google.com/url?q=https://news.vendor.example/a' }]);
    assert.notEqual(ok.severity, 'danger', 'a real redirector is fine');
});

test('foreign filler or look-alike letters in an English lure: still English; a real foreign email still isn\'t', () => {
    const lure = 'Your mailbox is full. Please sign in to your account here to keep all of your mail, or it will be deleted. We are sorry for any trouble and thank you for your patience with this.';
    assert.equal(detectLanguage(`${'Привет '.repeat(500)}\n${lure}`).english, true, 'Cyrillic filler beside English');
    const disguised = 'Yоur mаilbоx is full. Рleаse sign in tо yоur аccоunt hеrе tо kееp аll оf yоur mаil, оr it will bе dеlеtеd todаy аnd fоrеvеr.';
    assert.match(foldDisguised('pаypаl'), /^paypal$/);
    assert.equal(detectLanguage(disguised).english, true, 'look-alike Cyrillic letters inside English words');
    assert.equal(detectLanguage('Уважаемый клиент, ваш почтовый ящик переполнен. Пожалуйста, войдите в свою учетную запись, чтобы сохранить почту.').english, false);
    assert.equal(detectLanguage('Estimado cliente, su cuenta de correo está llena. Por favor haga clic aquí para mantener su información y gracias por su paciencia con este asunto.').english, false);
});
