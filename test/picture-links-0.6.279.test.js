'use strict';
// (0.6.279) Font-size hides text, never pictures: an email template's logo, icons and store buttons sit in cells set to
// font-size:0 (it removes the gaps around pictures), and their links were read as hidden, so the AI was told of 2 links
// where the reader saw 9. Made-up sender and sites (rewards-wallet.example).
const test = require('node:test');
const assert = require('node:assert');
const { readHtml } = require('../src/engine/html');

const cell = (inner, style = 'font-size: 0pt; line-height: 0pt;') => `<td style="${style}">${inner}</td>`;
const img = (alt, size = 40) => `<img src="https://img.rewards-wallet.example/${alt}.png" width="${size}" height="${size}" alt="${alt}">`;
const page = (...cells) => `<html><body><table><tr>${cells.join('')}</tr></table><p>Your points were added. See the Rewards Terms.</p></body></html>`;
const linksOf = (html) => Object.fromEntries(readHtml(html).links.map(l => [l.text, l.hidden]));

test('a picture link in a font-size:0 cell is visible', () => {
    const l = linksOf(page(
        cell(`<a href="https://www.rewards-wallet.example/">${img('logo')}</a>`),
        cell(`<a href="https://social.example/rw">${img('icon Social')}</a>`, 'font-size: 0px')));
    assert.deepEqual(l, { logo: false, 'icon Social': false });
});

test('text in a font-size:0 cell stays hidden, and so does a picture hidden by its own markup or a pixel', () => {
    const l = linksOf(page(
        cell('<a href="https://hidden-text.example/">Claim now</a>'),
        cell(`<a href="https://none.example/"><img src="https://none.example/a.png" width="40" height="40" alt="none" style="display:none"></a>`),
        cell(`<a href="https://pixel.example/">${img('pixel', 1)}</a>`),
        cell(`<a href="https://invisible.example/">${img('invisible')}</a>`, 'font-size:0; visibility:hidden'),
        cell(`<div style="display:none"><span style="font-size:0"><a href="https://wrapped.example/">${img('wrapped')}</a></span></div>`, '')));
    assert.deepEqual(l, { 'Claim now': true, none: true, pixel: true, invisible: true, wrapped: true });
});

test('a picture in a font-size:0 cell counts as a picture', () => {
    assert.equal(readHtml(page(cell(img('banner', 300)))).pictures, 1);
});
