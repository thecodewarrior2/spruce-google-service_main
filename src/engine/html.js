'use strict';
// An email's HTML, read the way the extension reads an opened email, but without a browser: the text a
// person sees, its links, and how it hides text (the extension's emailLayout, content.js).
//
// There is no rendered page here, so "hidden" means hidden by the email's OWN markup: display:none,
// visibility:hidden, opacity under 0.05, a font under 2px, a max-height or height of 0 with overflow hidden,
// and the hidden attribute. (<head>, <style>, <script>, <noscript>, <template>, <title>, <object>, <iframe>
// and the like are skipped: never text.) That catches what spam and phishing actually use (inline styles,
// because webmail drops style sheets), but not tricks that need layout (text the same color as its
// background, text pushed off-screen by a style sheet).
// Also: the quoted earlier messages (blockquote, Gmail's and others' quote classes) apart from the text, the
// preheader, pictures that count as content, and filler after a large blank gap.
const { parseDocument } = require('htmlparser2');

const GAP_PX = 1000;              // an empty spacer this tall (by its own size) is a "large blank gap"
const FILLER_MIN = 200;           // characters after the gap that make it filler
const PICTURE_MIN_PX = 100;       // pictures this wide or more count as content (not tracking pixels)
const MAX_TEXT = 20000;
// (0.5.57) A text longer than MAX_TEXT keeps its first HEAD_TEXT and its last TAIL_TEXT characters (it kept its
// first MAX_TEXT): a long scam often asks at its end, and the model reads a long email's start and its end
// (phish-tiny 0.20.0, 0.5.55).
// (0.5.58) TAIL_TEXT leaves room for the newline between them: MAX_TEXT in all, which the checks in vendor/spruce/
// read whole (they read at most 20,000; 0.5.57's 20,001 lost the last character). The extension cuts the same way.
const HEAD_TEXT = 15000, TAIL_TEXT = MAX_TEXT - HEAD_TEXT - 1;
const headTail = (t) => { const s = String(t || ''); return s.length <= MAX_TEXT ? s : `${s.slice(0, HEAD_TEXT)}\n${s.slice(-TAIL_TEXT)}`; };
// (0.6.220) The part headTail leaves out (after the first HEAD_TEXT characters, before the last TAIL_TEXT), at most MIDDLE_MAX
// characters: the keyword rules read it too (analyze.js middleSigns), so a lure in the middle of a long email isn't lost.
const MIDDLE_MAX = 200000;
const middleOf = (t) => { const s = String(t || ''); return s.length <= MAX_TEXT ? '' : s.slice(HEAD_TEXT, s.length - TAIL_TEXT).slice(0, MIDDLE_MAX); };
const SKIP_TAGS = new Set(['head', 'style', 'script', 'noscript', 'template', 'title', 'meta', 'link', 'object', 'iframe']);
const BLOCK_TAGS = new Set(['p', 'div', 'br', 'li', 'tr', 'table', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'center', 'blockquote', 'section', 'article', 'header', 'footer', 'hr', 'ul', 'ol']);
const QUOTE_CLASSES = /\b(gmail_quote|gmail_quote_container|gmail_extra|yahoo_quoted|moz-cite-prefix)\b/;

// (0.6.103) "!important" taken off without a pattern (a long run of spaces before it took time growing with the square of
// its length), and a style attribute read to STYLE_MAX characters.
const STYLE_MAX = 8192;
function styleOf(el) {
    const out = {};
    for (const part of String((el.attribs && el.attribs.style) || '').slice(0, STYLE_MAX).split(';')) {
        const i = part.indexOf(':');
        if (i <= 0) continue;
        let v = part.slice(i + 1).trim().toLowerCase();
        if (v.endsWith('!important')) v = v.slice(0, -10).trimEnd();
        out[part.slice(0, i).trim().toLowerCase()] = v;
    }
    return out;
}
const px = (v) => { const m = /^(\d+(?:\.\d+)?)\s*(px)?$/.exec(String(v || '').trim()); return m ? parseFloat(m[1]) : NaN; };

function hiddenByOwnMarkup(el) {
    if (!el.attribs) return false;
    if ('hidden' in el.attribs) return true;
    const s = styleOf(el);
    if (s.display === 'none' || s.visibility === 'hidden') return true;
    if (s.opacity !== undefined && parseFloat(s.opacity) < 0.05) return true;
    if (s['font-size'] !== undefined && px(s['font-size']) < 2) return true;
    if ((px(s['max-height']) === 0 || px(s.height) === 0) && s.overflow === 'hidden') return true;
    return false;
}
// (0.6.103) What an element's own markup does to it and everything in it. display:none, the hidden attribute, an opacity
// under 0.05 and a zero height with overflow hidden hide the whole subtree ("hard"); font-size and visibility are
// inherited, and a child can set them back (a column wrapper at font-size:0 with its text at 15px is how many email
// templates are built): before, a parent's font-size:0 marked every link inside as hidden, and hidden links skipped
// the link checks. Returns { hard, tiny, invisible } from the parent's state.
const SIZE_KEYWORDS = /^(xx-small|x-small|small|medium|large|x-large|xx-large|xxx-large|initial|revert|revert-layer)$/;
function markupState(el, parent) {
    const out = { hard: parent.hard, tiny: parent.tiny, invisible: parent.invisible };
    if (!el.attribs || out.hard) return out;
    const s = styleOf(el);
    if ('hidden' in el.attribs || s.display === 'none' || (s.opacity !== undefined && parseFloat(s.opacity) < 0.05)
        || ((px(s['max-height']) === 0 || px(s.height) === 0) && s.overflow === 'hidden')) { out.hard = true; return out; }
    if (s.visibility !== undefined) { if (/^(hidden|collapse)$/.test(s.visibility)) out.invisible = true; else if (s.visibility === 'visible') out.invisible = false; }
    const fs = s['font-size'];
    if (fs !== undefined) {
        const m = /^(\d+(?:\.\d+)?)\s*(px|pt|em|%|rem)?$/.exec(fs.trim());
        // (0.6.106) A size keyword (small, medium…) sets a readable size; anything else not understood (inherit, calc(),
        // var(), smaller) keeps the parent's: before, it read as readable, so text inside a font-size:0 wrapper could be
        // made to count as visible.
        if (!m) { if (SIZE_KEYWORDS.test(fs.trim())) out.tiny = false; }
        else if (!m[2] || m[2] === 'px') out.tiny = parseFloat(m[1]) < 2;
        else if (m[2] === 'pt') out.tiny = parseFloat(m[1]) < 1.5;
        else if (m[2] === 'rem') out.tiny = parseFloat(m[1]) * 16 < 2;
        else if (parseFloat(m[1]) === 0) out.tiny = true;                  // em or %: relative to the parent's size
    }
    return out;
}

// (0.6.103) The HTML read at most HTML_MAX characters, and nesting deeper than DEPTH_MAX flattened (links and pictures
// kept): the parser's time grows with the square of the depth, and the reader's own walk ran out of stack on tens of
// thousands of nested tags (the email then went unchecked). Mail programs nest a few dozen levels; browsers flatten
// past 512. One pass over the tags; returns { html, deep }.
const HTML_MAX = 2 * 1024 * 1024, DEPTH_MAX = 400, DEPTH_HARD = 800;
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
// (0.6.106) Tags the parser closes without a closing tag, as htmlparser2 does (its openImpliesClose): opening the key closes
// an open tag of the set while it is the innermost. Before, every <p> or <td> without its closing tag counted as a level
// deeper, so ordinary mail reached the limit, and a closing tag dropped there could leave a hidden element open.
const P_CLOSERS = ['address', 'article', 'aside', 'blockquote', 'details', 'div', 'dl', 'fieldset', 'figcaption', 'figure', 'footer', 'form',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hgroup', 'hr', 'main', 'nav', 'ol', 'p', 'pre', 'section', 'table', 'ul'];
const IMPLIES_CLOSE = Object.assign(Object.fromEntries(P_CLOSERS.map(t => [t, new Set(['p'])])), {
    li: new Set(['li', 'p']), dt: new Set(['dt', 'dd']), dd: new Set(['dt', 'dd']), option: new Set(['option']), optgroup: new Set(['optgroup', 'option']),
    tr: new Set(['tr', 'th', 'td']), th: new Set(['th', 'td']), td: new Set(['thead', 'th', 'td']), tbody: new Set(['thead', 'tbody']), tfoot: new Set(['thead', 'tbody']),
    rt: new Set(['rt', 'rp']), rp: new Set(['rt', 'rp'])
});
const RAW_TEXT = new Set(['script', 'style', 'title', 'textarea', 'xmp', 'noscript']);
// (0.6.106) A tag whose own markup may hide what is in it (or that the reader skips, like <style>): kept past DEPTH_MAX
// (to DEPTH_HARD), so flattening never turns hidden text, a style sheet's text or a skipped part into visible text.
const HIDING_ATTR = /\shidden(?=[\s=>/])|display\s*:\s*none|visibility\s*:|font-size\s*:|opacity\s*:|height\s*:/i;
function boundHtml(html) {
    const s = String(html || '').slice(0, HTML_MAX);
    const lower = s.toLowerCase();
    let kept = 0, deep = false, i = 0, from = 0, foreign = 0;
    const stack = [], parts = [], open = new Map();
    const pop = () => { const e = stack.pop(); open.set(e.name, open.get(e.name) - 1); if (e.kept) kept--; if (e.name === 'svg' || e.name === 'math') foreign--; return e; };
    const drop = (a, b) => { deep = true; parts.push(s.slice(from, a)); from = b; };
    while ((i = s.indexOf('<', i)) >= 0) {
        if (s.startsWith('<!--', i)) { const e = s.indexOf('-->', i + 4); i = e < 0 ? s.length : e + 3; continue; }
        const gt = s.indexOf('>', i + 1);
        if (gt < 0) break;
        const m = /^<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)/.exec(s.slice(i, Math.min(gt + 1, i + 64)));
        if (!m) { i = gt + 1; continue; }
        const name = m[2].toLowerCase();
        if (m[1]) {
            // A closing tag closes its element and everything still open inside it; a stray one changes nothing.
            if (open.get(name) > 0) {
                let e;
                do { e = pop(); } while (e.name !== name);
                if (!e.kept) drop(i, gt + 1);
            }
            i = gt + 1;
            continue;
        }
        if (VOID_TAGS.has(name) || (foreign > 0 && s[gt - 1] === '/')) { i = gt + 1; continue; }
        const implied = IMPLIES_CLOSE[name];
        while (implied && stack.length && implied.has(stack[stack.length - 1].name)) pop();
        const special = SKIP_TAGS.has(name) || RAW_TEXT.has(name) || name === 'a' || HIDING_ATTR.test(s.slice(i, gt + 1));
        const keep = kept < DEPTH_MAX || (special && kept < DEPTH_HARD);
        stack.push({ name, kept: keep });
        open.set(name, (open.get(name) || 0) + 1);
        if (name === 'svg' || name === 'math') foreign++;
        if (keep) kept++; else drop(i, gt + 1);
        i = gt + 1;
        // The text of <script>, <style> and the like is read as text by the parser, never as tags.
        if (RAW_TEXT.has(name)) {
            const e = lower.indexOf(`</${name}`, i);
            i = e < 0 ? s.length : e;
        }
    }
    if (!deep) return { html: s, deep: false };
    parts.push(s.slice(from));
    return { html: parts.join(''), deep: true };
}
function heightPx(el) {
    const s = styleOf(el);
    const h = px(s.height);
    if (Number.isFinite(h)) return h;
    return px(el.attribs && el.attribs.height);
}
function widthPx(el) {
    const a = px(el.attribs && el.attribs.width);
    if (Number.isFinite(a)) return a;
    return px(styleOf(el).width);
}
const textOf = (node) => {
    if (node.type === 'text') return node.data;
    if (!node.children) return '';
    return node.children.map(textOf).join('');
};
const MEDIA_TAGS = new Set(['img', 'video', 'svg', 'canvas', 'iframe', 'picture', 'object', 'embed']);
const hasMedia = (node) => !!node.children && node.children.some(c => (c.type === 'tag' && MEDIA_TAGS.has(c.name)) || hasMedia(c));
// (0.6.279) A picture a reader sees inside text set to a tiny size: font-size hides text, never pictures. Email templates
// set font-size:0 on the cells that hold a logo, icons or store buttons (it removes the gaps around them); those links
// read as hidden, so the AI was told an email had 2 links where the reader saw 9. A picture shows unless its own
// markup or a wrapper's hides it (display:none, zero opacity or height, visibility) or it is a tracking pixel.
const isPixel = (img) => { const w = widthPx(img), h = px(img.attribs && img.attribs.height); return (Number.isFinite(w) && w <= 3) || (Number.isFinite(h) && h <= 3); };
function seenPicture(node, markup) {
    for (const c of node.children || []) {
        if (c.type !== 'tag') continue;
        const ms = markupState(c, markup);
        if (ms.hard || ms.invisible) continue;
        if (c.name === 'img' && !isPixel(c)) return true;
        if (seenPicture(c, ms)) return true;
    }
    return false;
}
// (non-breaking spaces as plain spaces)
const decode = (s) => String(s || '').replace(/ /g, ' ');

// Reads the HTML. Returns { visibleText, hiddenText, preheader, layout: [...], links: [{ text, href, hidden,
// afterGap, quoted }], pictures, quotedText }. Hidden and quoted text are kept up to MAX_TEXT each.
// (0.6.103) reply: whether the email answers another (In-Reply-To or References). Only then does quote markup (a
// blockquote, Gmail's and others' quote classes) set text apart as an earlier message: the sender writes that markup,
// and a new email wrapped in it hid its links from every check. Links in a quote are kept too, marked quoted: they are
// looked up (security services, phishing lists, site age) but not judged by their own text.
const LINK_ROOM = { visible: 500, other: 300, inert: 50 };
function readHtml(html, { reply = true } = {}) {
    const bounded = boundHtml(html);
    const doc = parseDocument(bounded.html, { decodeEntities: true, lowerCaseTags: true, lowerCaseAttributeNames: true });
    let over = '';   // (0.6.220) the visible text past MAX_TEXT, up to MIDDLE_MAX + TAIL_TEXT characters (middleText)
    let visible = '', rest = '', hidden = '', quoted = '', afterGap = 0, gapSeen = false, preheader = '', pictures = 0;
    const links = [], kept = { visible: 0, other: 0, inert: 0 };
    let truncated = false;
    const push = (where, t) => {
        // The visible text past MAX_TEXT: only its last TAIL_TEXT characters are kept (rest), for headTail.
        if (where === 'visible') { if (visible.length < MAX_TEXT) visible += t; else { rest += t; if (rest.length > 4 * TAIL_TEXT) rest = rest.slice(-TAIL_TEXT); if (over.length < MIDDLE_MAX + TAIL_TEXT) over += t; } }
        else if (where === 'hidden') { if (hidden.length < MAX_TEXT) hidden += t; }
        else if (quoted.length < MAX_TEXT) quoted += t;
    };
    function walk(node, state) {
        if (node.type === 'text') {
            const t = decode(node.data);
            if (!t.trim()) { if (state.where === 'visible' && !gapSeen) push('visible', ' '); return; }
            // Text past the blank gap isn't read as visible: only its length counts (filler).
            if (gapSeen && state.where === 'visible') { afterGap += t.trim().length; return; }
            push(state.where, t);
            return;
        }
        if (node.type !== 'tag' && node.type !== 'root' && node.type !== 'script' && node.type !== 'style') return;
        const name = node.name || '';
        if (node.type === 'script' || node.type === 'style' || SKIP_TAGS.has(name)) return;
        const ms = markupState(node, state.markup);
        let base = state.base;
        if (reply && base === 'visible' && (name === 'blockquote' || QUOTE_CLASSES.test((node.attribs && node.attribs.class) || ''))) base = 'quoted';
        // (0.6.279) Only too-small text hides a picture or a link made of one? Then it is seen (seenPicture).
        const shown = ms.tiny && !ms.hard && !ms.invisible && (name === 'img' ? !isPixel(node) : name === 'a' && seenPicture(node, ms));
        const where = ms.hard || (ms.tiny && !shown) || ms.invisible ? 'hidden' : base;
        if (where === 'hidden' && state.where === 'visible') {
            const t = textOf(node).replace(/\s+/g, ' ').trim();
            // The preheader: the first hidden text (10 to 300 characters) before any visible text, the line an
            // inbox shows as a preview.
            if (!preheader && t.length >= 10 && t.length <= 300 && !visible.trim()) preheader = t;
        }
        // An empty spacer at least GAP_PX tall: everything after it is out of the reader's sight.
        // (0.6.118) Never a picture itself: a tall photo (an <img height="1440">) was taken for a blank spacer, and a reply's
        // quoted conversation below it for hidden filler.
        if (where === 'visible' && !gapSeen && name && !MEDIA_TAGS.has(name) && heightPx(node) >= GAP_PX && !textOf(node).trim() && !hasMedia(node)) { gapSeen = true; return; }
        // A picture counts as content when visible, not a tracking pixel (3 px or less) and PICTURE_MIN_PX wide or
        // of no stated width.
        if (name === 'img') {
            const w = widthPx(node), h = px(node.attribs && node.attribs.height);
            const pixel = (Number.isFinite(w) && w <= 3) || (Number.isFinite(h) && h <= 3);
            if (where === 'visible' && !gapSeen && !pixel && (!Number.isFinite(w) || w >= PICTURE_MIN_PX)) pictures++;
        }
        // A link's text is its pictures' alt text when it has no text of its own. (0.6.103) Links in the quoted earlier
        // messages are kept, marked quoted (looked up, not judged by their text).
        // (0.6.108) Kept by kind, each kind its own room: links the reader sees (VISIBLE_LINKS), hidden or quoted ones
        // (OTHER_LINKS), and anchors that go nowhere on the web (#…, mailto:, tel:, sms:; INERT_LINKS). Before, the first 300
        // anchors of any kind were kept, so 300 hidden or "#" anchors put the real link out of every check; a link left
        // out now sets linksTruncated (a campaign dismissal then covers nothing: pipeline.js releasedCovers).
        let room = false;
        if (name === 'a' && node.attribs && node.attribs.href) {
            const inert = /^\s*(#|mailto:|tel:|sms:)/i.test(node.attribs.href);
            const kind = inert ? 'inert' : where === 'visible' ? 'visible' : 'other';
            if (kept[kind] < LINK_ROOM[kind]) { kept[kind]++; room = true; } else if (kind !== 'inert') truncated = true;
        }
        if (room) {
            const alt = [];
            (function imgs(n) { for (const c of n.children || []) { if (c.type === 'tag' && c.name === 'img' && c.attribs && c.attribs.alt) alt.push(c.attribs.alt); imgs(c); } })(node);
            links.push(Object.assign({ text: (textOf(node).replace(/\s+/g, ' ').trim() || alt.join(' ')).slice(0, 2000), href: node.attribs.href.trim().slice(0, 8192), hidden: where === 'hidden', afterGap: gapSeen },
                where === 'quoted' || (where === 'hidden' && base === 'quoted') ? { quoted: true } : {}));
        }
        const block = BLOCK_TAGS.has(name);
        if (block && where === 'visible' && !gapSeen) push('visible', '\n');
        for (const c of node.children || []) walk(c, { where, base, markup: ms });
        if (block && where === 'visible' && !gapSeen) push('visible', '\n');
        if (name === 'td' && where === 'visible' && !gapSeen) push('visible', ' ');
    }
    walk(doc, { where: 'visible', base: 'visible', markup: { hard: false, tiny: false, invisible: false } });
    const clean = (t) => t.replace(/[ \t\f\v]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n').trim();
    let visibleText = clean(headTail(visible + rest));
    // (0.6.220) The middle headTail left out: of everything kept when it all fit, else from HEAD_TEXT to where over stopped.
    const whole = visible + over;
    const middleText = visible.length + rest.length <= MAX_TEXT ? '' : clean(over.length < MIDDLE_MAX + TAIL_TEXT ? middleOf(whole) : whole.slice(HEAD_TEXT, HEAD_TEXT + MIDDLE_MAX));
    const layout = [];
    if (gapSeen && afterGap >= FILLER_MIN) layout.push('text after a large blank gap');
    // Under 60 visible characters with a picture: an email of pictures, whose preheader stands in for its text.
    if (visibleText.replace(/\s+/g, '').length < 60 && pictures > 0) {
        layout.push('images only');
        if (preheader) visibleText = `${preheader}\n${visibleText}`.trim();
    }
    return Object.assign({ visibleText, hiddenText: clean(hidden), quotedText: clean(quoted), preheader, layout, links, pictures }, middleText ? { middleText } : {}, bounded.deep ? { deepMarkup: true } : {}, truncated ? { linksTruncated: true } : {});
}

module.exports = { readHtml, hiddenByOwnMarkup, markupState, boundHtml, headTail, middleOf, MIDDLE_MAX, GAP_PX, FILLER_MIN, MAX_TEXT, HEAD_TEXT, TAIL_TEXT };
