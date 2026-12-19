'use strict';
// (0.6.271) Search in Help and Settings: the Help docs (HELP_DOCS in server.js, as the Help pages show them) split into
// their sections at each heading, and a query's words looked for in each. A section matches when every word is in its
// heading or its text; a word in the heading counts more. Each result names the doc, the section's heading and the
// heading's anchor (the same slug the dashboard gives the heading: public/app.js, headingSlug), and a short line of
// the text around the first word found, Markdown taken out. The service keeps no query.

// The heading's anchor: its words without Markdown, lower case, joined by "-". The dashboard makes the same
// (public/app.js headingSlug); a second heading with the same words gets "-2", a third "-3".
function headingSlug(text) {
    return plain(text).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'section';
}
// Markdown taken out of a line: links to their words, code and emphasis marks, table bars, list marks.
function plain(text) {
    return String(text)
        .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
        .replace(/`([^`]*)`/g, '$1')
        .replace(/\*\*|__/g, '')
        .replace(/(^|[\s(])[*_]([^*_\s][^*_]*?)[*_](?=[\s).,;:!?]|$)/g, '$1$2')
        .replace(/<[^>]+>/g, '')
        .replace(/^\s*(?:[-*]|\d+\.)\s+/, '')
        .replace(/\s*\|\s*/g, ' · ').replace(/^ · | · $/g, '')
        .replace(/\s+/g, ' ').trim();
}
// A doc's Markdown → its sections: { heading, level, slug, path (the headings above it), text }. What comes before the
// first heading is the doc's own first section (heading: the doc's title, no slug).
function sectionsOf(title, markdown) {
    const out = [], seen = new Map(), stack = [];
    let cur = { heading: title, level: 0, slug: null, path: [], lines: [] }, code = false;
    out.push(cur);
    for (const line of String(markdown).split('\n')) {
        if (/^\s*```/.test(line)) { code = !code; cur.lines.push(line); continue; }
        const hd = !code && /^(#{1,4})\s+(.*)$/.exec(line);
        if (!hd) { cur.lines.push(line); continue; }
        const level = hd[1].length, heading = plain(hd[2]);
        const base = headingSlug(hd[2]), n = (seen.get(base) || 0) + 1;
        seen.set(base, n);
        while (stack.length && stack[stack.length - 1].level >= level) stack.pop();
        cur = { heading, level, slug: n > 1 ? `${base}-${n}` : base, path: stack.map(s => s.heading), lines: [] };
        stack.push(cur);
        out.push(cur);
    }
    return out.map(s => ({ heading: s.heading, level: s.level, slug: s.slug, path: s.path, text: s.lines.join('\n') }))
        .filter(s => s.slug || s.text.trim());
}
// The query's words: letters and digits (and an inner . - _ @, so "settings.env" and "x-spruce" stay one), lower case,
// each once; at most 8.
function queryWords(q) {
    const words = String(q || '').toLowerCase().match(/[a-z0-9]+(?:[.\-_@][a-z0-9]+)*/g) || [];
    return [...new Set(words)].slice(0, 8);
}
const count = (hay, w) => { let n = 0, i = hay.indexOf(w); while (i !== -1 && n < 20) { n++; i = hay.indexOf(w, i + w.length); } return n; };
// The line to show: the first one of the section's text holding the most of the words, cut to about 180 characters
// around the first word found in it.
function snippetOf(text, words) {
    const lines = text.split('\n').filter(l => l.trim() && !/^\s*```/.test(l) && !/^\s*\|[\s:|-]+\|\s*$/.test(l)).map(plain).filter(Boolean);
    let best = null, bestN = 0;
    for (const l of lines) { const low = l.toLowerCase(), n = words.filter(w => low.includes(w)).length; if (n > bestN) { best = l; bestN = n; if (n === words.length) break; } }
    if (!best) best = lines[0] || '';
    if (best.length <= 180) return best;
    const low = best.toLowerCase(), at = Math.min(...words.map(w => low.indexOf(w)).filter(i => i >= 0).concat([0]));
    const start = Math.max(0, at - 60), end = Math.min(best.length, start + 180);
    return `${start ? '…' : ''}${best.slice(start, end).trim()}${end < best.length ? '…' : ''}`;
}
// docs: [{ id, title, markdown }]. → [{ doc, docTitle, heading, slug, path, snippet, score }], best first, at most limit.
function searchDocs(docs, q, { limit = 20 } = {}) {
    const words = queryWords(q);
    if (!words.length || words.every(w => w.length < 2)) return [];
    const phrase = words.join(' '), found = [];
    for (const d of docs) {
        for (const s of d.sections || sectionsOf(d.title, d.markdown)) {
            const head = s.heading.toLowerCase(), body = plain(s.text).toLowerCase() + ' ' + s.text.toLowerCase();
            if (!words.every(w => head.includes(w) || body.includes(w))) continue;
            let score = 0;
            for (const w of words) score += (head.includes(w) ? 10 : 0) + Math.min(5, count(body, w));
            if (words.length > 1 && head.includes(phrase)) score += 20;
            else if (words.length > 1 && body.includes(phrase)) score += 6;
            if (words.every(w => head.includes(w))) score += 8;
            if (s.level >= 2) score += 1;   // a section of its own, more to the point than a whole chapter
            found.push({ doc: d.id, docTitle: d.title, heading: s.heading, slug: s.slug, path: s.path, snippet: snippetOf(s.text, words), score: score * (d.weight || 1) });
        }
    }
    return found.sort((a, b) => b.score - a.score).slice(0, Math.max(1, Math.min(50, limit)));
}

// (0.6.272) For Ask the docs (src/ask.js): a question in plain words, so not every word must be there. Common words
// are left out, and each section is scored with BM25 (rarer words count more; a long section doesn't win only by
// length), its heading's words counting three times and each word of the question in it adding a quarter; a doc's weight (d.weight, 1 if none) multiplies its sections' scores
// (the changelog's: less than the guides').
const STOP = new Set(('a an and are as at be been but by can could did do does doing for from had has have how i if in into is it its '
    + 'me my no not of on or our so some than that the their them then there these they this those to too us was we were what when '
    + 'where which while who whom why will with would you your yes about after again all also am any because before between both '
    + 'each few further here just more most much only other out over own same should such under until up very via shall may might '
    + 'get got gets make makes need needs want wants tell show use used using does doesnt dont isnt cant wont thing things way '
    + 'turn turned switch set change happen happened mean means know work works go goes going please explain').split(' '));
const stem = (w) => (w.length > 4 ? w.replace(/(ing|ed|es|s)$/, '') : w);
function tokens(text) { return (String(text).toLowerCase().match(/[a-z0-9]+(?:[._-][a-z0-9]+)*/g) || []).filter(w => !STOP.has(w) && w.length > 1).map(stem); }
const indexCache = new WeakMap();
function indexOf(sections) {
    if (indexCache.has(sections)) return indexCache.get(sections);
    const idx = sections.map(s => { const tf = new Map(), body = tokens(s.text), head = tokens(s.heading); for (const w of body) tf.set(w, (tf.get(w) || 0) + 1); for (const w of head) tf.set(w, (tf.get(w) || 0) + 3); return { tf, head: new Set(head), len: body.length + head.length * 3 }; });
    indexCache.set(sections, idx);
    return idx;
}
// docs: [{ id, title, sections }] → [{ doc, docTitle, heading, slug, path, text, score }], best first.
function rankSections(docs, q, { limit = 10 } = {}) {
    const words = [...new Set(tokens(q))].slice(0, 30);
    if (!words.length) return [];
    const all = [];
    for (const d of docs) { const sections = d.sections || sectionsOf(d.title, d.markdown), idx = indexOf(sections); sections.forEach((s, i) => all.push({ d, s, x: idx[i] })); }
    const N = all.length, avg = all.reduce((n, e) => n + e.x.len, 0) / Math.max(1, N);
    const df = new Map(words.map(w => [w, all.filter(e => e.x.tf.has(w)).length]));
    const k1 = 1.2, b = 0.75;
    return all.map(({ d, s, x }) => {
        let score = 0, hit = 0, inHead = 0;
        for (const w of words) {
            const f = x.tf.get(w);
            if (!f) continue;
            hit++;
            if (x.head.has(w)) inHead++;
            const idf = Math.log(1 + (N - df.get(w) + 0.5) / (df.get(w) + 0.5));
            score += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * x.len / avg));
        }
        return hit ? { doc: d.id, docTitle: d.title, heading: s.heading, slug: s.slug, path: s.path, text: s.text, score: score * (0.5 + hit / words.length) * (1 + 0.25 * inHead) * (d.weight || 1) } : null;
    }).filter(Boolean).sort((a, b2) => b2.score - a.score).slice(0, limit);
}
// A long section cut to its paragraphs holding the question's words (in their order), up to max characters.
function excerpt(text, q, max = 6000) {
    if (text.length <= max) return text;
    const words = new Set(tokens(q));
    const paras = text.split(/\n\s*\n/);
    const scored = paras.map((p, i) => ({ i, p, n: tokens(p).filter(w => words.has(w)).length })).filter(x => x.n);
    scored.sort((a, b) => b.n - a.n);
    const keep = new Set(), out = [];
    let size = 0;
    for (const x of scored) { if (size + x.p.length > max) continue; keep.add(x.i); size += x.p.length; }
    if (!keep.size) return text.slice(0, max);
    paras.forEach((p, i) => { if (keep.has(i)) out.push(p); });
    return out.join('\n\n');
}

module.exports = { headingSlug, plain, sectionsOf, queryWords, snippetOf, searchDocs, rankSections, excerpt, tokens };
