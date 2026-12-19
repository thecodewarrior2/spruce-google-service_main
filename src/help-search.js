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
            found.push({ doc: d.id, docTitle: d.title, heading: s.heading, slug: s.slug, path: s.path, snippet: snippetOf(s.text, words), score });
        }
    }
    return found.sort((a, b) => b.score - a.score).slice(0, Math.max(1, Math.min(50, limit)));
}

module.exports = { headingSlug, plain, sectionsOf, queryWords, snippetOf, searchDocs };
