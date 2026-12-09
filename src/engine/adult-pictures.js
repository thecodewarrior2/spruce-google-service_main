'use strict';
// (0.6.192) The adult-picture check (Settings → Policy → Adult pictures, off by default): a small picture classifier,
// adult-pictures (nsfwjs's MobileNetV2, MIT, as ONNX), from TinyPhishLLM's model/adult-pictures/ like phish-tiny
// (vendor/spruce/VENDOR.json pins it; tools/fetch-model.js downloads it; never committed here). It runs here, on the
// pictures already in the email; nothing is sent anywhere and nothing of the picture is kept, only the score.
//
// Of its five answers (Drawing, Hentai, Neutral, Porn, Sexy) only Porn and Hentai count (explicit photos and drawings): the
// maintainer's rule. Sexy (swimwear, underwear, suggestive poses) never does. It makes mistakes (much bare skin: a beach
// photo, a baby, art, a health picture), so a picture's answer alone never makes an email suspicious (analyze.js).
const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '..', '..', 'vendor', 'spruce', 'models', 'adult-pictures');
const SIZE = 224;
const COUNTED = ['Porn', 'Hentai'];
let sessionP = null, manifest = null;

function available() { return fs.existsSync(path.join(DIR, 'model.onnx')) && fs.existsSync(path.join(DIR, 'model.json')); }
function session() {
    if (!sessionP) {
        manifest = JSON.parse(fs.readFileSync(path.join(DIR, 'model.json'), 'utf8'));
        const ort = require('onnxruntime-node');
        sessionP = ort.InferenceSession.create(path.join(DIR, 'model.onnx'), {
            graphOptimizationLevel: 'basic', intraOpNumThreads: 1, interOpNumThreads: 1, executionMode: 'sequential' });
        sessionP.catch(() => { sessionP = null; });
    }
    return sessionP;
}

// RGBA (width × height) → the model's input: RGB at 224×224, bilinear with the corners aligned (as nsfwjs resizes), each
// value / 255; a transparent pixel is put on white.
function toInput(rgba, width, height) {
    const out = new Float32Array(SIZE * SIZE * 3);
    const sx = width > 1 ? (width - 1) / (SIZE - 1) : 0, sy = height > 1 ? (height - 1) / (SIZE - 1) : 0;
    const px = (x, y, c) => { const i = (y * width + x) * 4, a = rgba[i + 3] / 255; return (rgba[i + c] * a + 255 * (1 - a)) / 255; };
    for (let y = 0; y < SIZE; y++) {
        const fy = y * sy, y0 = Math.floor(fy), y1 = Math.min(y0 + 1, height - 1), dy = fy - y0;
        for (let x = 0; x < SIZE; x++) {
            const fx = x * sx, x0 = Math.floor(fx), x1 = Math.min(x0 + 1, width - 1), dx = fx - x0;
            for (let c = 0; c < 3; c++) {
                const top = px(x0, y0, c) * (1 - dx) + px(x1, y0, c) * dx, bottom = px(x0, y1, c) * (1 - dx) + px(x1, y1, c) * dx;
                out[(y * SIZE + x) * 3 + c] = top * (1 - dy) + bottom * dy;
            }
        }
    }
    return out;
}

// The model's five answers for an input already at 224×224 (Float32Array), { Drawing, Hentai, … }.
async function classify(input) {
    const s = await session();
    const ort = require('onnxruntime-node');
    const r = await s.run({ input: new ort.Tensor('float32', input, [1, SIZE, SIZE, 3]) });
    const p = Array.from(r.probabilities.data);
    return Object.fromEntries(manifest.classes.map((c, i) => [c, p[i]]));
}
// A picture's score: the larger of the counted answers (Porn, Hentai), 0 to 1.
async function scoreOf(rgba, width, height) {
    const p = await classify(toInput(rgba, width, height));
    return Math.max(...COUNTED.map(c => p[c] || 0));
}
const version = () => { try { return JSON.parse(fs.readFileSync(path.join(DIR, 'model.json'), 'utf8')).version || ''; } catch (e) { return ''; } };

module.exports = { available, classify, scoreOf, toInput, version, COUNTED, SIZE, DIR };
