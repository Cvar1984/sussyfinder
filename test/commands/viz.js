// `test/run viz`: builds docs/tree-model/data.json, the data behind the tree
// model page (docs/tree-model/index.html), from the checked-out corpora and
// the shipped ml-model.json.
//  - Bucket names: test/php/features.php tokenizes the sampled files with
//    main.php's feature code and counts each feature string per label, so a
//    bucket is shown as the strings that hash into it.
//  - Bucket stats: how often each bit is set in shells and benign files, and
//    its average push on the logit. Every step of a tree walk credits its
//    bucket with the change in the mean leaf below it (unweighted: the model
//    file has no training counts).
//  - The trees' depth and leaf range, a histogram of whole-file logits, and
//    the example files' bitmaps.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ROOT, MAIN, PHP_JOBS } = require('../lib/paths');
const { loadCorpora, isCheckedOut, isShellSample, corpusRows } = require('../lib/corpora');
const { phpJob, jobJson, execAsync } = require('../lib/php');
const { readModel } = require('../lib/scanner');
const { tempDir } = require('../lib/cleanup');
const ml = require('../lib/ml');

const OUT = path.join(ROOT, 'docs', 'tree-model', 'data.json');
const FEATURES_PHP = path.join(PHP_JOBS, 'features.php');
const LEAF = 0x80;
// [name on the page, corpus, path in it]
const EXAMPLES = [
    ['b374k shell', 'b374k', 'index.php'],
    ['WSO shell', 'josexv1-wso-webshell', 'wso.5.1.4.php'],
    ['p0wny shell', 'p0wny-shell', 'shell.php'],
    ['WordPress post.php', 'wordpress-6.6', 'wp-includes/post.php'],
    ['WordPress index.php', 'wordpress-6.6', 'index.php'],
];
// Whole-file logits binned 1 wide over [-HIST, HIST)
const HIST = 40;

/** A seeded generator, so the same corpora give the same sample */
function random(seed) {
    let s = seed;
    return () => (s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x80000000;
}

/**
 * Every shell sample and a uniform sample of `nBenign` benign files (one
 * copy per MD5 within a label), plus the example rows.
 */
async function sampleFiles(nBenign, seed) {
    const key = ml.featureKey(), rnd = random(seed);
    const shells = [], benign = [], seen = { shell: new Set(), benign: new Set() }, examples = new Map();
    for (const c of loadCorpora().filter(isCheckedOut)) {
        for (const r of corpusRows(c, await ml.extractCorpus(c, key))) {
            if (!r.ml_features || r.is_htaccess) continue;
            const ex = EXAMPLES.find(([, corpus, p]) => corpus === c.name && p === r.path);
            if (ex) examples.set(ex[0], { c, r });
            if (c.label === 'shell') {
                if (!isShellSample(r) || seen.shell.has(r.md5)) continue;
                seen.shell.add(r.md5);
                shells.push({ file: path.join(c.dir, r.path), hex: r.ml_features });
            } else {
                if (seen.benign.has(r.md5)) continue;
                seen.benign.add(r.md5);
                // Reservoir sampling: every benign file equally likely, in one pass
                const item = { file: path.join(c.dir, r.path), hex: r.ml_features }, j = Math.floor(rnd() * seen.benign.size);
                if (benign.length < nBenign) benign.push(item);
                else if (j < nBenign) benign[j] = item;
            }
        }
    }
    return { shells, benign, benignTotal: seen.benign.size, examples };
}

/** Feature string => [bucket, shell files, benign files], from features.php over the files in parallel */
async function featureCounts(shells, benign) {
    const dir = tempDir('sussy-viz-');
    const lines = shells.map(f => 'shell\t' + f.file).concat(benign.map(f => 'benign\t' + f.file));
    const jobs = Math.max(1, Math.min(os.cpus().length, 8));
    const counts = new Map();
    await Promise.all(Array.from({ length: jobs }, async (_, j) => {
        const list = path.join(dir, `list${j}`), out = path.join(dir, `out${j}`);
        fs.writeFileSync(list, lines.filter((_, i) => i % jobs === j).join('\n') + '\n');
        jobJson(await execAsync('php', [phpJob(path.join(dir, `job${j}.php`), FEATURES_PHP, { SUSSY_MAIN: MAIN, SUSSY_LIST: list, SUSSY_OUT: out })]));
        // A string from a file that isn't UTF-8 keeps its readable part
        for (const line of fs.readFileSync(out, 'utf8').split('\n')) {
            if (!line) continue;
            const [bucket, cs, cb] = line.split('\t', 3);
            const f = line.slice(bucket.length + cs.length + cb.length + 3).replace(/\uFFFD/g, '?');
            const e = counts.get(f) || [+bucket, 0, 0];
            e[1] += +cs;
            e[2] += +cb;
            counts.set(f, e);
        }
    }));
    return counts;
}

/** The model's trees with each node's offsets, the mean leaf under every child, and per-tree shape stats */
function forest(model) {
    const t = ml.trees(model), T = t.shape.length;
    const nOff = new Uint32Array(T), lOff = new Uint32Array(T);
    for (let k = 1; k < T; k++) { nOff[k] = nOff[k - 1] + t.shape[k - 1] - 1; lOff[k] = lOff[k - 1] + t.shape[k - 1]; }
    const mean = new Float64Array(t.feat.length), depth = [], lo = [], hi = [];
    for (let k = 0; k < T; k++) {
        // [leaf sum, leaf count, depth] under child c, filling mean[] for internal nodes
        const walk = c => {
            if (c >= LEAF) return [t.leaf[lOff[k] + c - LEAF], 1, 0];
            const i = nOff[k] + c, a = walk(t.unset[i]), b = walk(t.set[i]);
            mean[i] = (a[0] + b[0]) / (a[1] + b[1]);
            return [a[0] + b[0], a[1] + b[1], 1 + Math.max(a[2], b[2])];
        };
        depth.push(walk(t.shape[k] > 1 ? 0 : LEAF)[2]);
        const leaves = t.leaf.subarray(lOff[k], lOff[k] + t.shape[k]);
        lo.push(Math.min(...leaves));
        hi.push(Math.max(...leaves));
    }
    const childMean = (k, c) => c >= LEAF ? t.leaf[lOff[k] + c - LEAF] : mean[nOff[k] + c];
    return { t, T, nOff, childMean, depth, lo, hi };
}

/**
 * Score `samples` (hex bitmaps), adding each bucket's push to `push`, how
 * often it is set to `rate`, and the logit to `hist`.
 */
function attribute(F, model, samples, push, rate, hist) {
    const { t, T, nOff, childMean } = F, has = new Uint8Array(model.buckets);
    for (const s of samples) {
        const bits = ml.decodeBits(s.hex);
        for (const b of bits) { has[b] = 1; rate[b]++; }
        let z = model.bias;
        for (let k = 0; k < T; k++) {
            let c = t.shape[k] > 1 ? 0 : LEAF;
            while (c < LEAF) {
                const i = nOff[k] + c, next = has[t.feat[i]] ? t.set[i] : t.unset[i];
                push[t.feat[i]] += childMean(k, next) - childMean(k, c);
                c = next;
            }
            z += childMean(k, c);
        }
        hist[Math.max(0, Math.min(2 * HIST - 1, Math.floor(z + HIST)))]++;
        for (const b of bits) has[b] = 0;
    }
}

const round = (x, d) => +x.toFixed(d);

async function build(nBenign, seed) {
    const model = readModel(), NB = model.buckets, F = forest(model);
    const { shells, benign, benignTotal, examples } = await sampleFiles(nBenign, seed);
    const push = { shell: new Float64Array(NB), benign: new Float64Array(NB) };
    const rate = { shell: new Uint32Array(NB), benign: new Uint32Array(NB) };
    const hist = { shell: new Uint32Array(2 * HIST), benign: new Uint32Array(2 * HIST) };
    attribute(F, model, shells, push.shell, rate.shell, hist.shell);
    attribute(F, model, benign, push.benign, rate.benign, hist.benign);

    const splits = new Uint32Array(NB);
    for (const f of F.t.feat) splits[f]++;
    const counts = await featureCounts(shells, benign);
    const byBucket = new Map();
    for (const [f, [b, cs, cb]] of counts) {
        if (!splits[b]) continue;
        if (!byBucket.has(b)) byBucket.set(b, []);
        byBucket.get(b).push([f.length > 60 ? f.slice(0, 57) + '...' : f, cs, cb]);
    }
    const ns = shells.length, nb = benign.length, buckets = {};
    for (let b = 0; b < NB; b++) {
        if (!splits[b]) continue;
        const list = (byBucket.get(b) || []).sort((x, y) => (y[1] + y[2]) - (x[1] + x[2]));
        buckets[b] = {
            n: splits[b], f: list.slice(0, 5), k: list.length,
            rs: round(rate.shell[b] / ns, 4), rb: round(rate.benign[b] / nb, 4),
            cs: round(push.shell[b] / ns, 4), cb: round(push.benign[b] / nb, 4),
        };
    }
    const missing = EXAMPLES.filter(([name]) => !examples.has(name)).map(([name]) => name);
    return {
        missing,
        data: {
            stats: {
                trees: model.trees, buckets: NB, bias: model.bias, nodes: F.t.feat.length, leaves: F.t.leaf.length,
                used: Object.keys(buckets).length, dict: counts.size, nShell: ns, nBenign: nb, files: { shell: ns, benign: benignTotal },
            },
            depth: F.depth, lo: F.lo.map(x => round(x, 4)), hi: F.hi.map(x => round(x, 4)),
            hist: { shell: Array.from(hist.shell), benign: Array.from(hist.benign) },
            buckets,
            examples: EXAMPLES.filter(([name]) => examples.has(name)).map(([name, corpus, p]) => {
                const { c, r } = examples.get(name);
                return { name, label: c.label, path: corpus + '/' + p, tokens: r.total_tokens, hex: r.ml_features, units: r.ml_units || [] };
            }),
        },
    };
}

module.exports = {
    name: 'viz',
    summary: 'build the data behind docs/tree-model/ from the corpora and ml-model.json; --write saves it',
    about: `
Builds docs/tree-model/data.json for the tree model page: the feature strings
in each bucket the trees test (main.php's feature code over the sampled
files, tokenized, never run), how often each bucket is set in shells and in
benign files and its average push on the logit, the trees' depth and leaf
range, a histogram of whole-file logits, and the example files' bitmaps.

Uses every shell sample and a seeded sample of --benign benign files from the
checked-out corpora. Rerun with --write after retraining the model.

To view the page, serve the repository root (php -S localhost:8000) and open
/docs/tree-model/.`,
    options: {
        benign: { type: 'string', default: '20000', help: 'benign files to sample' },
        seed: { type: 'string', default: '9', help: 'sample seed' },
        write: { type: 'boolean', help: 'write docs/tree-model/data.json' },
    },
    examples: ['test/run viz', 'test/run viz --write'],
    async run(args) {
        const { data, missing } = await build(parseInt(args.benign, 10), parseInt(args.seed, 10));
        const s = data.stats;
        console.log(`${s.nShell} shells, ${s.nBenign} of ${s.files.benign} benign files; ${s.used} of ${s.buckets} buckets tested, ` +
            `${s.dict} feature strings`);
        const top = Object.entries(data.buckets).sort((a, b) => (b[1].cs - b[1].cb) - (a[1].cs - a[1].cb)).slice(0, 5);
        console.log('most separating: ' + top.map(([b, v]) => `${b} (${v.f.slice(0, 2).map(f => f[0]).join(', ')})`).join('; '));
        if (missing.length) console.log('examples not found (corpus not checked out?): ' + missing.join(', '));
        if (args.write) {
            fs.mkdirSync(path.dirname(OUT), { recursive: true });
            fs.writeFileSync(OUT, JSON.stringify(data));
            console.log('wrote ' + path.relative(ROOT, OUT));
        }
        return 0;
    },
};
