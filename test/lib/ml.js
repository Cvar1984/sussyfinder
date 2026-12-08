// The ML pipeline as plain functions, used by `test/run train` and tested by
// `test/run unit`: feature extraction with a per-corpus cache, sample
// building (labels, de-duplication), shell clustering, stable folds and caps,
// hidden-layer (and, for comparison, logistic-regression) training on packed
// features in worker threads, int8 quantization and the scorer that mirrors
// main.php's mlLogit().
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');
const { MAIN, PHP_JOBS, ROW_CACHE: CACHE_DIR } = require('./paths');
const { phpJob, runResumable, execAsync, readRows } = require('./php');
const { isHost, pairUp, runInjection } = require('./inject');
const { tempDir } = require('./cleanup');
const { isRunnable, notShells, corpusRows } = require('./corpora');
const { constant, extractorSource } = require('./scanner');
const { sha1, groupBy } = require('./util');

const EXTRACT_PHP = path.join(PHP_JOBS, 'extract.php');
const INJECT_PHP = path.join(PHP_JOBS, 'inject.php');

// --- Features ---

/**
 * Cache key: main.php's extractor and test/php/extract.php. Not the checkout
 * path, so a clone elsewhere reuses the same cache.
 */
const featureKey = () => sha1(extractorSource() + fs.readFileSync(EXTRACT_PHP, 'utf8')).slice(0, 12);
// A corpus's exclude list decides which files its checkout holds, so it is part of the key
const cacheFile = (c, key) => path.join(CACHE_DIR, `${c.name}-${(c.commit || 'local').slice(0, 10)}-` +
    `${c.exclude && c.exclude.length ? sha1(key + '\n' + c.exclude.join('\n')).slice(0, 12) : key}.jsonl`);

/**
 * Run main.php's extractor over `dir`, writing one JSON row per file (paths
 * relative to `dir`) to `outFile`. A file PHP crashes on is skipped and
 * reported. Rows stream to disk, so corpus size isn't limited by memory.
 */
async function extractTo(dir, outFile) {
    const state = fs.mkdtempSync(path.join(os.tmpdir(), 'sussy-ml-'));
    try {
        const job = phpJob(path.join(state, 'job.php'), EXTRACT_PHP, {
            SUSSY_MAIN: MAIN, SUSSY_STATE: state, SUSSY_DIRS: [dir], SUSSY_SKIP: path.join(state, 'skip'), SUSSY_RELATIVE: '1',
        });
        const read = name => { try { return fs.readFileSync(path.join(state, name), 'utf8'); } catch (e) { return ''; } };
        const { summary, crashed } = await runResumable({ run: () => execAsync('php', [job]), read, skipFile: path.join(state, 'skip') });
        if (!summary) throw new Error('feature extraction failed for ' + dir);
        crashed.forEach(f => process.stderr.write(`PHP crashed on ${f}, skipped\n`));
        fs.copyFileSync(path.join(state, 'rows'), outFile + '.tmp');
        fs.renameSync(outFile + '.tmp', outFile);
    } finally {
        fs.rmSync(state, { recursive: true, force: true });
    }
    return outFile;
}

/**
 * A corpus's rows from the cache (one file per corpus commit and feature
 * key), extracting them on a miss; this corpus's files under any other key
 * are removed. Resolves to the cache path.
 */
async function extractCorpus(c, key) {
    const cache = cacheFile(c, key);
    if (fs.existsSync(cache)) return cache;
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    await extractTo(c.dir, cache);
    const stale = new RegExp(`^${c.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}-([0-9a-f]{10}|local)-[0-9a-f]{12}\\.jsonl$`);
    fs.readdirSync(CACHE_DIR).filter(f => stale.test(f) && path.join(CACHE_DIR, f) !== cache).forEach(f => fs.rmSync(path.join(CACHE_DIR, f)));
    return cache;
}

// Hex digit -> value by char code (parseInt per digit is several times slower)
const NIBBLE = new Uint8Array(128);
'0123456789abcdef'.split('').forEach((ch, i) => { NIBBLE[ch.charCodeAt(0)] = i; NIBBLE[ch.toUpperCase().charCodeAt(0)] = i; });
const scratch = new Uint16Array(1 << 16);
/** Set-bit indices of an ml_features hex bitmap */
function decodeBits(hex) {
    let n = 0;
    for (let i = 0, k = 0; i < hex.length; i++, k += 4) {
        const v = NIBBLE[hex.charCodeAt(i) & 127];
        if (v & 1) scratch[n++] = k;
        if (v & 2) scratch[n++] = k + 1;
        if (v & 4) scratch[n++] = k + 2;
        if (v & 8) scratch[n++] = k + 3;
    }
    return scratch.slice(0, n);
}

// --- Samples ---

/**
 * Labelled, de-duplicated samples from the cached rows of each corpus.
 * Each corpus is rule-scored on its own (as a scan of it would be). Dropped:
 * .htaccess files, shell-collection files that can't run (isRunnable) or
 * aren't shells (test/corpora/not-shells.txt),
 * and exact copies (by MD5); a file that also ships in a benign project is
 * benign. Keeps `hex` for the first `keepHex` samples (scorer parity checks).
 */
function buildSamples(corpora, ctx, { keepHex = 500 } = {}) {
    const all = [];
    const dropped = { htaccess: 0, notCode: 0, notShells: 0, conflicts: 0 };
    for (const c of corpora) {
        const raw = corpusRows(c, c.cache);
        const scored = ctx.analyzeData(raw.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD'));
        raw.forEach((d, i) => {
            if (!d.ml_features) return;
            if (d.is_htaccess) { dropped.htaccess++; return; }
            if (c.label === 'shell' && !isRunnable(d)) { dropped.notCode++; return; }
            if (c.label === 'shell' && notShells().has(d.md5)) { dropped.notShells++; return; }
            all.push({
                id: c.name + '/' + d.path, corpus: c.name, family: c.family, label: c.label === 'shell' ? 1 : 0, md5: d.md5,
                file: path.join(c.dir, d.path), size: d.size,
                foreign: !d.has_php, bits: decodeBits(d.ml_features), unitBits: (d.ml_units || []).map(decodeBits),
                hex: all.length < keepHex ? d.ml_features : null,
                ruleAnomaly: scored[i].isAnomaly && !scored[i].mlOnly, ruleScore: scored[i].ruleScore,
            });
        });
    }
    const benignMd5 = new Set(all.filter(d => !d.label).map(d => d.md5));
    const unique = new Map();
    for (const d of all) {
        if (d.label && benignMd5.has(d.md5)) { dropped.conflicts++; continue; }
        const k = d.label + d.md5;
        if (unique.has(k)) unique.get(k).copies++;
        else { d.copies = 1; unique.set(k, d); }
    }
    return { samples: [...unique.values()], files: all.length, dropped };
}

const popcnt = x => { x -= (x >>> 1) & 0x55555555; x = (x & 0x33333333) + ((x >>> 2) & 0x33333333); return (((x + (x >>> 4)) & 0x0F0F0F0F) * 0x01010101) >>> 24; };
/**
 * Group near-identical shells (feature-set Jaccard >= `similar`), so a variant
 * of a training shell can't count as a held-out catch; benign samples are
 * grouped by family. Sets d.group; a cluster is named by its smallest MD5,
 * which doesn't depend on listing order.
 */
function assignGroups(samples, buckets, similar) {
    const mal = samples.filter(d => d.label);
    const words = buckets / 32;
    const sets = mal.map(d => { const s = new Uint32Array(words); d.bits.forEach(b => { s[b >>> 5] |= 1 << (b & 31); }); return s; });
    const parent = mal.map((_, i) => i);
    const find = i => { while (parent[i] !== i) i = parent[i] = parent[parent[i]]; return i; };
    const order = mal.map((_, i) => i).sort((a, b) => mal[a].bits.length - mal[b].bits.length);
    for (let x = 0; x < order.length; x++) {
        const a = order[x];
        for (let y = x + 1; y < order.length; y++) {
            const b = order[y];
            if (mal[a].bits.length < similar * mal[b].bits.length) break; // Jaccard <= |A|/|B|
            let inter = 0;
            for (let w = 0; w < words; w++) inter += popcnt(sets[a][w] & sets[b][w]);
            if (inter / (mal[a].bits.length + mal[b].bits.length - inter) >= similar) parent[find(a)] = find(b);
        }
    }
    const name = new Map();
    mal.forEach((d, i) => { const r = find(i); if (!name.has(r) || d.md5 < name.get(r)) name.set(r, d.md5); });
    mal.forEach((d, i) => { d.group = 'shell:' + name.get(find(i)); });
    samples.filter(d => !d.label).forEach(d => { d.group = 'family:' + d.family; });
}

/**
 * The lockbox: about a tenth of the shell clusters and benign families, picked
 * by a hash of the group name, that cross-validation never trains or tunes on.
 * Scoring it (test/run train --lockbox) is the final check of a finished
 * recipe; the shipped model trains on it like on everything else. The salt
 * was picked once for a spread of families and stays: a new one would put
 * groups that tuning has seen into the lockbox.
 */
const LOCKBOX = -1, LOCKBOX_SALT = 'lockbox-1:', LOCKBOX_SHARE = 0.1;
const inLockbox = group => parseInt(sha1(LOCKBOX_SALT + group).slice(0, 8), 16) / 0x100000000 < LOCKBOX_SHARE;

/**
 * Cross-validation folds: whole groups, greedily balanced by size, largest
 * first, ties broken by a hash of the group name. The same groups always land
 * in the same folds, whatever order the corpora are listed in. Lockbox groups
 * get fold LOCKBOX.
 */
function assignFolds(samples, folds) {
    samples.forEach(d => { if (inLockbox(d.group)) d.fold = LOCKBOX; });
    for (const label of [1, 0]) {
        const groups = [...groupBy(samples.filter(d => d.label === label && !inLockbox(d.group)), d => d.group)]
            .map(([key, members]) => ({ members, tie: sha1(key) }))
            .sort((a, b) => b.members.length - a.members.length || (a.tie < b.tie ? -1 : 1));
        const sizes = new Array(folds).fill(0);
        for (const g of groups) {
            const f = sizes.indexOf(Math.min(...sizes));
            sizes[f] += g.members.length;
            g.members.forEach(d => { d.fold = f; });
        }
    }
}

/**
 * At most `cap` benign training samples per corpus, so huge projects don't
 * drown the rest: the ones with the smallest hash of their MD5 (stable).
 */
function capPerCorpus(benign, cap) {
    const out = [];
    for (const list of groupBy(benign, d => d.corpus).values()) {
        out.push(...list.map(d => ({ d, h: sha1(d.md5) })).sort((a, b) => (a.h < b.h ? -1 : 1)).slice(0, cap).map(x => x.d));
    }
    return out;
}

// --- The injected-shell set ---

/**
 * Each PHP shell inserted into a legitimate host file of its own fold, so
 * the model that holds the shell out never saw the host's project family
 * either, and the other models may train on it (--augment). The rows come
 * from test/php/inject.php, cached in the row cache. Resolves to
 * [{ shell, host, fold, row, bits }].
 */
async function injectSamples(samples, key) {
    const asRow = d => ({ has_php: !d.foreign, is_htaccess: false, size: d.size });
    const hostsByFold = groupBy(samples.filter(d => !d.label && isHost(asRow(d))), d => d.fold);
    const pairs = [];
    for (const [fold, shells] of groupBy(samples.filter(d => d.label && !d.foreign), d => d.fold)) {
        pairUp(shells.map(d => ({ key: d.md5, d })), (hostsByFold.get(fold) || []).map(d => ({ key: d.id, d }))).forEach(({ shell, host }) => {
            const id = shell.d.id + ' -> ' + host.d.id;
            if (!/[\t\n]/.test(id)) pairs.push({ shellPath: shell.d.file, hostPath: host.d.file, id, shell: shell.d, host: host.d });
        });
    }
    const cacheKey = sha1(key + fs.readFileSync(INJECT_PHP, 'utf8') + pairs.map(p => p.id).join('\n')).slice(0, 12);
    const cache = path.join(CACHE_DIR, `injected-${cacheKey}.jsonl`);
    if (!fs.existsSync(cache)) {
        const work = tempDir('inject');
        const chunks = Array.from({ length: os.cpus().length }, (_, i) => pairs.filter((p, j) => j % os.cpus().length === i)).filter(c => c.length);
        const parts = await Promise.all(chunks.map((chunk, i) => {
            const state = path.join(work, 'state-' + i);
            const read = name => { try { return fs.readFileSync(path.join(state, name), 'utf8'); } catch (e) { return ''; } };
            return runInjection({ pairs: chunk, php: f => execAsync('php', ['-d', 'error_log=' + path.join(work, 'php-errors.log'), f]), read, state, work, name: 'inject-' + i });
        }));
        parts.forEach(p => p.crashed.forEach(id => process.stderr.write(`PHP crashed on injected ${id}, skipped\n`)));
        fs.mkdirSync(CACHE_DIR, { recursive: true });
        fs.writeFileSync(cache + '.tmp', parts.map(p => p.rows.map(r => JSON.stringify(r)).join('\n')).join('\n') + '\n');
        fs.renameSync(cache + '.tmp', cache);
        fs.readdirSync(CACHE_DIR).filter(f => /^injected-[0-9a-f]{12}\.jsonl$/.test(f) && path.join(CACHE_DIR, f) !== cache).forEach(f => fs.rmSync(path.join(CACHE_DIR, f)));
    }
    const byId = new Map(readRows(cache).filter(r => r.ml_features).map(r => [r.path, r]));
    return pairs.filter(p => byId.has(p.id)).map(p => {
        const row = byId.get(p.id);
        return { shell: p.shell, host: p.host, fold: p.shell.fold, row, bits: decodeBits(row.ml_features), unitBits: (row.ml_units || []).map(decodeBits) };
    });
}

// --- Training ---

/**
 * All samples' feature bits in one shared array (offsets per sample) with
 * their labels: training walks contiguous memory, and worker threads share it.
 * Sets d.idx on each sample.
 */
function pack(samples) {
    const total = samples.reduce((n, d) => n + d.bits.length, 0);
    const bits = new Uint16Array(new SharedArrayBuffer(total * 2));
    const offsets = new Uint32Array(new SharedArrayBuffer((samples.length + 1) * 4));
    const labels = new Uint8Array(new SharedArrayBuffer(samples.length));
    let o = 0;
    samples.forEach((d, i) => { d.idx = i; offsets[i] = o; bits.set(d.bits, o); o += d.bits.length; labels[i] = d.label; });
    offsets[samples.length] = o;
    return { bits, offsets, labels };
}

/**
 * Logistic regression on binary features, full-batch Adam, class-balanced
 * loss, L2 on the weights. `indices` picks (and orders) the training samples.
 */
function train({ bits, offsets, labels }, indices, { buckets, epochs, l2, lr = 0.05 }) {
    const w = new Float64Array(buckets), m = new Float64Array(buckets), v = new Float64Array(buckets), g = new Float64Array(buckets);
    let b = 0, mb = 0, vb = 0;
    const n = indices.length;
    let pos = 0;
    for (let i = 0; i < n; i++) pos += labels[indices[i]];
    const cw = [n / (2 * (n - pos)), n / (2 * pos)];
    const b1 = 0.9, b2 = 0.999, eps = 1e-8;
    for (let e = 1; e <= epochs; e++) {
        g.fill(0);
        let gb = 0;
        for (let i = 0; i < n; i++) {
            const r = indices[i], lo = offsets[r], hi = offsets[r + 1], y = labels[r];
            let z = b;
            for (let k = lo; k < hi; k++) z += w[bits[k]];
            const err = (1 / (1 + Math.exp(-z)) - y) * cw[y] / n;
            gb += err;
            for (let k = lo; k < hi; k++) g[bits[k]] += err;
        }
        const c1 = 1 - Math.pow(b1, e), c2 = 1 - Math.pow(b2, e);
        for (let k = 0; k < buckets; k++) {
            const gk = g[k] + l2 * w[k];
            m[k] = b1 * m[k] + (1 - b1) * gk;
            v[k] = b2 * v[k] + (1 - b2) * gk * gk;
            w[k] -= lr * (m[k] / c1) / (Math.sqrt(v[k] / c2) + eps);
        }
        mb = b1 * mb + (1 - b1) * gb;
        vb = b2 * vb + (1 - b2) * gb * gb;
        b -= lr * (mb / c1) / (Math.sqrt(vb / c2) + eps);
    }
    return { w, b };
}

/**
 * One hidden layer: ReLU units over the binary features, a sigmoid on top.
 * Mini-batch Adam with a class-balanced loss and L2 on the weights; only the
 * first-layer rows a batch touches are updated (lazy Adam), since a file sets
 * a few hundred of the buckets. Seeded, so a run is reproducible.
 * W1 is bucket-major: W1[bit * hidden + j].
 */
function trainMlp({ bits, offsets, labels }, indices, { buckets, hidden: H, epochs, l2, lr = 0.003, batch = 256, seed = 1 }) {
    let st = seed >>> 0;
    const rand = () => { st = (st + 0x6D2B79F5) >>> 0; let t = st; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
    const W1 = new Float32Array(buckets * H), b1 = new Float32Array(H).fill(0.01), W2 = new Float32Array(H);
    for (let i = 0; i < W1.length; i++) W1[i] = (rand() - 0.5) * 0.1;
    for (let j = 0; j < H; j++) W2[j] = (rand() - 0.5) * 2 / Math.sqrt(H);
    let b2 = 0;
    const m1 = new Float32Array(W1.length), v1 = new Float32Array(W1.length);
    const mb1 = new Float32Array(H), vb1 = new Float32Array(H), mW2 = new Float32Array(H), vW2 = new Float32Array(H);
    let mb2 = 0, vb2 = 0;
    const n = indices.length;
    let pos = 0;
    for (let i = 0; i < n; i++) pos += labels[indices[i]];
    const cw = [n / (2 * (n - pos)), n / (2 * pos)];
    const B1 = 0.9, B2 = 0.999, eps = 1e-8;
    const order = Int32Array.from(indices), h = new Float32Array(H), gh = new Float32Array(H);
    const g1 = new Float32Array(W1.length), touched = new Uint8Array(buckets), rows = new Int32Array(buckets);
    const gb1 = new Float32Array(H), gW2 = new Float32Array(H);
    let step = 0;
    const adam = (w, m, v, k, g, c1, c2) => { m[k] = B1 * m[k] + (1 - B1) * g; v[k] = B2 * v[k] + (1 - B2) * g * g; w[k] -= lr * (m[k] / c1) / (Math.sqrt(v[k] / c2) + eps); };
    for (let e = 0; e < epochs; e++) {
        for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = order[i]; order[i] = order[j]; order[j] = t; }
        for (let s0 = 0; s0 < n; s0 += batch) {
            const s1 = Math.min(n, s0 + batch);
            let nrows = 0, gb2 = 0;
            gb1.fill(0); gW2.fill(0);
            for (let s = s0; s < s1; s++) {
                const r = order[s], lo = offsets[r], hi = offsets[r + 1], y = labels[r];
                for (let j = 0; j < H; j++) h[j] = b1[j];
                for (let k = lo; k < hi; k++) { const o = bits[k] * H; for (let j = 0; j < H; j++) h[j] += W1[o + j]; }
                let z = b2;
                for (let j = 0; j < H; j++) { if (h[j] < 0) h[j] = 0; z += W2[j] * h[j]; }
                const err = (1 / (1 + Math.exp(-z)) - y) * cw[y] / (s1 - s0);
                gb2 += err;
                for (let j = 0; j < H; j++) { gW2[j] += err * h[j]; gh[j] = h[j] > 0 ? err * W2[j] : 0; gb1[j] += gh[j]; }
                for (let k = lo; k < hi; k++) {
                    const bit = bits[k], o = bit * H;
                    if (!touched[bit]) { touched[bit] = 1; rows[nrows++] = bit; }
                    for (let j = 0; j < H; j++) g1[o + j] += gh[j];
                }
            }
            step++;
            const c1 = 1 - Math.pow(B1, step), c2 = 1 - Math.pow(B2, step);
            for (let q = 0; q < nrows; q++) {
                const o = rows[q] * H;
                for (let j = 0; j < H; j++) { adam(W1, m1, v1, o + j, g1[o + j] + l2 * W1[o + j], c1, c2); g1[o + j] = 0; }
                touched[rows[q]] = 0;
            }
            for (let j = 0; j < H; j++) { adam(b1, mb1, vb1, j, gb1[j], c1, c2); adam(W2, mW2, vW2, j, gW2[j] + l2 * W2[j], c1, c2); }
            mb2 = B1 * mb2 + (1 - B1) * gb2; vb2 = B2 * vb2 + (1 - B2) * gb2 * gb2;
            b2 -= lr * (mb2 / c1) / (Math.sqrt(vb2 / c2) + eps);
        }
    }
    return { hidden: H, W1, b1, W2, b2 };
}

/**
 * Train one model per index list, each in its own worker thread, all at once.
 * `opts` is one options object for all, or an array with one per list.
 */
function trainParallel(packed, indexLists, opts) {
    return Promise.all(indexLists.map((indices, i) => new Promise((resolve, reject) => {
        const shared = new Int32Array(new SharedArrayBuffer(indices.length * 4));
        shared.set(indices);
        const worker = new Worker(__filename, { workerData: { packed, indices: shared, opts: Array.isArray(opts) ? opts[i] : opts } });
        worker.once('message', resolve);
        worker.once('error', reject);
        worker.once('exit', code => { if (code) reject(new Error('training worker exited with ' + code)); });
    })));
}
if (!isMainThread && workerData && workerData.packed) {
    const o = workerData.opts;
    if (o.hidden > 0) parentPort.postMessage(trainMlp(workerData.packed, workerData.indices, o));
    else { const model = train(workerData.packed, workerData.indices, o); parentPort.postMessage(model, [model.w.buffer]); }
}

/**
 * Hidden-layer models trained alike (different seeds) as one model whose
 * output logit is the mean of theirs: the hidden units side by side, the
 * output weights and bias averaged. main.php runs it like any other model.
 */
function mergeEnsemble(models) {
    if (models.length === 1) return models[0];
    const K = models.length, H = models.reduce((n, m) => n + m.hidden, 0), buckets = models[0].W1.length / models[0].hidden;
    const W1 = new Float32Array(buckets * H), b1 = [], W2 = [];
    let at = 0;
    for (const m of models) {
        for (let i = 0; i < buckets; i++) for (let j = 0; j < m.hidden; j++) W1[i * H + at + j] = m.W1[i * m.hidden + j];
        for (let j = 0; j < m.hidden; j++) { b1.push(m.b1[j]); W2.push(m.W2[j] / K); }
        at += m.hidden;
    }
    return { hidden: H, W1, b1, W2, b2: models.reduce((z, m) => z + m.b2, 0) / K };
}

/**
 * The model without its dead units: a unit whose first-layer weights are all
 * (near) zero outputs the constant max(0, b1), which moves into b2. Scores
 * are unchanged; main.php just has fewer units to add up.
 */
function pruneDead(model) {
    const H = model.hidden, buckets = model.W1.length / H, keep = [];
    let b2 = model.b2;
    for (let j = 0; j < H; j++) {
        let max = 0;
        for (let o = j; o < model.W1.length; o += H) max = Math.max(max, Math.abs(model.W1[o]));
        if (max > 1e-6) keep.push(j); else b2 += model.W2[j] * Math.max(0, model.b1[j]);
    }
    if (keep.length === H || !keep.length) return model;
    const K = keep.length, W1 = new Float32Array(buckets * K);
    for (let i = 0; i < buckets; i++) keep.forEach((j, t) => { W1[i * K + t] = model.W1[i * H + j]; });
    return { hidden: K, W1, b1: keep.map(j => model.b1[j]), W2: keep.map(j => model.W2[j]), b2 };
}

/** int8 values as hex, two's complement */
const toHex = q => Array.from(q, x => ((x + 256) % 256).toString(16).padStart(2, '0')).join('');
const fromHex = hex => { const w = new Int8Array(hex.length / 2); for (let i = 0; i < w.length; i++) w[i] = parseInt(hex.substr(i * 2, 2), 16); return w; };

/**
 * Weights as ml-model.json holds them. A hidden-layer model (what main.php
 * runs) keeps its first layer as int8 hex, bucket-major, with one scale per
 * hidden unit, and the small rest (biases, output weights) as numbers. A
 * logistic regression (--hidden 0, for comparison only) is int8 hex plus
 * one scale and a bias.
 */
function quantize(model) {
    const round = a => Array.from(a, x => +x.toPrecision(6));
    if (model.hidden) {
        const H = model.hidden, scales = new Array(H).fill(0), q = new Int8Array(model.W1.length);
        for (let i = 0; i < model.W1.length; i++) scales[i % H] = Math.max(scales[i % H], Math.abs(model.W1[i]));
        for (let j = 0; j < H; j++) scales[j] = +((scales[j] / 127) || 1).toPrecision(6);
        for (let i = 0; i < model.W1.length; i++) q[i] = Math.round(model.W1[i] / scales[i % H]);
        return { hidden: H, scales, b1: round(model.b1), w2: round(model.W2), b2: +model.b2.toPrecision(6), weights: toHex(q) };
    }
    let max = 0;
    for (const x of model.w) max = Math.max(max, Math.abs(x));
    const scale = max / 127 || 1;
    return { scale: +scale.toPrecision(6), bias: +model.b.toPrecision(6), weights: toHex(Array.from(model.w, x => Math.round(x / scale))) };
}

const sigmoid = z => 1 / (1 + Math.exp(-z));

/** main.php's mlLogit() arithmetic on decoded bits (test/run unit checks they agree) */
function logits(model) {
    const w = fromHex(model.weights);
    if (model.hidden) {
        const H = model.hidden, acc = new Int32Array(H);
        return bits => {
            acc.fill(0);
            for (let k = 0; k < bits.length; k++) { const o = bits[k] * H; for (let j = 0; j < H; j++) acc[j] += w[o + j]; }
            let z = model.b2;
            for (let j = 0; j < H; j++) { const h = model.b1[j] + acc[j] * model.scales[j]; if (h > 0) z += model.w2[j] * h; }
            return z;
        };
    }
    return bits => { let s = 0; for (let k = 0; k < bits.length; k++) s += w[bits[k]]; return model.bias + s * model.scale; };
}

/** The 0..1 score on decoded bits */
function scorer(model) {
    const lg = logits(model);
    return bits => sigmoid(lg(bits));
}

/**
 * main.php's mlLogitUnits(): the whole-file logit raised by any top-level
 * function/class (d.unitBits) that independently clears `floor`. Takes a sample
 * with `bits` and optional `unitBits`, so a shell injected into a big file is
 * scored on its own function, not diluted away. `floor` is ML_UNIT_FLOOR, a
 * 0..1 score.
 */
function unitLogits(model, floor) {
    const lg = logits(model), min = Math.log(floor / (1 - floor));
    return d => {
        let z = lg(d.bits);
        if (d.unitBits) for (const u of d.unitBits) { const s = lg(u); if (s >= min && s > z) z = s; }
        return z;
    };
}

module.exports = {
    CACHE_DIR, LOCKBOX, featureKey, extractTo, extractCorpus, decodeBits, buildSamples, injectSamples, assignGroups, assignFolds, capPerCorpus,
    pack, train, trainMlp, trainParallel, mergeEnsemble, pruneDead, quantize, sigmoid, logits, scorer, unitLogits,
};
