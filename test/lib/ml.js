// The ML pipeline as plain functions, used by `test/run train` and tested by
// `test/run unit`: feature extraction with a per-corpus cache, sample
// building (labels, de-duplication), shell clustering, stable folds and caps,
// the feature rows that test/lib/gbdt.py trains gradient-boosted trees on, and
// the tree scorer that mirrors main.php's mlLogit().
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { MAIN, PHP_JOBS, ROW_CACHE: CACHE_DIR, VENV_PYTHON } = require('./paths');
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
 * benign, and a copy in a webshell collection takes the kind of a corpus that
 * says more (an admin tool, vulnerable code). Keeps `hex` for the first
 * `keepHex` samples (scorer parity checks).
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
                id: c.name + '/' + d.path, corpus: c.name, family: c.family, label: c.label === 'shell' ? 1 : 0, kind: c.kind, md5: d.md5,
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
        const k = d.label + d.md5, first = unique.get(k);
        if (!first) { d.copies = 1; unique.set(k, d); continue; }
        first.copies++;
        if (first.kind === 'shell' && d.kind !== 'shell') first.kind = d.kind;
    }
    return { samples: [...unique.values()], files: all.length, dropped };
}

const popcnt = x => { x -= (x >>> 1) & 0x55555555; x = (x & 0x33333333) + ((x >>> 2) & 0x33333333); return (((x + (x >>> 4)) & 0x0F0F0F0F) * 0x01010101) >>> 24; };
/**
 * Group near-identical threats (feature-set Jaccard >= `similar`), so a
 * variant of a training shell can't count as a held-out catch. An admin tool
 * or vulnerable app is grouped whole with its family as well: its pages share
 * their boilerplate, and the question is whether an app the model never saw
 * is caught. Benign samples are grouped by family. Sets d.group; a group is
 * named by its smallest MD5, which doesn't depend on listing order.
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
    const project = new Map();
    mal.forEach((d, i) => {
        if (!d.kind || d.kind === 'shell') return;
        if (project.has(d.family)) parent[find(i)] = find(project.get(d.family));
        else project.set(d.family, i);
    });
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
 * Each PHP webshell (kind 'shell': a backdoor is what gets hidden in a
 * legitimate file) inserted into a legitimate host file of its own fold, so
 * the model that holds the shell out never saw the host's project family
 * either, and the other models may train on it (--augment). The rows come
 * from test/php/inject.php, cached in the row cache. Resolves to
 * [{ shell, host, fold, row, bits }].
 */
async function injectSamples(samples, key) {
    const asRow = d => ({ has_php: !d.foreign, is_htaccess: false, size: d.size });
    const hostsByFold = groupBy(samples.filter(d => !d.label && isHost(asRow(d))), d => d.fold);
    const pairs = [];
    for (const [fold, shells] of groupBy(samples.filter(d => d.kind === 'shell' && !d.foreign), d => d.fold)) {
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

// --- Training (gradient-boosted trees) ---

const GBDT_PY = path.join(__dirname, 'gbdt.py');
// A child at or above LEAF is a leaf; see test/lib/gbdt.py and main.php's mlLogit()
const LEAF = 0x80;
/** The Python with LightGBM: test/.venv (test/run setup --python), else python3 */
const python = () => fs.existsSync(VENV_PYTHON) ? VENV_PYTHON : 'python3';
/** Whether that Python can import what test/lib/gbdt.py needs */
const trainerAvailable = () => spawnSync(python(), ['-I', '-c', 'import lightgbm, numpy, scipy'], { stdio: 'ignore' }).status === 0;

/**
 * Every feature row the trees see, as one sparse binary matrix: each item's
 * whole file, followed by its units. Items are samples or injected files;
 * each gets its rows [r0, r1), r0 being the whole file. A file row carries
 * the item's label, a unit row label 0 (benign units train as negatives).
 */
function layRows(items) {
    let n = 0, nnz = 0;
    for (const d of items) {
        d.r0 = n;
        n += 1 + (d.unitBits ? d.unitBits.length : 0);
        d.r1 = n;
        nnz += d.bits.length + (d.unitBits || []).reduce((a, u) => a + u.length, 0);
    }
    const indptr = new Uint32Array(n + 1), indices = new Uint16Array(nnz), label = new Uint8Array(n);
    let r = 0, o = 0;
    const put = bits => { indptr[r++] = o; indices.set(bits, o); o += bits.length; };
    for (const d of items) { label[d.r0] = d.label; put(d.bits); (d.unitBits || []).forEach(put); }
    indptr[n] = o;
    return { count: n, indptr, indices, label };
}

const writeArray = (file, a) => fs.writeFileSync(file, Buffer.from(a.buffer, a.byteOffset, a.byteLength));

/**
 * One LightGBM model per set (test/lib/gbdt.py), on `threads` cores: a set
 * is { name, seed, train, score } with train and score row indices
 * (Uint32Array). Resolves to [{ model, logits }]: the model in
 * ml-model.json's form (leaves rounded as it stores them) and the logits of
 * the set's score rows under it. `log` gets the trainer's progress lines.
 */
async function trainTrees(rows, sets, params, { threads = os.cpus().length, log = () => {} } = {}) {
    if (!rows.dir) {
        rows.dir = tempDir('gbdt');
        writeArray(path.join(rows.dir, 'indptr.u32'), rows.indptr);
        writeArray(path.join(rows.dir, 'indices.u16'), rows.indices);
        writeArray(path.join(rows.dir, 'label.u8'), rows.label);
    }
    const job = fs.mkdtempSync(path.join(rows.dir, 'job-'));
    sets.forEach((s, i) => {
        writeArray(path.join(job, `set-${i}.train.u32`), s.train);
        writeArray(path.join(job, `set-${i}.score.u32`), s.score);
    });
    fs.writeFileSync(path.join(job, 'job.json'), JSON.stringify({ rows: rows.dir, threads, params, sets: sets.map(s => ({ name: s.name, seed: s.seed })) }));
    await new Promise((resolve, reject) => {
        const p = spawn(python(), ['-I', GBDT_PY, job], { stdio: ['ignore', 'pipe', 'inherit'] });
        let rest = '';
        p.stdout.on('data', chunk => { const lines = (rest + chunk).split('\n'); rest = lines.pop(); lines.forEach(log); });
        p.on('error', e => reject(new Error(`${python()}: ${e.message} (test/run setup --python installs LightGBM)`)));
        p.on('close', code => code ? reject(new Error(`gbdt.py exited with ${code} (test/run setup --python installs LightGBM)`)) : resolve());
    });
    return sets.map((s, i) => {
        const model = JSON.parse(fs.readFileSync(path.join(job, `set-${i}.model.json`), 'utf8'));
        const buf = fs.readFileSync(path.join(job, `set-${i}.score.f64`));
        return { model, logits: new Float64Array(buf.buffer, buf.byteOffset, buf.byteLength / 8) };
    });
}

const logit = p => Math.log(p / (1 - p));

/**
 * main.php's mlLogitUnits() on a file's row logits under a model of bias 0
 * (rows[0] the whole file's, then its units'), with `bias` added as main.php
 * adds it: the file's logit, raised by any unit's that clears `floor` (a 0..1
 * score) by itself
 */
function unitMax(rows, floor, bias = 0) {
    const min = logit(floor);
    let z = rows[0] + bias;
    for (let r = 1; r < rows.length; r++) {
        const u = rows[r] + bias;
        if (u >= min && u > z) z = u;
    }
    return z;
}

/**
 * The bias at which `threshold` (unitMax() at `floor`) flags at most `fp` of
 * these files, given each one's row logits under a model of bias 0. A larger
 * bias flags more, so the largest such bias is found by bisection.
 */
function calibrate(rowsList, threshold, floor, fp) {
    const T = logit(threshold);
    const flagged = bias => rowsList.reduce((n, rows) => n + (unitMax(rows, floor, bias) >= T), 0) / rowsList.length;
    let lo = -50, hi = 50;
    for (let i = 0; i < 60; i++) {
        const mid = (lo + hi) / 2;
        if (flagged(mid) <= fp) lo = mid;
        else hi = mid;
    }
    return lo;
}

/** A model file's trees as arrays (main.php's mlTrees()) */
function trees(model) {
    const nodes = model.nodes.length / 7, leaves = model.leaves.length / 4;
    const t = { shape: new Uint8Array(model.trees), feat: new Uint16Array(nodes), unset: new Uint8Array(nodes), set: new Uint8Array(nodes), leaf: new Float64Array(leaves) };
    for (let i = 0; i < model.trees; i++) t.shape[i] = parseInt(model.shape.substr(i * 2, 2), 16);
    for (let i = 0; i < nodes; i++) {
        t.feat[i] = parseInt(model.nodes.substr(i * 7, 3), 16);
        t.unset[i] = parseInt(model.nodes.substr(i * 7 + 3, 2), 16);
        t.set[i] = parseInt(model.nodes.substr(i * 7 + 5, 2), 16);
    }
    for (let i = 0; i < leaves; i++) {
        const q = parseInt(model.leaves.substr(i * 4, 4), 16);
        t.leaf[i] = (q >= 0x8000 ? q - 0x10000 : q) * model.scale;
    }
    return t;
}

const sigmoid = z => 1 / (1 + Math.exp(-z));

/** main.php's mlLogit() arithmetic on decoded bits (test/run unit checks they agree) */
function logits(model) {
    const t = trees(model), has = new Uint8Array(0x1000);
    return bits => {
        for (let k = 0; k < bits.length; k++) has[bits[k]] = 1;
        let z = 0;
        for (let k = 0, n = 0, l = 0; k < t.shape.length; k++) {
            let c = t.shape[k] > 1 ? 0 : LEAF;
            while (c < LEAF) { const i = n + c; c = has[t.feat[i]] ? t.set[i] : t.unset[i]; }
            z += t.leaf[l + c - LEAF];
            n += t.shape[k] - 1;
            l += t.shape[k];
        }
        for (let k = 0; k < bits.length; k++) has[bits[k]] = 0;
        return z + model.bias;
    };
}

/**
 * main.php's mlLogitUnits(): the whole-file logit raised by any top-level
 * function/class (d.unitBits) that independently clears `floor`. Takes a sample
 * with `bits` and optional `unitBits`, so a shell injected into a big file is
 * scored on its own function, not diluted away. `floor` is ML_UNIT_FLOOR, a
 * 0..1 score.
 */
function unitLogits(model, floor) {
    const lg = logits(model), min = logit(floor);
    return d => {
        let z = lg(d.bits);
        if (d.unitBits) for (const u of d.unitBits) { const s = lg(u); if (s >= min && s > z) z = s; }
        return z;
    };
}

module.exports = {
    CACHE_DIR, LOCKBOX, featureKey, extractTo, extractCorpus, decodeBits, buildSamples, injectSamples, assignGroups, assignFolds, capPerCorpus,
    layRows, trainerAvailable, trainTrees, unitMax, calibrate, sigmoid, logits, unitLogits,
};
