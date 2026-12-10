// `test/run train`: trains the client-side ML model (gradient-boosted trees
// over main.php's hashed token features, see mlFeatures(); LightGBM in
// lib/gbdt.py) on the sample submodules under test/corpora/, reports
// cross-validated detection/false-positive rates, and with --write stores the
// trees in ml-model.json, which main.php downloads. The pipeline itself is in
// lib/ml.js.
//
// What keeps the numbers honest:
// - Files are de-duplicated by MD5; a file that also ships in a benign
//   project isn't counted as a shell.
// - Near-identical shells (feature-set Jaccard >= --similar) are one cluster
//   and share a fold, so a variant of a training shell can't count as a
//   held-out detection.
// - Benign corpora of the same family (e.g. every WordPress release) share a
//   fold, so false positives are always measured on projects the model never saw.
// - Folds and the benign cap are chosen by hashes, not a random stream, so
//   adding or reordering corpora only moves the samples that changed.
// - A lockbox of clusters and families (ml.assignFolds()) stays out of
//   cross-validation, so tuning can't fit it; --lockbox scores a finished
//   recipe on it.
// - The scores are the shipped arithmetic: the trees' leaves are rounded as
//   ml-model.json stores them before scoring, and main.php's mlLogit() is
//   checked against them.
// - The false-positive rate at ML_THRESHOLD is set, not measured: the bias is
//   fitted to the held-out benign scores (calibrate()). The lockbox shows how
//   well that carries over to projects no fold saw.
// `test/run bench` scores the shipped model on files it was trained on, so its
// ML line is optimistic; these numbers are the ones to quote.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { MODEL } = require('../lib/paths');
const { readRows } = require('../lib/php');
const { loadCorpora, isCheckedOut, contentOnly } = require('../lib/corpora');
const { phpConstant, loadScoring, constant } = require('../lib/scanner');
const { rates, pct, groupBy } = require('../lib/util');
const { tempDir } = require('../lib/cleanup');
const ml = require('../lib/ml');

// Set by run()
let args, opts, buckets, featureVersion, t0;
const log = msg => process.stderr.write(`[${((Date.now() - t0) / 1000).toFixed(0)}s] ${msg}\n`);

// The scorecard's false-positive bars, feature-bit bands and ML_LOGIT_POINTS sweep
const FP_BARS = [0.01, 0.002, 0.0005];
const SIZE_BANDS = [[0, 100], [100, 200], [200, 400], [400, Infinity]];
const PER_LOGIT = [0, 1, 2, 3, 4, 6, 8];
const logit = p => Math.log(p / (1 - p));
const mean = list => list.reduce((a, x) => a + x, 0) / list.length;
const p1 = x => (100 * x).toFixed(1);

async function extractAll(corpora) {
    const key = ml.featureKey();
    let next = 0, done = 0;
    await Promise.all(Array.from({ length: os.cpus().length }, async () => {
        while (next < corpora.length) {
            const c = corpora[next++];
            c.cache = await ml.extractCorpus(c, key);
            if (++done % 20 === 0 || done === corpora.length) log(`features ${done}/${corpora.length} corpora`);
        }
    }));
}

/**
 * The rows a model trains on: each item's whole file, and a benign file's
 * units too, as negatives (an odd-looking benign function is not a shell)
 */
function trainRows(items) {
    const out = [];
    for (const d of items) {
        out.push(d.r0);
        if (!d.label) for (let r = d.r0 + 1; r < d.r1; r++) out.push(r);
    }
    return Uint32Array.from(out);
}
const scoreRows = items => Uint32Array.from(items.flatMap(d => Array.from({ length: d.r1 - d.r0 }, (_, k) => d.r0 + k)));

/**
 * Training weights (d.weight, which layRows() gives each of a file's rows):
 * benign files by their family's size in the pool (--benign-weight), shells
 * by their cluster's (--shell-weight), and --augment's injected copies of a
 * shell sharing its weight
 */
function weigh(pool) {
    const by = (how, n) => (how === 'sqrt' ? 1 / Math.sqrt(n) : how === 'inverse' ? 1 / n : 1);
    for (const list of groupBy(pool.filter(d => !d.label), d => d.family).values()) list.forEach(d => { d.weight = by(opts.benignWeight, list.length); });
    for (const list of groupBy(pool.filter(d => d.label && !d.shell), d => d.group).values()) list.forEach(d => { d.weight = by(opts.shellWeight, list.length); });
    pool.filter(d => d.shell).forEach(x => { x.weight = x.shell.weight / opts.augment; });
}

/**
 * One model per set ({ name, train, score, key }: items to train on, items to
 * score), seeded `seed`: keeps each scored item's row logits (the file's,
 * then its units') as d[key + 'Rows'], and with --checkpoints those under
 * only the first n trees as d[key + 'First'] (a Map from n), and resolves to
 * the models in ml-model.json's form, bias 0 until calibrate(). The first
 * set's model is checked against the trainer's own scores and main.php's
 * mlLogit().
 */
async function trainSets(rows, sets, seed, ctx) {
    const params = { buckets, trees: opts.trees, leaves: opts.leaves, lr: opts.lr, min_leaf: opts.minLeaf, colsample: opts.colsample, subsample: opts.subsample, l2: opts.l2,
        checkpoints: opts.checkpoints };
    const results = await ml.trainTrees(rows, sets.map(s => ({ name: s.name, seed, train: trainRows(s.train), score: scoreRows(s.score) })), params, { log });
    // In the key order main.php's mlModelJson() reads
    const models = results.map(r => Object.assign({ features: featureVersion, buckets, trees: 0, bias: 0 }, r.model));
    results.forEach((r, i) => {
        let j = 0;
        for (const d of sets[i].score) {
            d[sets[i].key + 'Rows'] = r.logits.subarray(j, j + d.r1 - d.r0);
            if (r.first.size) d[sets[i].key + 'First'] = new Map([...r.first].map(([n, l]) => [n, l.subarray(j, j + d.r1 - d.r0)]));
            j += d.r1 - d.r0;
        }
    });
    const lg = ml.logits(models[0]);
    for (const d of sets[0].score.slice(0, 2000)) {
        if (lg(d.bits) !== d[sets[0].key + 'Rows'][0]) throw new Error(`the written trees score ${d.id || 'an injected file'} unlike LightGBM`);
    }
    sets[0].score.filter(d => d.hex).forEach(d => {
        if (lg(d.bits) !== ctx.mlLogit(d.hex, models[0])) throw new Error('main.php scores ' + d.id + ' unlike the trainer');
    });
    return models;
}

/**
 * Give the models of one cross-validation the bias at which ML_THRESHOLD
 * flags --fp of the held-out benign files (`benign`, each scored by the fold
 * model that held it out), and set every scored item's logit as d[key], the
 * way main.php takes it (mlLogitUnits()). Returns the bias.
 */
function calibrate(models, sets, benign, ctx) {
    const floor = constant(ctx, 'ML_UNIT_FLOOR');
    const bias = ml.calibrate(benign.map(d => d.cvLogitRows), constant(ctx, 'ML_THRESHOLD'), floor, opts.fp);
    models.forEach(m => { m.bias = bias; });
    sets.forEach(s => s.score.forEach(d => { d[s.key] = ml.unitMax(d[s.key + 'Rows'], floor, bias); }));
    return bias;
}

/**
 * --checkpoints: the cross-validation's metrics with only the first n trees
 * of each fold model, for each n, each calibrated on its own; every item's
 * held-out logit is left as the whole models gave it
 */
function atCheckpoints(foldSets, dev, devInjected, devBen, ctx) {
    const items = foldSets.flatMap(s => s.score);
    const kept = items.map(d => [d.cvLogitRows, d.cvLogit]);
    const out = opts.checkpoints.map(n => {
        items.forEach(d => { d.cvLogitRows = d.cvLogitFirst.get(n); });
        calibrate([], foldSets, devBen, ctx);
        return metrics(dev, devInjected, ctx);
    });
    items.forEach((d, i) => { [d.cvLogitRows, d.cvLogit] = kept[i]; });
    return out;
}

/** Rule scores of the injected files as a scan would see them: where the host lives */
function ruleScoreInjected(injected, ctx) {
    const rows = injected.map(x => Object.assign({}, x.row, { path: x.host.id }));
    ctx.analyzeData(rows.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD')).forEach((d, i) => { injected[i].ruleScore = d.ruleScore; });
}

function printReport(mal, ben, clusters, lockbox, bias, ctx) {
    const threshold = constant(ctx, 'ML_THRESHOLD'), floor = constant(ctx, 'ML_FLOOR');
    const anomalyScore = constant(ctx, 'ANOMALY_SCORE'), criticalScore = constant(ctx, 'CRITICAL_SCORE');
    const line = (label, hit) => {
        const r = rates(mal, ben, hit), hitClusters = new Set(mal.filter(hit).map(d => d.group)).size;
        console.log(`${label.padEnd(26)} shells ${String(r.tp).padStart(5)}/${r.nMal} (${pct(r.tp, r.nMal).padStart(6)})  ` +
            `clusters ${String(hitClusters).padStart(4)}/${clusters}   false positives ${String(r.fp).padStart(5)}/${r.nBen} (${pct(r.fp, r.nBen)})`);
    };
    console.log(`\n${opts.folds}-fold cross-validation, held-out scores: ${mal.length} unique shells in ${clusters} clusters, ` +
        `${ben.length} unique benign files in ${new Set(ben.map(d => d.family)).size} families (whole families held out; ` +
        `the lockbox's ${lockbox.filter(d => d.label).length} shells and ${lockbox.filter(d => !d.label).length} benign files left out)`);
    console.log(`${buckets} buckets, ${opts.trees} trees of up to ${opts.leaves} leaves, learning rate ${opts.lr}, ` +
        `benign ${opts.cap ? `cap ${opts.cap}/corpus` : 'uncapped'}, weights benign ${opts.benignWeight} / shells ${opts.shellWeight}` +
        `${opts.augment ? `, ${opts.augment} injected copies per shell` : ''}, ` +
        `bias ${bias.toFixed(3)} (ml >= ${threshold} flags ${p1(opts.fp)}% of held-out benign files), ${((Date.now() - t0) / 1000).toFixed(0)}s\n`);
    line('rules only (anomaly)', d => d.ruleAnomaly);
    [0.5, 0.7, 0.8, 0.9, 0.95, 0.98].forEach(t => line(`ml >= ${t}${t === threshold ? ' (shipped)' : ''}`, d => d.cvScore >= t));
    line(`rules or ml >= ${threshold}`, d => d.ruleAnomaly || d.cvScore >= threshold);
    line(`  ml only (>= ${threshold})`, d => !d.ruleAnomaly && d.cvScore >= threshold);
    // How main.php combines them: ML points added to the rule score (mlPoints())
    console.log(`\nThreat score with ML points (ML_FLOOR sweep, shipped ${floor}):`);
    [0.3, 0.4, 0.5, 0.6].forEach(f => {
        const combined = d => ctx.rulePoints(d.ruleScore) + ctx.mlPoints(d.cvLogit, f);
        line(`  anomaly, floor ${f}${f === floor ? ' *' : ''}`, d => d.ruleAnomaly || combined(d) >= anomalyScore);
        line(`  score >= ${criticalScore}, floor ${f}`, d => combined(d) >= criticalScore);
    });
    // The page's Threat Matrix: rule score against the ML score, split at the same bars
    console.log(`\nThreat Matrix quadrants (rule score >= ${anomalyScore} vs held-out ML >= ${threshold}):`);
    [['rules + ML', true, true], ['rules only', true, false], ['ML only', false, true], ['neither', false, false]].forEach(([label, rules, model]) => {
        const inQ = d => (d.ruleScore >= anomalyScore) === rules && (d.cvScore >= threshold) === model;
        const r = rates(mal, ben, inQ);
        console.log(`  ${label.padEnd(12)} shells ${String(r.tp).padStart(5)} (${pct(r.tp, r.nMal).padStart(6)})   benign ${String(r.fp).padStart(6)} (${pct(r.fp, r.nBen).padStart(6)})`);
    });
    const php = mal.filter(d => !d.foreign);
    console.log(`\nPHP files only (ASP/JSP/CGI in PHP-named files left out):`);
    [['rules only', d => d.ruleAnomaly], [`rules or ml >= ${threshold}`, d => d.ruleAnomaly || d.cvScore >= threshold]].forEach(([label, hit]) => {
        const tp = php.filter(hit).length;
        console.log(`  ${label.padEnd(24)} shells ${tp}/${php.length} (${pct(tp, php.length)})`);
    });
    if (args['by-family']) {
        console.log(`\nFalse positives per benign family (held out):  rules   ml>=${threshold}`);
        [...groupBy(ben, d => d.family)]
            .map(([name, list]) => ({ name, n: list.length, rules: list.filter(d => d.ruleAnomaly).length, ml: list.filter(d => d.cvScore >= threshold).length }))
            .sort((a, b) => b.ml / b.n - a.ml / a.n)
            .forEach(f => console.log(`  ${f.name.padEnd(16)} ${String(f.n).padStart(6)} files  ${pct(f.rules, f.n).padStart(6)}  ${pct(f.ml, f.n).padStart(6)}`));
    }
    if (args.list) {
        console.log('\nHELD-OUT MISSES (rules and ml):');
        mal.filter(d => !d.ruleAnomaly && d.cvScore < threshold).forEach(d => console.log(`  ${d.id}  ml=${d.cvScore.toFixed(3)}`));
        console.log('\nML FALSE POSITIVES:');
        ben.filter(d => d.cvScore >= threshold).forEach(d => console.log(`  ${d.id}  ml=${d.cvScore.toFixed(3)}${d.ruleAnomaly ? '  (rules flag it too)' : ''}`));
    }
}

/**
 * The harder test: the same shells inserted into legitimate files, scored by
 * the model that held both out, next to how the same shells do on their own
 */
function printInjected(injected, ctx) {
    if (!injected.length) return;
    const threshold = constant(ctx, 'ML_THRESHOLD'), anomalyScore = constant(ctx, 'ANOMALY_SCORE');
    const clean = injected.map(x => x.shell);
    const tests = [
        [`rules (score >= ${anomalyScore})`, d => d.ruleScore >= anomalyScore],
        [`ml >= ${threshold}`, d => d.cvScore >= threshold],
        [`rules or ml >= ${threshold}`, d => d.ruleScore >= anomalyScore || d.cvScore >= threshold],
        [`rules + ML points >= ${anomalyScore}`, d => ctx.rulePoints(d.ruleScore) + ctx.mlPoints(d.cvLogit) >= anomalyScore],
    ];
    console.log(`\nInjected into legitimate files (held out; ${injected.length} PHP shells, each inside a file from a project family its model never saw):`);
    console.log(`  ${''.padEnd(28)} on its own   injected`);
    tests.forEach(([label, hit]) => {
        const a = clean.filter(hit).length, b = injected.filter(hit).length;
        console.log(`  ${label.padEnd(28)} ${pct(a, clean.length).padStart(10)} ${pct(b, injected.length).padStart(10)}`);
    });
    if (args.list) {
        console.log('\nINJECTED MISSES (rules + ML points):');
        injected.filter(x => ctx.rulePoints(x.ruleScore) + ctx.mlPoints(x.cvLogit) < anomalyScore).forEach(x => console.log(`  ${x.shell.id}  ml=${x.cvScore.toFixed(3)} rules=${x.ruleScore}`));
    }
}

/** --check DIR: score a directory the model never saw (all assumed benign) */
async function checkDir(dir, model, ctx) {
    const tmp = path.join(tempDir('check'), 'rows.jsonl');
    const rows = contentOnly(readRows(await ml.extractTo(path.resolve(dir), tmp)))
        .filter(d => d.ml_features && !d.is_htaccess);
    const scored = ctx.analyzeData(rows.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD'));
    const score = ml.unitLogits(model, constant(ctx, 'ML_UNIT_FLOOR')), threshold = constant(ctx, 'ML_THRESHOLD');
    const rules = scored.filter(d => d.isAnomaly && !d.mlOnly).length;
    const flagged = rows.map(d => ({ d, s: ml.sigmoid(score({ bits: ml.decodeBits(d.ml_features), unitBits: (d.ml_units || []).map(ml.decodeBits) })) })).filter(x => x.s >= threshold);
    console.log(`\n--check ${dir}: ${rows.length} files   rules flag ${rules} (${pct(rules, rows.length)})   ml >= ${threshold} flags ${flagged.length} (${pct(flagged.length, rows.length)})`);
    if (args.list) flagged.forEach(x => console.log(`  ${x.d.path}  ml=${x.s.toFixed(3)}`));
}

let releases = null;
const releaseCorpora = () => releases || (releases = new Set(loadCorpora().filter(c => c.label === 'benign' && c.release).map(c => c.name)));

/**
 * How often a shell outscores every file of a release corpus in the threat
 * score, dropped in as a file of its own or injected into one of its files,
 * with `perLogit` ML points per logit past ML_CRITICAL
 */
function topOfRelease(mal, injected, ben, ctx, perLogit) {
    const score = (rule, z) => ctx.rulePoints(rule) + ctx.mlPoints(z, undefined, perLogit);
    const best = new Map();
    ben.filter(d => releaseCorpora().has(d.corpus)).forEach(d => {
        const s = score(d.ruleScore, d.cvLogit);
        if (!best.has(d.corpus) || best.get(d.corpus) < s) best.set(d.corpus, s);
    });
    let pairs = 0, first = 0;
    mal.forEach(d => { const s = score(d.ruleScore, d.cvLogit); best.forEach(top => { pairs++; if (top <= s) first++; }); });
    const inj = injected.filter(x => best.has(x.host.corpus));
    const injFirst = inj.filter(x => best.get(x.host.corpus) <= score(x.ruleScore, x.cvLogit)).length;
    return { perLogit, dropped: first / Math.max(1, pairs), injected: injFirst / Math.max(1, inj.length) };
}

/**
 * The numbers every model experiment is compared on, from held-out logits
 * (cvLogit): detection at fixed false-positive rates of shells on their own,
 * injected into a legitimate file (ML alone) and one of a kind (a cluster of
 * one), with the objective, the mean of the first two; false positives at the
 * shipped bar, by size and by family; injected shells the threat score flags;
 * and how often a shell tops a release's files, for each ML_LOGIT_POINTS.
 */
function metrics(samples, injected, ctx) {
    const T = logit(constant(ctx, 'ML_THRESHOLD')), A = constant(ctx, 'ANOMALY_SCORE');
    const mal = samples.filter(d => d.label), ben = samples.filter(d => !d.label);
    const sorted = ben.map(d => d.cvLogit).sort((a, b) => a - b);
    const bar = q => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * (1 - q)))];
    const rate = (list, hit) => list.filter(hit).length / Math.max(1, list.length);
    const caughtAt = list => FP_BARS.map(q => { const t = bar(q); return rate(list, d => d.cvLogit >= t); });
    const clusters = groupBy(mal, d => d.group);
    const perLogit = [...new Set(PER_LOGIT.concat(constant(ctx, 'ML_LOGIT_POINTS')))].sort((a, b) => a - b);
    const m = {
        standalone: caughtAt(mal),
        injected: caughtAt(injected),
        novel: caughtAt(mal.filter(d => clusters.get(d.group).length === 1)),
        caught: rate(mal, d => d.cvLogit >= T),
        fp: rate(ben, d => d.cvLogit >= T),
        fpBySize: SIZE_BANDS.map(([lo, hi]) => rate(ben.filter(d => d.bits.length >= lo && d.bits.length < hi), d => d.cvLogit >= T)),
        families: [...groupBy(ben, d => d.family)].map(([name, list]) => ({ name, n: list.length, fp: rate(list, d => d.cvLogit >= T) }))
            .sort((a, b) => b.fp - a.fp),
        flagged: rate(injected, x => ctx.rulePoints(x.ruleScore) + ctx.mlPoints(x.cvLogit) >= A),
        top: perLogit.map(k => topOfRelease(mal, injected, ben, ctx, k)),
    };
    m.objective = (mean(m.standalone) + mean(m.injected)) / 2;
    return m;
}

function printScorecard(title, m, ctx, extra) {
    const T = constant(ctx, 'ML_THRESHOLD'), K = constant(ctx, 'ML_LOGIT_POINTS');
    const bars = list => list.map(p1).join(' / ') + '%';
    const top = m.top.find(t => t.perLogit === K);
    const wp = m.families.find(f => f.name === 'wordpress');
    const worst = m.families.filter(f => f.n >= 300 && f.name !== 'wordpress').slice(0, 6);
    console.log(`\n${title}`);
    console.log(`  objective: mean of the next two lines         ${p1(m.objective)}%`);
    console.log(`  shells caught at 1 / 0.2 / 0.05% FP          ${bars(m.standalone)}`);
    console.log(`  injected shells (ML alone), same bars        ${bars(m.injected)}`);
    console.log(`  one-of-a-kind shells, same bars              ${bars(m.novel)}`);
    console.log(`  false positives at ml >= ${T}                  ${p1(m.fp)}%   by feature bits <100 / 100-199 / 200-399 / 400+: ${bars(m.fpBySize)}`);
    console.log(`  families at ml >= ${T}                         ${(wp ? [wp] : []).concat(worst).map(f => `${f.name} ${p1(f.fp)}%`).join('   ')}`);
    console.log(`  injected shells caught (rules + ML points)   ${p1(m.flagged)}%`);
    console.log(`  shell is the top file of a release           dropped in ${p1(top.dropped)}%   injected ${p1(top.injected)}%`);
    console.log(`    by ML_LOGIT_POINTS, dropped / injected     ${m.top.map(t => `${t.perLogit}${t.perLogit === K ? '*' : ''}: ${p1(t.dropped)} / ${p1(t.injected)}`).join('   ')}`);
    (extra || []).forEach(line => console.log(line));
}

/**
 * --checkpoints: the headline numbers by tree count, the whole models last;
 * `runs` holds each seed's metrics in that order
 */
function printCheckpoints(runs, ctx) {
    const K = constant(ctx, 'ML_LOGIT_POINTS');
    const top = m => m.top.find(t => t.perLogit === K);
    const at = (c, get, width) => (p1(mean(runs.map(r => get(r[c])))) + '%').padStart(width);
    console.log(`\nWith only the first n trees of each model, ${runs.length > 1 ? `mean over ${runs.length} seeds` : 'one seed'}, at 0.2% FP:`);
    console.log('  trees  objective  (lowest .. highest)  shells  injected  one-of-a-kind   top file of a release, dropped / injected');
    opts.checkpoints.concat(opts.trees).forEach((n, c) => {
        const obj = runs.map(r => r[c].objective);
        console.log(`  ${String(n).padStart(5)}  ${at(c, m => m.objective, 9)}  ${`(${p1(Math.min(...obj))} .. ${p1(Math.max(...obj))})`.padEnd(19)}  ` +
            `${at(c, m => m.standalone[1], 6)}  ${at(c, m => m.injected[1], 8)}  ${at(c, m => m.novel[1], 13)}   ${at(c, m => top(m).dropped, 0)} / ${at(c, m => top(m).injected, 0)}`);
    });
}

/** --repeat: the scorecard's headline numbers over runs with other seeds */
function printSpread(runs, ctx) {
    const T = constant(ctx, 'ML_THRESHOLD'), K = constant(ctx, 'ML_LOGIT_POINTS');
    const top = m => m.top.find(t => t.perLogit === K);
    console.log(`\nSeed spread over ${runs.length} runs (mean, lowest .. highest); a difference inside it is noise:`);
    [
        ['objective', m => m.objective],
        ['shells caught at 0.2% FP', m => m.standalone[1]],
        ['injected (ML alone) at 0.2% FP', m => m.injected[1]],
        ['one-of-a-kind at 0.2% FP', m => m.novel[1]],
        [`false positives at ml >= ${T}`, m => m.fp],
        ['injected caught (rules + ML points)', m => m.flagged],
        ['top file of a release, dropped', m => top(m).dropped],
        ['top file of a release, injected', m => top(m).injected],
    ].forEach(([label, get]) => {
        const v = runs.map(get);
        console.log(`  ${label.padEnd(36)} ${p1(mean(v)).padStart(5)}%  (${p1(Math.min(...v))} .. ${p1(Math.max(...v))})`);
    });
}

async function train() {
    const listed = loadCorpora();
    const corpora = listed.filter(isCheckedOut);
    if (corpora.length < listed.length) log(`${listed.length - corpora.length} sample submodules not checked out (test/run setup --all), skipping them`);
    await extractAll(corpora);

    const ctx = loadScoring();
    const { samples, files, dropped } = ml.buildSamples(corpora, ctx);
    const mal = samples.filter(d => d.label), ben = samples.filter(d => !d.label);
    log(`${files} files -> ${mal.length} unique shells, ${ben.length} unique benign (dropped: ${dropped.htaccess} .htaccess, ` +
        `${dropped.notCode} non-code and ${dropped.notShells} listed non-shell files in shell collections, ` +
        `${dropped.conflicts} shell-collection files also found in benign projects)`);
    ml.assignGroups(samples, buckets, opts.similar);
    ml.assignFolds(samples, opts.folds);
    const lockbox = samples.filter(d => d.fold === ml.LOCKBOX), dev = samples.filter(d => d.fold !== ml.LOCKBOX);
    const devMal = dev.filter(d => d.label), devBen = dev.filter(d => !d.label);
    const clusters = new Set(devMal.map(d => d.group)).size;
    log(`${new Set(mal.map(d => d.group)).size} shell clusters (Jaccard >= ${opts.similar}), ${new Set(ben.map(d => d.family)).size} benign families; ` +
        `the lockbox holds ${new Set(lockbox.filter(d => d.label).map(d => d.group)).size} clusters and the families ` +
        `${[...new Set(lockbox.filter(d => !d.label).map(d => d.family))].sort().join(', ')}`);
    const injected = await ml.injectSamples(samples, ml.featureKey(), Math.max(1, opts.augment));
    injected.forEach(x => { x.label = 1; });
    // Each shell is tested in one host (copy 0); --augment's other copies only train
    const tested = injected.filter(x => !x.copy);
    ruleScoreInjected(tested, ctx);
    const devInjected = tested.filter(x => x.fold !== ml.LOCKBOX), boxInjected = tested.filter(x => x.fold === ml.LOCKBOX);
    log(`${tested.length} PHP shells injected into a legitimate file of their own fold` +
        (injected.length > tested.length ? `, ${injected.length - tested.length} more copies in other files to train on` : ''));

    // One model per fold (trained on the rest outside the lockbox), with
    // --write or --check the final model on everything (also scored on its
    // own training files for the scorecard's capacity line), and with
    // --lockbox one on everything outside the lockbox, scored on it.
    // --augment: the injected copies also train the models that don't hold
    // them out.
    const pool = mal.concat(opts.augment ? injected : [], opts.cap ? ml.capPerCorpus(ben, opts.cap) : ben);
    weigh(pool);
    const rows = ml.layRows(samples.concat(injected));
    const devPool = pool.filter(d => d.fold !== ml.LOCKBOX);
    const foldSets = Array.from({ length: opts.folds }, (_, f) => ({
        name: 'fold ' + (f + 1), train: devPool.filter(d => d.fold !== f), score: dev.concat(devInjected).filter(d => d.fold === f), key: 'cvLogit',
    }));
    const finalSet = args.write || args.check ? [{ name: 'final', train: pool, score: pool, key: 'ownLogit' }] : [];
    const sets = foldSets.concat(finalSet, args.lockbox ? [{ name: 'lockbox', train: devPool, score: lockbox.concat(boxInjected), key: 'cvLogit' }] : []);
    log(`training ${sets.length} models on ${rows.count} rows (files and their units)`);
    const models = await trainSets(rows, sets, opts.seed, ctx);
    const bias = calibrate(models, sets, devBen, ctx);
    const finalModel = finalSet.length ? models[opts.folds] : null;
    samples.concat(injected).forEach(d => { if (typeof d.cvLogit === 'number') d.cvScore = ml.sigmoid(d.cvLogit); });
    printReport(devMal, devBen, clusters, lockbox, bias, ctx);
    printInjected(devInjected, ctx);
    if (args.dump) {
        const line = (d, extra) => JSON.stringify(Object.assign({ id: d.id, corpus: d.corpus, family: d.family, label: d.label, ruleScore: d.ruleScore, ml: d.cvScore, logit: d.cvLogit }, extra));
        const injectedLine = (x, extra) => line(x.shell, Object.assign({ id: x.shell.id + ' -> ' + x.host.id, host: x.host.corpus, injected: true, ruleScore: x.ruleScore, ml: x.cvScore, logit: x.cvLogit }, extra));
        const out = dev.map(d => line(d)).concat(devInjected.map(x => injectedLine(x)),
            args.lockbox ? lockbox.map(d => line(d, { lockbox: true })).concat(boxInjected.map(x => injectedLine(x, { lockbox: true }))) : []);
        fs.writeFileSync(args.dump, out.join('\n') + '\n');
        console.log(`wrote ${args.dump}`);
    }

    const cv = metrics(dev, devInjected, ctx);
    const byTrees = opts.checkpoints.length ? [atCheckpoints(foldSets, dev, devInjected, devBen, ctx).concat([cv])] : [];
    const T = logit(constant(ctx, 'ML_THRESHOLD'));
    const own = list => p1(list.filter(d => d.ownLogit >= T).length / list.length);
    printScorecard('Scorecard (held out, lockbox left out):', cv, ctx, finalModel ? [
        `  on its own training files, ml >= ${constant(ctx, 'ML_THRESHOLD')}          shells ${own(pool.filter(d => d.label))}% (held out ${p1(cv.caught)}%)` +
        `   false positives ${own(pool.filter(d => !d.label))}% (held out ${p1(cv.fp)}%)`,
    ] : []);
    if (args.lockbox) {
        printScorecard(`Lockbox (${lockbox.filter(d => d.label).length} shells, ${lockbox.filter(d => !d.label).length} benign files; ` +
            'scored by a model trained on everything else):', metrics(lockbox, boxInjected, ctx), ctx);
    }
    for (const dir of args.check || []) await checkDir(dir, finalModel, ctx);
    if (opts.repeat > 1) {
        const runs = [cv];
        for (let r = 1; r < opts.repeat; r++) {
            log(`repeat ${r + 1}/${opts.repeat}: training ${foldSets.length} models, seed ${opts.seed + r}`);
            const b = calibrate(await trainSets(rows, foldSets, opts.seed + r, ctx), foldSets, devBen, ctx);
            log(`repeat ${r + 1}/${opts.repeat}: bias ${b.toFixed(3)}`);
            runs.push(metrics(dev, devInjected, ctx));
            if (byTrees.length) byTrees.push(atCheckpoints(foldSets, dev, devInjected, devBen, ctx).concat([runs[r]]));
        }
        printSpread(runs, ctx);
    }
    if (byTrees.length) printCheckpoints(byTrees, ctx);
    if (args.write) {
        // Key order matters: main.php checks the file against a fixed pattern
        fs.writeFileSync(MODEL, JSON.stringify(finalModel) + '\n');
        console.log(`\nwrote ml-model.json (feature version ${featureVersion}, ${buckets} buckets, ${finalModel.trees} trees, trained on ${pool.length} files, seed ${opts.seed})`);
    }
    return 0;
}

module.exports = {
    name: 'train',
    summary: 'train and cross-validate the ML model; --write updates ml-model.json',
    about: `
Extracts features from every checked-out sample corpus (cached in
test/corpora/.rows/, re-extracted when main.php's extractor changes), trains
one model per cross-validation fold with LightGBM (test/run setup --python
installs it), plus the final one for --write and --check, sets their bias so
that ML_THRESHOLD flags --fp of the held-out benign files, and prints
held-out detection and false-positive rates: overall, at several ML
thresholds, combined with the rules, and per benign family. A lockbox of
shell clusters and benign families stays out of cross-validation; score it
(--lockbox) only to check a finished recipe, never to tune one.

Fetch the samples first: test/run setup --all (many GB).
Bump ML_FEATURE_VERSION in main.php before --write whenever mlFeatures(),
findTokenSignals(), the needle table or ML_BUCKETS changes, so older installs
refuse the new model.`,
    options: {
        folds: { type: 'string', default: '5', help: 'cross-validation folds' },
        trees: { type: 'string', default: '1400', help: 'boosting rounds (trees per model)' },
        leaves: { type: 'string', default: '31', help: 'leaves per tree, at most 128' },
        lr: { type: 'string', default: '0.05', help: 'learning rate (shrinkage per tree)' },
        'min-leaf': { type: 'string', default: '20', help: 'training rows a leaf needs' },
        colsample: { type: 'string', default: '0.5', help: 'share of the buckets each tree may split on' },
        subsample: { type: 'string', default: '0.8', help: 'share of the rows each tree trains on' },
        l2: { type: 'string', default: '1', help: 'L2 penalty on the leaf values' },
        fp: { type: 'string', default: '0.01', help: 'share of held-out benign files ML_THRESHOLD flags (sets the model\'s bias)' },
        seed: { type: 'string', default: '1', help: 'random seed (row and bucket sampling)' },
        repeat: { type: 'string', default: '1', help: 'cross-validate this many times with other seeds and report the spread' },
        cap: { type: 'string', default: '2000', help: 'benign training files per corpus (0: all of them)' },
        'benign-weight': { type: 'string', default: 'none', arg: 'how', help: 'weigh benign files by their family\'s size n: none, sqrt (1/sqrt(n)) or inverse (1/n)' },
        'shell-weight': { type: 'string', default: 'none', arg: 'how', help: 'weigh shells by their cluster\'s size n, the same way' },
        similar: { type: 'string', default: '0.8', help: 'Jaccard at which shells are one cluster' },
        'by-family': { type: 'boolean', help: 'false positives per benign family' },
        list: { type: 'boolean', help: 'held-out misses and false positives' },
        check: { type: 'string', multiple: true, arg: 'dir', help: 'how many files in a trusted dir get flagged (repeatable)' },
        lockbox: { type: 'boolean', help: 'also score the lockbox, with a model trained on everything else (a finished recipe only)' },
        write: { type: 'boolean', help: 'train on everything and write ml-model.json' },
        augment: { type: 'string', default: '1', arg: 'n', help: 'also train on each shell injected into n legitimate files, together weighing as much as it (0: lone shells only)' },
        dump: { type: 'string', arg: 'file', help: 'write every file\'s rule score and held-out ML score as JSON lines' },
        checkpoints: { type: 'string', arg: 'n,...', help: 'also score the held-out files with only the first n trees of each model, for each n below --trees' },
    },
    examples: ['test/run train --by-family', 'test/run train --repeat 3', 'test/run train --lockbox', 'test/run train --write', 'test/run train --check /srv/www/myapp'],
    run(parsed) {
        args = parsed;
        opts = {
            folds: parseInt(args.folds, 10), trees: parseInt(args.trees, 10), leaves: parseInt(args.leaves, 10), lr: parseFloat(args.lr),
            minLeaf: parseInt(args['min-leaf'], 10), colsample: parseFloat(args.colsample), subsample: parseFloat(args.subsample), l2: parseFloat(args.l2), fp: parseFloat(args.fp),
            seed: parseInt(args.seed, 10), repeat: parseInt(args.repeat, 10), cap: parseInt(args.cap, 10), similar: parseFloat(args.similar),
            benignWeight: args['benign-weight'], shellWeight: args['shell-weight'], augment: parseInt(args.augment, 10),
            checkpoints: (args.checkpoints || '').split(',').filter(Boolean).map(n => Number(n)),
        };
        if (!(opts.leaves >= 2 && opts.leaves <= 128)) { console.log('--leaves must be 2..128: a node names its children in two hex digits'); return 1; }
        if (!(opts.fp > 0 && opts.fp < 1)) { console.log('--fp must be a share between 0 and 1, such as 0.01'); return 1; }
        if (![opts.benignWeight, opts.shellWeight].every(w => ['none', 'sqrt', 'inverse'].includes(w))) { console.log('--benign-weight and --shell-weight take none, sqrt or inverse'); return 1; }
        if (!(opts.cap >= 0 && opts.augment >= 0)) { console.log('--cap and --augment take a count, 0 or more'); return 1; }
        if (!opts.checkpoints.every((n, i, a) => Number.isInteger(n) && n > (i ? a[i - 1] : 0) && n < opts.trees)) {
            console.log('--checkpoints takes rising tree counts below --trees, such as 400,800 with --trees 1200'); return 1;
        }
        buckets = phpConstant('ML_BUCKETS');
        featureVersion = phpConstant('ML_FEATURE_VERSION');
        t0 = Date.now();
        return train();
    },
};
