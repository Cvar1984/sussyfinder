// `test/run train`: trains the client-side ML model (one hidden ReLU layer over
// main.php's hashed token features, see mlFeatures()) on the sample submodules
// under test/corpora/, reports cross-validated detection/false-positive rates,
// and with --write stores the quantized weights in ml-model.json, which
// main.php downloads. The pipeline itself is in lib/ml.js.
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

/** One model per index list: --ensemble seeds from `seed` up, merged, pruned and quantized */
async function trainSets(packed, sets, seed) {
    const K = opts.hidden ? opts.ensemble : 1, base = { buckets, epochs: opts.epochs, l2: opts.l2, hidden: opts.hidden };
    const trained = await ml.trainParallel(packed, sets.flatMap(set => Array(K).fill(set)),
        sets.flatMap(() => Array.from({ length: K }, (_, k) => Object.assign({ seed: seed + k }, base))));
    return sets.map((_, i) => ml.quantize(opts.hidden ? ml.pruneDead(ml.mergeEnsemble(trained.slice(i * K, i * K + K))) : trained[i]));
}

/** The held-out logit (cvLogit) and 0..1 score (cvScore) of samples or injected files under `model` */
function setScores(model, list, floor) {
    const lg = ml.unitLogits(model, floor);
    list.forEach(d => { d.cvLogit = lg(d); d.cvScore = ml.sigmoid(d.cvLogit); });
}

/** Rule scores of the injected files as a scan would see them: where the host lives */
function ruleScoreInjected(injected, ctx) {
    const rows = injected.map(x => Object.assign({}, x.row, { path: x.host.id }));
    ctx.analyzeData(rows.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD')).forEach((d, i) => { injected[i].ruleScore = d.ruleScore; });
}

function printReport(mal, ben, clusters, lockbox, ctx) {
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
    console.log(`${buckets} buckets, l2 ${opts.l2}, ${opts.epochs} epochs, benign cap ${opts.cap}/corpus, ${((Date.now() - t0) / 1000).toFixed(0)}s\n`);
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
    const injected = await ml.injectSamples(samples, ml.featureKey());
    ruleScoreInjected(injected, ctx);
    const devInjected = injected.filter(x => x.fold !== ml.LOCKBOX), boxInjected = injected.filter(x => x.fold === ml.LOCKBOX);
    log(`${injected.length} PHP shells injected into a legitimate file of their own fold`);
    // --augment: the injected copies also train the models that don't hold them out
    const augmented = args.augment ? injected.map(x => ({ label: 1, bits: x.bits, fold: x.fold, group: x.shell.group, corpus: x.shell.corpus, aug: true })) : [];

    // One training set per fold (all the rest outside the lockbox), the final
    // model on everything (written by --write, and scored on its own training
    // files for the scorecard's capacity line), and with --lockbox one on
    // everything outside the lockbox, scored on it
    const packed = ml.pack(samples.concat(augmented));
    const pool = mal.concat(augmented, ml.capPerCorpus(ben, opts.cap));
    const devPool = pool.filter(d => d.fold !== ml.LOCKBOX);
    const foldSets = Array.from({ length: opts.folds }, (_, f) => devPool.filter(d => d.fold !== f).map(d => d.idx));
    const sets = foldSets.concat([pool.map(d => d.idx)], args.lockbox ? [devPool.map(d => d.idx)] : []);
    const K = opts.hidden ? opts.ensemble : 1;
    log(`training ${sets.length * K} models in parallel`);
    const models = await trainSets(packed, sets, opts.seed);
    const finalModel = models[opts.folds];
    const floor = constant(ctx, 'ML_UNIT_FLOOR');
    const scoreFolds = foldModels => foldModels.forEach((model, f) =>
        setScores(model, dev.filter(d => d.fold === f).concat(devInjected.filter(x => x.fold === f)), floor));
    scoreFolds(models.slice(0, opts.folds));
    // The fast scorer must agree with main.php's mlLogit() exactly (main.php
    // runs a hidden-layer model only)
    if (opts.hidden) {
        const lg = ml.logits(models[0]);
        samples.filter(d => d.hex).forEach(d => {
            if (Math.abs(lg(d.bits) - ctx.mlLogit(d.hex, models[0])) > 1e-9) throw new Error('scorer mismatch on ' + d.id);
        });
    }
    printReport(devMal, devBen, clusters, lockbox, ctx);
    printInjected(devInjected, ctx);
    if (args.lockbox) setScores(models[opts.folds + 1], lockbox.concat(boxInjected), floor);
    if (args.dump) {
        const line = (d, extra) => JSON.stringify(Object.assign({ id: d.id, corpus: d.corpus, family: d.family, label: d.label, ruleScore: d.ruleScore, ml: d.cvScore, logit: d.cvLogit }, extra));
        const injectedLine = (x, extra) => line(x.shell, Object.assign({ id: x.shell.id + ' -> ' + x.host.id, host: x.host.corpus, injected: true, ruleScore: x.ruleScore, ml: x.cvScore, logit: x.cvLogit }, extra));
        const out = dev.map(d => line(d)).concat(devInjected.map(x => injectedLine(x)),
            args.lockbox ? lockbox.map(d => line(d, { lockbox: true })).concat(boxInjected.map(x => injectedLine(x, { lockbox: true }))) : []);
        fs.writeFileSync(args.dump, out.join('\n') + '\n');
        console.log(`wrote ${args.dump}`);
    }

    const cv = metrics(dev, devInjected, ctx);
    const T = logit(constant(ctx, 'ML_THRESHOLD')), inSample = ml.unitLogits(finalModel, floor);
    const own = list => p1(list.filter(d => inSample(d) >= T).length / list.length);
    printScorecard('Scorecard (held out, lockbox left out):', cv, ctx, [
        `  on its own training files, ml >= ${constant(ctx, 'ML_THRESHOLD')}          shells ${own(pool.filter(d => d.label))}% (held out ${p1(cv.caught)}%)` +
        `   false positives ${own(pool.filter(d => !d.label))}% (held out ${p1(cv.fp)}%)`,
    ]);
    if (args.lockbox) {
        printScorecard(`Lockbox (${lockbox.filter(d => d.label).length} shells, ${lockbox.filter(d => !d.label).length} benign files; ` +
            'scored by a model trained on everything else):', metrics(lockbox, boxInjected, ctx), ctx);
    }
    for (const dir of args.check || []) await checkDir(dir, finalModel, ctx);
    if (opts.repeat > 1) {
        const runs = [cv];
        for (let r = 1; r < opts.repeat; r++) {
            log(`repeat ${r + 1}/${opts.repeat}: training ${foldSets.length * K} models in parallel`);
            scoreFolds(await trainSets(packed, foldSets, opts.seed + r * K));
            runs.push(metrics(dev, devInjected, ctx));
        }
        printSpread(runs, ctx);
    }
    if (args.write) {
        // Key order matters: main.php checks the file against a fixed pattern
        const m = finalModel;
        const file = { features: featureVersion, buckets, hidden: m.hidden, scales: m.scales, b1: m.b1, w2: m.w2, b2: m.b2, weights: m.weights };
        fs.writeFileSync(MODEL, JSON.stringify(file) + '\n');
        console.log(`\nwrote ml-model.json (feature version ${featureVersion}, ${buckets} buckets x ${m.hidden} hidden units, trained on ${pool.length} files, seed ${opts.seed}${K > 1 ? '..' + (opts.seed + K - 1) : ''})`);
    }
    return 0;
}

module.exports = {
    name: 'train',
    summary: 'train and cross-validate the ML model; --write updates ml-model.json',
    about: `
Extracts features from every checked-out sample corpus (cached in
test/corpora/.rows/, re-extracted when main.php's extractor changes), trains
one model per cross-validation fold plus the final one in worker threads, and
prints held-out detection and false-positive rates: overall, at several ML
thresholds, combined with the rules, and per benign family. A lockbox of
shell clusters and benign families stays out of cross-validation; score it
(--lockbox) only to check a finished recipe, never to tune one.

Fetch the samples first: test/run setup --all (many GB).
Bump ML_FEATURE_VERSION in main.php before --write whenever mlFeatures() or
ML_BUCKETS changes, so older installs refuse the new model.`,
    options: {
        folds: { type: 'string', default: '5', help: 'cross-validation folds' },
        l2: { type: 'string', help: 'L2 penalty on the weights (default: 0.0001, or 0.0005 with --hidden 0)' },
        epochs: { type: 'string', help: 'training epochs (default: 30 mini-batch, or 400 full-batch with --hidden 0)' },
        hidden: { type: 'string', default: '16', help: 'hidden ReLU units (0: logistic regression, for comparison; main.php runs a hidden layer)' },
        seed: { type: 'string', default: '1', help: 'random seed of a hidden-layer model (initial weights, batch order)' },
        ensemble: { type: 'string', default: '3', help: 'hidden-layer models per fold, seeds --seed and up, averaged into one model' },
        repeat: { type: 'string', default: '1', help: 'cross-validate this many times with other seeds and report the spread' },
        cap: { type: 'string', default: '2000', help: 'benign training files per corpus' },
        similar: { type: 'string', default: '0.8', help: 'Jaccard at which shells are one cluster' },
        'by-family': { type: 'boolean', help: 'false positives per benign family' },
        list: { type: 'boolean', help: 'held-out misses and false positives' },
        check: { type: 'string', multiple: true, arg: 'dir', help: 'how many files in a trusted dir get flagged (repeatable)' },
        lockbox: { type: 'boolean', help: 'also score the lockbox, with a model trained on everything else (a finished recipe only)' },
        write: { type: 'boolean', help: 'train on everything and write ml-model.json' },
        augment: { type: 'boolean', help: 'also train on the shells injected into legitimate files' },
        dump: { type: 'string', arg: 'file', help: 'write every file\'s rule score and held-out ML score as JSON lines' },
    },
    examples: ['test/run train --by-family', 'test/run train --repeat 3', 'test/run train --lockbox', 'test/run train --write', 'test/run train --check /srv/www/myapp'],
    run(parsed) {
        args = parsed;
        opts = {
            folds: parseInt(args.folds, 10), hidden: parseInt(args.hidden, 10), seed: parseInt(args.seed, 10), ensemble: parseInt(args.ensemble, 10),
            repeat: parseInt(args.repeat, 10), cap: parseInt(args.cap, 10), similar: parseFloat(args.similar),
        };
        opts.epochs = args.epochs ? parseInt(args.epochs, 10) : opts.hidden ? 30 : 400;
        opts.l2 = args.l2 ? parseFloat(args.l2) : opts.hidden ? 0.0001 : 0.0005;
        if (!opts.hidden && args.write) { console.log('--write needs a hidden layer: main.php runs no logistic regression'); return 1; }
        buckets = phpConstant('ML_BUCKETS');
        featureVersion = phpConstant('ML_FEATURE_VERSION');
        t0 = Date.now();
        return train();
    },
};
