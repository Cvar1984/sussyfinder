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

function printReport(mal, ben, clusters, ctx) {
    const threshold = constant(ctx, 'ML_THRESHOLD'), floor = constant(ctx, 'ML_FLOOR');
    const anomalyScore = constant(ctx, 'ANOMALY_SCORE'), criticalScore = constant(ctx, 'CRITICAL_SCORE');
    const line = (label, hit) => {
        const r = rates(mal, ben, hit), hitClusters = new Set(mal.filter(hit).map(d => d.group)).size;
        console.log(`${label.padEnd(26)} shells ${String(r.tp).padStart(5)}/${r.nMal} (${pct(r.tp, r.nMal).padStart(6)})  ` +
            `clusters ${String(hitClusters).padStart(4)}/${clusters}   false positives ${String(r.fp).padStart(5)}/${r.nBen} (${pct(r.fp, r.nBen)})`);
    };
    console.log(`\n${opts.folds}-fold cross-validation, held-out scores: ${mal.length} unique shells in ${clusters} clusters, ` +
        `${ben.length} unique benign files in ${new Set(ben.map(d => d.family)).size} families (whole families held out)`);
    console.log(`${buckets} buckets, l2 ${opts.l2}, ${opts.epochs} epochs, benign cap ${opts.cap}/corpus, ${((Date.now() - t0) / 1000).toFixed(0)}s\n`);
    line('rules only (anomaly)', d => d.ruleAnomaly);
    [0.5, 0.7, 0.8, 0.9, 0.95, 0.98].forEach(t => line(`ml >= ${t}${t === threshold ? ' (shipped)' : ''}`, d => d.cvScore >= t));
    line(`rules or ml >= ${threshold}`, d => d.ruleAnomaly || d.cvScore >= threshold);
    line(`  ml only (>= ${threshold})`, d => !d.ruleAnomaly && d.cvScore >= threshold);
    // How main.php combines them: ML points added to the rule score (mlPoints())
    console.log(`\nThreat score with ML points (ML_FLOOR sweep, shipped ${floor}):`);
    [0.3, 0.4, 0.5, 0.6].forEach(f => {
        const combined = d => ctx.rulePoints(d.ruleScore) + ctx.mlPoints(d.cvScore, f);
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
function printInjected(injected, models, ctx) {
    if (!injected.length) return;
    const threshold = constant(ctx, 'ML_THRESHOLD'), anomalyScore = constant(ctx, 'ANOMALY_SCORE');
    const unitFloor = constant(ctx, 'ML_UNIT_FLOOR');
    injected.forEach(x => { x.cvScore = ml.scorerUnits(models[x.fold], unitFloor)(x); });
    // Rule scores as a scan would see the file: where the host lives
    const rows = injected.map(x => Object.assign({}, x.row, { path: x.host.id }));
    ctx.analyzeData(rows.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD')).forEach((d, i) => { injected[i].ruleScore = d.ruleScore; });
    const clean = injected.map(x => ({ ruleScore: x.shell.ruleScore, cvScore: x.shell.cvScore }));
    const tests = [
        [`rules (score >= ${anomalyScore})`, d => d.ruleScore >= anomalyScore],
        [`ml >= ${threshold}`, d => d.cvScore >= threshold],
        [`rules or ml >= ${threshold}`, d => d.ruleScore >= anomalyScore || d.cvScore >= threshold],
        [`rules + ML points >= ${anomalyScore}`, d => ctx.rulePoints(d.ruleScore) + ctx.mlPoints(d.cvScore) >= anomalyScore],
    ];
    console.log(`\nInjected into legitimate files (held out; ${injected.length} PHP shells, each inside a file from a project family its model never saw):`);
    console.log(`  ${''.padEnd(28)} on its own   injected`);
    tests.forEach(([label, hit]) => {
        const a = clean.filter(hit).length, b = injected.filter(hit).length;
        console.log(`  ${label.padEnd(28)} ${pct(a, clean.length).padStart(10)} ${pct(b, injected.length).padStart(10)}`);
    });
    if (args.list) {
        console.log('\nINJECTED MISSES (rules + ML points):');
        injected.filter(x => ctx.rulePoints(x.ruleScore) + ctx.mlPoints(x.cvScore) < anomalyScore).forEach(x => console.log(`  ${x.shell.id}  ml=${x.cvScore.toFixed(3)} rules=${x.ruleScore}`));
    }
}

/** --check DIR: score a directory the model never saw (all assumed benign) */
async function checkDir(dir, model, ctx) {
    const tmp = path.join(tempDir('check'), 'rows.jsonl');
    const rows = contentOnly(readRows(await ml.extractTo(path.resolve(dir), tmp)))
        .filter(d => d.ml_features && !d.is_htaccess);
    const scored = ctx.analyzeData(rows.map(ctx.withMlScore), constant(ctx, 'Z_THRESHOLD'));
    const score = ml.scorerUnits(model, constant(ctx, 'ML_UNIT_FLOOR')), threshold = constant(ctx, 'ML_THRESHOLD');
    const rules = scored.filter(d => d.isAnomaly && !d.mlOnly).length;
    const flagged = rows.map(d => ({ d, s: score({ bits: ml.decodeBits(d.ml_features), unitBits: (d.ml_units || []).map(ml.decodeBits) }) })).filter(x => x.s >= threshold);
    console.log(`\n--check ${dir}: ${rows.length} files   rules flag ${rules} (${pct(rules, rows.length)})   ml >= ${threshold} flags ${flagged.length} (${pct(flagged.length, rows.length)})`);
    if (args.list) flagged.forEach(x => console.log(`  ${x.d.path}  ml=${x.s.toFixed(3)}`));
}

/**
 * The numbers every model experiment is compared on, held out unless noted:
 * detection at fixed false-positive rates, false positives at the shipped bar
 * (overall and on the weakest families), injected shells, where a shell ranks
 * among the files of a release it is dropped into or injected into, and the
 * same model's results on its own training files (a small gap and weak
 * results there mean the model is too small, not short of data).
 */
function printScorecard(samples, injected, pool, finalModel, ctx) {
    const T = constant(ctx, 'ML_THRESHOLD'), A = constant(ctx, 'ANOMALY_SCORE');
    const mal = samples.filter(d => d.label), ben = samples.filter(d => !d.label);
    const benScores = ben.map(d => d.cvScore).sort((a, b) => a - b);
    const at = q => benScores[Math.min(benScores.length - 1, Math.floor(benScores.length * q))];
    const caught = (list, t) => list.filter(d => d.cvScore >= t).length / list.length;
    const fam = name => { const list = ben.filter(d => d.family === name); return list.length ? pct(caught(list, T) * list.length, list.length) : 'n/a'; };
    const combined = d => ctx.rulePoints(d.ruleScore) + ctx.mlPoints(d.cvScore);
    // Ranking among the files of each release corpus
    const release = new Set(loadCorpora().filter(c => c.label === 'benign' && c.release).map(c => c.name));
    const sites = new Map();
    ben.filter(d => release.has(d.corpus)).forEach(d => { if (!sites.has(d.corpus)) sites.set(d.corpus, []); sites.get(d.corpus).push(combined(d)); });
    sites.forEach(list => list.sort((a, b) => b - a));
    const top = (x, list) => list.length === 0 || list[0] <= x;
    let pairs = 0, first = 0;
    mal.forEach(d => { const x = combined(d); sites.forEach(list => { pairs++; if (top(x, list)) first++; }); });
    const inj = injected.filter(x => sites.has(x.host.corpus));
    const injFirst = inj.filter(x => top(ctx.rulePoints(x.ruleScore) + ctx.mlPoints(x.cvScore), sites.get(x.host.corpus))).length;
    // The final model on the files it was trained on
    const sc = ml.scorerUnits(finalModel, constant(ctx, 'ML_UNIT_FLOOR'));
    const trainedMal = pool.filter(d => d.label), trainedBen = pool.filter(d => !d.label);
    const inSample = list => list.filter(d => sc(d) >= T).length;
    const p = x => (100 * x).toFixed(1) + '%';
    console.log(`\nScorecard (held out unless noted):`);
    console.log(`  shells caught at 1% / 0.2% false positives   ${p(caught(mal, at(0.99)))} / ${p(caught(mal, at(0.998)))}`);
    console.log(`  false positives at ml >= ${T}                  ${p(caught(ben, T))}   wordpress ${fam('wordpress')}   cacti ${fam('cacti')}`);
    console.log(`  injected shells caught (rules + ML points)   ${pct(injected.filter(x => ctx.rulePoints(x.ruleScore) + ctx.mlPoints(x.cvScore) >= A).length, injected.length)}`);
    console.log(`  shell is the top file of a release           dropped in ${p(first / pairs)}   injected ${p(injFirst / Math.max(1, inj.length))}`);
    console.log(`  on its own training files, ml >= ${T}          shells ${p(inSample(trainedMal) / trainedMal.length)} (held out ${p(caught(mal, T))})` +
        `   false positives ${p(inSample(trainedBen) / trainedBen.length)} (held out ${p(caught(ben, T))})`);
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
    const clusters = new Set(mal.map(d => d.group)).size;
    log(`${clusters} shell clusters (Jaccard >= ${opts.similar}), ${new Set(ben.map(d => d.family)).size} benign families`);
    const injected = await ml.injectSamples(samples, ml.featureKey());
    log(`${injected.length} PHP shells injected into a legitimate file of their own fold`);
    // --augment: the injected copies also train the models that don't hold them out
    const augmented = args.augment ? injected.map(x => ({ label: 1, bits: x.bits, fold: x.fold, group: x.shell.group, corpus: x.shell.corpus, aug: true })) : [];

    // One training set per fold (everything outside it), plus the final model on everything
    const packed = ml.pack(samples.concat(augmented));
    const pool = mal.concat(augmented, ml.capPerCorpus(ben, opts.cap));
    const sets = Array.from({ length: opts.folds }, (_, f) => pool.filter(d => d.fold !== f).map(d => d.idx));
    // The final model, on everything: written by --write, and scored on its own
    // training files for the scorecard's capacity line
    sets.push(pool.map(d => d.idx));
    // --ensemble K: K seeds per set, merged into one model (mergeEnsemble())
    const K = opts.hidden ? opts.ensemble : 1, base = { buckets, epochs: opts.epochs, l2: opts.l2, hidden: opts.hidden };
    log(`training ${sets.length * K} models in parallel`);
    const trained = await ml.trainParallel(packed, sets.flatMap(set => Array(K).fill(set)),
        sets.flatMap(() => Array.from({ length: K }, (_, k) => Object.assign({ seed: opts.seed + k }, base))));
    const models = sets.map((_, i) => ml.quantize(ml.pruneDead(ml.mergeEnsemble(trained.slice(i * K, i * K + K)))));
    const unitFloor = constant(ctx, 'ML_UNIT_FLOOR');
    models.slice(0, opts.folds).forEach((model, f) => {
        const score = ml.scorerUnits(model, unitFloor);
        samples.filter(d => d.fold === f).forEach(d => { d.cvScore = score(d); });
    });
    // The fast scorer must agree with main.php's mlScore() exactly (main.php
    // runs a hidden-layer model only)
    if (opts.hidden) samples.filter(d => d.hex).forEach(d => {
        if (Math.abs(ml.scorer(models[0])(d.bits) - ctx.mlScore(d.hex, models[0])) > 1e-9) throw new Error('scorer mismatch on ' + d.id);
    });
    printReport(mal, ben, clusters, ctx);
    printInjected(injected, models, ctx);
    if (args.dump) {
        const line = (d, extra) => JSON.stringify(Object.assign({ id: d.id, corpus: d.corpus, family: d.family, label: d.label, ruleScore: d.ruleScore, ml: d.cvScore }, extra));
        fs.writeFileSync(args.dump, samples.map(d => line(d)).concat(injected.map(x => line(x.shell, { id: x.shell.id + ' -> ' + x.host.id, host: x.host.corpus, injected: true, ruleScore: x.ruleScore, ml: x.cvScore }))).join('\n') + '\n');
        console.log(`wrote ${args.dump}`);
    }

    const finalModel = models[models.length - 1];
    printScorecard(samples, injected, pool, finalModel, ctx);
    for (const dir of args.check || []) await checkDir(dir, finalModel, ctx);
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
thresholds, combined with the rules, and per benign family.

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
        cap: { type: 'string', default: '2000', help: 'benign training files per corpus' },
        similar: { type: 'string', default: '0.8', help: 'Jaccard at which shells are one cluster' },
        'by-family': { type: 'boolean', help: 'false positives per benign family' },
        list: { type: 'boolean', help: 'held-out misses and false positives' },
        check: { type: 'string', multiple: true, arg: 'dir', help: 'how many files in a trusted dir get flagged (repeatable)' },
        write: { type: 'boolean', help: 'train on everything and write ml-model.json' },
        augment: { type: 'boolean', help: 'also train on the shells injected into legitimate files' },
        dump: { type: 'string', arg: 'file', help: 'write every file\'s rule score and held-out ML score as JSON lines' },
    },
    examples: ['test/run train --by-family', 'test/run train --write', 'test/run train --check /srv/www/myapp'],
    run(parsed) {
        args = parsed;
        opts = {
            folds: parseInt(args.folds, 10), hidden: parseInt(args.hidden, 10), seed: parseInt(args.seed, 10), ensemble: parseInt(args.ensemble, 10),
            cap: parseInt(args.cap, 10), similar: parseFloat(args.similar),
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
