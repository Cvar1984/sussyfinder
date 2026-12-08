// `test/run unit`: fast tests with no samples or Docker.
//  - In PHP (lib/selfcheck.js, test/php/selfcheck.php): main.php's detectors on
//    small snippets, the names its directory listing returns, and which
//    ml-model.json files it accepts.
//  - In JS: labels, feature decoding, the trainer's pieces (folds, caps, rows,
//    the trees LightGBM writes) and their agreement with main.php's mlLogit(),
//    the scoring block's threshold handling, and the corpus list.
const { execAsync } = require('../lib/php');
const { ROOT, MODEL } = require('../lib/paths');
const { KINDS, isRunnable, loadCorpora, sparsePatterns } = require('../lib/corpora');
const { loadScoring, constant, phpConstant } = require('../lib/scanner');
const { sha1, groupBy } = require('../lib/util');
const { tempDir } = require('../lib/cleanup');
const ml = require('../lib/ml');
const selfcheck = require('../lib/selfcheck');
const fs = require('fs');
const path = require('path');

// --- JS unit tests ---
function jsTests() {
    const tests = [];
    const test = (name, fn) => tests.push([name, fn]);
    const assert = (ok, msg) => { if (!ok) throw new Error(msg); };
    const skip = why => { throw Object.assign(new Error(why), { skip: true }); };

    test('isRunnable: PHP, or another server language, but not plain text', () => {
        assert(isRunnable({ has_php: true, matched_tokens: [] }), 'PHP file');
        assert(isRunnable({ has_php: false, matched_tokens: ['@foreign_code'] }), 'ASP file');
        assert(!isRunnable({ has_php: false, matched_tokens: [] }), 'robots.txt');
    });

    test('decodeBits matches the bitmap, upper- and lowercase', () => {
        const hex = 'a3' + '0'.repeat(508) + 'f1';
        const want = []; for (let i = 0; i < hex.length; i++) for (let b = 0; b < 4; b++) if (parseInt(hex[i], 16) & (1 << b)) want.push(i * 4 + b);
        assert(JSON.stringify([...ml.decodeBits(hex)]) === JSON.stringify(want), 'lowercase');
        assert(JSON.stringify([...ml.decodeBits(hex.toUpperCase())]) === JSON.stringify(want), 'uppercase');
    });

    // A tree model with pseudo-random splits and leaves, in ml-model.json's form
    const fakeModel = (trees = 60) => {
        let st = 11;
        const rand = n => { st = (st + 0x6D2B79F5) >>> 0; let x = Math.imul(st ^ (st >>> 15), st | 1); x ^= x + Math.imul(x ^ (x >>> 7), x | 61); return ((x ^ (x >>> 14)) >>> 0) % n; };
        const shape = [], nodes = [], leaves = [];
        for (let t = 0; t < trees; t++) {
            const own = { nodes: [], leaves: 0 }, size = 1 + rand(9);
            // preorder: a node, the subtree for its bit unset, then for it set
            const build = n => {
                if (n === 1) { leaves.push(rand(65536)); return 0x80 + own.leaves++; }
                const at = own.nodes.length;
                own.nodes.push(null);
                const unset = 1 + rand(n - 1), a = build(unset), b = build(n - unset);
                own.nodes[at] = [rand(2048), a, b];
                return at;
            };
            build(size);
            shape.push(size.toString(16).padStart(2, '0'));
            own.nodes.forEach(([f, a, b]) => nodes.push(f.toString(16).padStart(3, '0') + a.toString(16).padStart(2, '0') + b.toString(16).padStart(2, '0')));
        }
        return { features: 2, buckets: 2048, trees, bias: 0.37, scale: 0.0003, shape: shape.join(''), nodes: nodes.join(''), leaves: leaves.map(q => q.toString(16).padStart(4, '0')).join('') };
    };
    const hexOf = seed => { let h = ''; for (let i = 0; i < 512; i++) h += ((i * 7 + seed * 13 + (i * seed) % 5) % 16).toString(16); return h; };

    test("tree model: trainer's logits equal main.php's mlLogit()", () => {
        const ctx = loadScoring({ weights: {} });
        const model = fakeModel(), lg = ml.logits(model);
        const seen = new Set();
        for (let t = 0; t < 50; t++) {
            const hex = hexOf(t), a = lg(ml.decodeBits(hex)), b = ctx.mlLogit(hex, model);
            assert(a === b, `sample ${t}: ${a} vs ${b}`);
            seen.add(a.toFixed(2));
        }
        assert(seen.size > 10, 'the fake model should give varied scores');
        assert(ctx.mlLogit(hexOf(1).slice(0, 256), model) === null, 'a bitmap of another size is not scored');
        assert(ctx.mlProbability(null) === null && ctx.mlProbability(60) === 1, 'null stays null; a big logit is 1');
    });

    test('ml-model.json in the file format main.php reads, and the scores it gives', () => {
        const file = JSON.parse(fs.readFileSync(MODEL, 'utf8'));
        assert(Object.keys(file).join() === 'features,buckets,trees,bias,scale,shape,nodes,leaves', 'key order');
        assert(file.buckets === phpConstant('ML_BUCKETS') && file.features === phpConstant('ML_FEATURE_VERSION'), 'feature version / buckets');
        let leaves = 0;
        for (let t = 0; t < file.trees; t++) leaves += parseInt(file.shape.substr(t * 2, 2), 16);
        assert(file.shape.length === 2 * file.trees && file.leaves.length === 4 * leaves && file.nodes.length === 7 * (leaves - file.trees), 'sizes');
        const ctx = loadScoring({ weights: {} }), lg = ml.logits(file);
        for (let t = 0; t < 20; t++) assert(lg(ml.decodeBits(hexOf(t))) === ctx.mlLogit(hexOf(t), file), 'sample ' + t);
    });

    test('LightGBM round trip: learns what one bucket can\'t (XOR), and the written trees score as LightGBM did', async () => {
        if (!ml.trainerAvailable()) skip('no Python with LightGBM (test/run setup --python)');
        // label 1 when exactly one of buckets 1 and 2 is set; the rest is noise
        const items = [];
        for (let i = 0; i < 600; i++) {
            const a = i % 2, b = (i >> 1) % 2, bits = [a ? 1 : 0, b ? 2 : 0, 9 + i % 7, 300 + i % 11].filter(Boolean);
            items.push({ label: a ^ b, bits: Uint16Array.from(bits), unitBits: i % 3 ? [] : [Uint16Array.of(1, 2)] });
        }
        const rows = ml.layRows(items);
        assert(rows.count === 800 && items[3].r1 - items[3].r0 === 2 && rows.label[items[3].r0 + 1] === 0, 'rows: each file, then its units');
        const all = Uint32Array.from({ length: rows.count }, (_, i) => i), train = Uint32Array.from(items.map(d => d.r0));
        const params = { buckets: 2048, trees: 30, leaves: 7, lr: 0.3, min_leaf: 5, colsample: 1, subsample: 1, l2: 1 };
        const [r] = await ml.trainTrees(rows, [{ name: 'xor', seed: 1, train, score: all }], params);
        const model = Object.assign({ features: 2, buckets: 2048, trees: 0, bias: 0 }, r.model), lg = ml.logits(model);
        let k = 0;
        for (const d of items) {
            assert(lg(d.bits) === r.logits[k], `item ${k}: ${lg(d.bits)} vs ${r.logits[k]}`);
            assert((r.logits[k] > 0) === (d.label === 1), 'not learned: item ' + k);
            k += d.r1 - d.r0;
        }
        const ctx = loadScoring({ weights: {} });
        assert(ctx.mlLogit('6' + '0'.repeat(511), model) === lg(Uint16Array.of(1, 2)), 'main.php disagrees');
    });

    test('calibrate: the bias flags the asked share, scored as main.php scores units', () => {
        const model = fakeModel(), floor = 0.8;
        const plain = ml.logits(Object.assign({}, model, { bias: 0 }));
        const files = Array.from({ length: 400 }, (_, t) => [hexOf(t)].concat(t % 3 ? [hexOf(t + 500), hexOf(t + 900)] : []));
        const rowsList = files.map(f => Float64Array.from(f.map(h => plain(ml.decodeBits(h)))));
        const T = Math.log(0.8 / 0.2), rate = b => rowsList.filter(rows => ml.unitMax(rows, floor, b) >= T).length / rowsList.length;
        const bias = ml.calibrate(rowsList, 0.8, floor, 0.1);
        assert(rate(bias) <= 0.1 && rate(bias + 1e-6) > 0.1, `share ${rate(bias)} at bias ${bias}`);
        const score = ml.unitLogits(Object.assign({}, model, { bias }), floor);
        files.forEach((f, i) => {
            const a = score({ bits: ml.decodeBits(f[0]), unitBits: f.slice(1).map(ml.decodeBits) });
            assert(a === ml.unitMax(rowsList[i], floor, bias), `file ${i}: ${a} vs ${ml.unitMax(rowsList[i], floor, bias)}`);
        });
    });

    test("trainer's unitLogits equals main.php's mlLogitUnits() (per-unit max)", () => {
        const model = fakeModel();
        const ctx = loadScoring({ weights: {}, model });
        const floor = constant(ctx, 'ML_UNIT_FLOOR');
        const score = ml.unitLogits(model, floor);
        let raised = 0;
        for (let t = 0; t < 30; t++) {
            const whole = hexOf(t);
            const units = t % 4 === 0 ? [] : [hexOf(t + 100), hexOf(t + 200), hexOf(t + 300)];
            const d = { ml_features: whole, ml_units: units.length ? units : null };
            const a = score({ bits: ml.decodeBits(whole), unitBits: units.map(ml.decodeBits) });
            const b = ctx.mlLogitUnits(d);
            assert(Math.abs(a - b) < 1e-12, `sample ${t}: ${a} vs ${b}`);
            if (a > score({ bits: ml.decodeBits(whole) })) raised++;
        }
        assert(raised > 0, 'no unit raised a score: the test checks nothing');
    });

    const fakeSamples = () => {
        const s = [];
        for (let i = 0; i < 60; i++) s.push({ label: 1, md5: sha1('s' + i), group: 'shell:' + (i % 20), corpus: 'shells', bits: Uint16Array.of(i % 7, 100) });
        for (let i = 0; i < 300; i++) s.push({ label: 0, md5: sha1('b' + i), group: 'family:f' + (i % 9), corpus: 'c' + (i % 12), family: 'f' + (i % 9), bits: Uint16Array.of(200 + i % 5, 300) });
        return s;
    };
    const foldsOf = s => Object.fromEntries(s.map(d => [d.md5, d.fold]));

    test('groups: near-identical threats together, a tool or vulnerable app whole, webshells not by corpus', () => {
        const s = [
            { label: 1, kind: 'shell', family: 'kit', md5: 'a1', bits: Uint16Array.of(1, 2, 3, 4) },
            { label: 1, kind: 'shell', family: 'kit', md5: 'a2', bits: Uint16Array.of(1, 2, 3, 4, 5) },
            { label: 1, kind: 'shell', family: 'kit', md5: 'a3', bits: Uint16Array.of(40, 41, 42) },
            { label: 1, kind: 'vulnerable', family: 'lab', md5: 'v1', bits: Uint16Array.of(60, 61) },
            { label: 1, kind: 'vulnerable', family: 'lab', md5: 'v2', bits: Uint16Array.of(70, 71) },
            { label: 1, kind: 'tool', family: 'fm', md5: 't1', bits: Uint16Array.of(80, 81) },
            { label: 0, family: 'cms', md5: 'b1', bits: Uint16Array.of(1, 2, 3, 4) },
        ];
        const groupsOf = list => { ml.assignGroups(list, 128, 0.7); return Object.fromEntries(list.map(d => [d.md5, d.group])); };
        const g = groupsOf(s.map(d => Object.assign({}, d))), r = groupsOf(s.map(d => Object.assign({}, d)).reverse());
        for (const k of Object.keys(g)) assert(g[k] === r[k], 'listing order changed the group of ' + k);
        assert(g.a1 === g.a2 && g.a1 !== g.a3, 'near-identical shells together, the rest of their corpus apart');
        assert(g.v1 === g.v2 && g.v1 !== g.t1 && g.v1 !== g.a1, 'a vulnerable app whole, apart from the rest');
        assert(g.b1 === 'family:cms', 'benign by family');
    });

    test('folds keep groups whole and ignore listing order', () => {
        const a = fakeSamples(), b = fakeSamples().reverse();
        ml.assignFolds(a, 5); ml.assignFolds(b, 5);
        const sorted = x => JSON.stringify(Object.entries(foldsOf(x)).sort());
        assert(sorted(a) === sorted(b), 'listing order changed the folds');
        for (const [, members] of groupBy(a, d => d.group)) assert(new Set(members.map(d => d.fold)).size === 1, 'a group was split');
        assert(new Set(a.filter(d => d.fold !== ml.LOCKBOX).map(d => d.fold)).size === 5, 'not every fold used');
    });

    test('the lockbox: whole groups, about a tenth of them, the same in any order and with more groups around', () => {
        const many = n => Array.from({ length: n }, (_, i) => ({ label: i % 2, md5: sha1('l' + i), group: (i % 2 ? 'shell:' : 'family:') + sha1('g' + (i >> 2)), bits: Uint16Array.of(i % 7) }));
        const a = many(4000), b = many(4000).reverse(), more = many(6000);
        ml.assignFolds(a, 5); ml.assignFolds(b, 5); ml.assignFolds(more, 5);
        const boxed = x => new Set(x.filter(d => d.fold === ml.LOCKBOX).map(d => d.group));
        const groups = new Set(a.map(d => d.group)).size, share = boxed(a).size / groups;
        assert(share > 0.06 && share < 0.14, 'share ' + share);
        assert([...boxed(a)].sort().join() === [...boxed(b)].sort().join(), 'order changed the lockbox');
        for (const [, members] of groupBy(a, d => d.group)) assert(new Set(members.map(d => d.fold === ml.LOCKBOX)).size === 1, 'a group was split');
        assert([...boxed(a)].every(g => boxed(more).has(g)), 'adding groups moved one out of the lockbox');
    });

    test('benign cap picks the same files whatever the order', () => {
        const pick = s => ml.capPerCorpus(s.filter(d => !d.label), 10).map(d => d.md5).sort().join();
        const a = fakeSamples();
        assert(pick(a) === pick(a.slice().reverse()), 'order changed the cap');
        assert(ml.capPerCorpus(a.filter(d => !d.label), 10).length === 12 * 10, 'cap per corpus');
    });

    test('.gitmodules: samples labelled by folder, benchmark set present', () => {
        const corpora = loadCorpora();
        assert(corpora.some(c => c.label === 'shell') && corpora.some(c => c.label === 'benign'), 'both labels');
        assert(corpora.every(c => c.commit), 'every sample pinned');
        assert(corpora.every(c => c.label === 'shell' ? KINDS.includes(c.kind) : c.kind === null), 'a kind for each threat corpus, none for benign ones');
        assert(KINDS.every(k => corpora.some(c => c.kind === k)), 'a corpus of every kind');
        const bench = corpora.filter(c => c.benchmark);
        assert(bench.some(c => c.label === 'shell') && bench.some(c => c.label === 'benign'), 'benchmark set has both labels');
    });

    test('sparse checkout: an exclude drops a file or a whole folder', () => {
        const p = sparsePatterns({ subdir: 'v/', exclude: ['help', 'a b/x.php'] });
        assert(p.includes('!/v/help/**') && p.includes('!/v/a b/x.php') && p.includes('!/v/a b/x.php/**'), p.join(' '));
        assert(p.includes('/v/**/*.[pP][hH]*'), 'scanned names under the subdir');
    });

    test('re-flagging at a new Z-threshold equals a full rescore', () => {
        const ctx = loadScoring();
        const rows = Array.from({ length: 60 }, (_, i) => ({
            path: '/x/' + i + '.php', size: 100 + i * 37 % 900, mtime: 1e9 + (i % 7) * 86400 * (i % 5 ? 1 : 400),
            ctime: 1e9 + (i % 7) * 86400, owner: i % 19 ? 1 : 2, entropy: 4 + (i % 9) / 3, total_tokens: 20 + i,
            matched_tokens: i % 4 ? ['substr'] : ['eval', '$_get'], mlScore: null, is_htaccess: false,
            is_unreadable: i === 5, is_blacklisted: false, duplicate_of: false, md5: 'm' + i,
        }));
        const strip = list => JSON.stringify(list.map(d => [d.isAnomaly, d.mlOnly, d.threatScore]));
        for (const t of [0.5, 2, 3.5, 8]) {
            assert(strip(ctx.flagAnomalies(ctx.analyzeData(rows, 3.5), t)) === strip(ctx.analyzeData(rows, t)), 'threshold ' + t);
        }
        assert(new Set(ctx.analyzeData(rows, 0.5).map(d => d.isAnomaly)).size === 2, 'the sample has anomalies and normal rows');
        // The page keeps only the scored rows and rescores those (an MHR hit, the end of a scan)
        const fields = list => JSON.stringify(list.map(d => [d.isAnomaly, d.mlOnly, d.threatScore, d.ruleScore, d.zScores, d.rareOwner, d.entropy]));
        assert(fields(ctx.analyzeData(ctx.analyzeData(rows, 2), 2)) === fields(ctx.analyzeData(rows, 2)), 'rescoring scored rows changes them');
    });

    test('withMlScore: the ML score worked out once, the bitmaps dropped, the same threat score', () => {
        const ctx = loadScoring({ model: fakeModel() });
        let hex = ''; for (let i = 0; i < 512; i++) hex += ((i * 5 + 3) % 16).toString(16);
        const raw = { path: 'a.php', size: 900, mtime: 1e9, ctime: 1e9, owner: 1, entropy: 5, total_tokens: 80, matched_tokens: ['eval'],
            ml_features: hex, ml_units: [hex.split('').reverse().join('')], is_htaccess: false, is_unreadable: false, is_blacklisted: false, duplicate_of: false, md5: 'x' };
        const r = ctx.withMlScore(raw);
        assert(!('ml_features' in r) && !('ml_units' in r) && raw.ml_features === hex, 'bitmaps dropped from the copy only');
        assert(r.mlLogit === ctx.mlLogitUnits(raw) && r.mlLogit !== null && r.mlScore === ctx.mlProbability(r.mlLogit), 'mlLogit ' + r.mlLogit);
        const h = ctx.withMlScore(Object.assign({}, raw, { is_htaccess: true }));
        assert(h.mlScore === null && h.mlLogit === null, '.htaccess has no ML score');
        assert(ctx.analyzeData([r], 3.5)[0].mlPoints === ctx.mlPoints(r.mlLogit), 'ML points from mlLogit');
    });

    test('markDuplicates: the newest copy is the original (then the first path), whatever the order', () => {
        const ctx = loadScoring({ weights: {} });
        const rows = () => [
            { path: 'b/x.php', md5: 'A', mtime: 200 }, { path: 'a/x.php', md5: 'A', mtime: 200 }, { path: 'c/x.php', md5: 'A', mtime: 100 },
            { path: 'd/y.php', md5: 'B', mtime: 50 }, { path: 'e/y.php', md5: 'B', mtime: 90 },
            { path: 'f/z.php', md5: 'C', mtime: 10 }, { path: 'gone.php', md5: 'N/A', mtime: 0, is_unreadable: true },
        ];
        const want = JSON.stringify({ 'b/x.php': 'a/x.php', 'a/x.php': false, 'c/x.php': 'a/x.php', 'd/y.php': 'e/y.php', 'e/y.php': false, 'f/z.php': false, 'gone.php': false });
        for (let seed = 0; seed < 20; seed++) {
            const list = rows().sort((a, b) => ((a.path.charCodeAt(0) * (seed + 3)) % 7) - ((b.path.charCodeAt(0) * (seed + 3)) % 7));
            ctx.markDuplicates(list);
            const got = JSON.stringify(Object.fromEntries(list.sort((a, b) => rows().findIndex(r => r.path === a.path) - rows().findIndex(r => r.path === b.path)).map(d => [d.path, d.duplicate_of])));
            assert(got === want, `order ${seed}: ${got}`);
        }
    });

    test('scoring block constants', () => {
        const ctx = loadScoring({ weights: {} });
        ['Z_THRESHOLD', 'ANOMALY_SCORE', 'CRITICAL_SCORE', 'ML_THRESHOLD', 'ML_FLOOR', 'ML_CRITICAL', 'ML_LOGIT_POINTS'].forEach(n => assert(typeof constant(ctx, n) === 'number', n));
    });
    const logit = p => Math.log(p / (1 - p));
    test('ML points: 0 at the floor, the anomaly bar at ML_THRESHOLD, critical at ML_CRITICAL, rising', () => {
        const ctx = loadScoring({ weights: {} });
        const c = n => constant(ctx, n);
        assert(ctx.mlPoints(logit(c('ML_FLOOR'))) === 0 && ctx.mlPoints(null) === 0, 'floor');
        assert(ctx.mlPoints(logit(c('ML_THRESHOLD'))) === c('ANOMALY_SCORE'), 'threshold');
        assert(ctx.mlPoints(logit(c('ML_CRITICAL'))) === c('CRITICAL_SCORE'), 'critical');
        for (let m = 0.005; m < 0.99; m += 0.01) assert(ctx.mlPoints(logit(m + 0.01)) >= ctx.mlPoints(logit(m)), 'monotonic at ' + m.toFixed(3));
    });
    test('ML points past ML_CRITICAL follow the logit, where the 0..1 score has stopped moving', () => {
        const ctx = loadScoring({ weights: {} });
        const k = constant(ctx, 'ML_LOGIT_POINTS'), zc = logit(constant(ctx, 'ML_CRITICAL'));
        assert(k > 0, 'ML_LOGIT_POINTS must be positive');
        for (const z of [zc + 0.5, 10, 20, 40, 80]) assert(Math.abs(ctx.mlPoints(z + 1) - ctx.mlPoints(z) - k) < 0.011, `slope at logit ${z}`);
        // continuous at the switch, and still ordering logits whose 0..1 scores are both exactly 1
        assert(Math.abs(ctx.mlPoints(zc - 1e-9) - ctx.mlPoints(zc + 1e-9)) < 0.011, 'jump at ML_CRITICAL');
        assert(ctx.mlProbability(40) === ctx.mlProbability(50) && ctx.mlPoints(50) > ctx.mlPoints(40), 'ties at a score of 1');
        // a sweep's other slope, and the floor argument still applies
        assert(ctx.mlPoints(20, undefined, 0) === constant(ctx, 'CRITICAL_SCORE') && ctx.mlPoints(logit(0.45), 0.5) === 0, 'arguments');
    });
    test('rule points: unchanged up to the critical bar, logarithmic above it', () => {
        const ctx = loadScoring({ weights: {} });
        const C = constant(ctx, 'CRITICAL_SCORE'), A = constant(ctx, 'ANOMALY_SCORE');
        [0, 3.6, A, 12, C].forEach(x => assert(ctx.rulePoints(x) === x, 'changed below the bar at ' + x));
        for (let x = 0; x < 2000; x += 7) assert(ctx.rulePoints(x + 7) > ctx.rulePoints(x), 'not rising at ' + x);
        // a big framework file (rules only) no longer outranks a shell the model is sure of
        assert(ctx.rulePoints(466) < ctx.rulePoints(40) + ctx.mlPoints(logit(0.99)), `framework ${ctx.rulePoints(466)} vs shell ${ctx.rulePoints(40) + ctx.mlPoints(logit(0.99))}`);
    });
    return tests;
}

module.exports = {
    name: 'unit',
    summary: 'unit tests in PHP and JS: detectors, listing, model checks, ML pieces (seconds)',
    about: `
Runs main.php's PHP-side checks with the local php (detector snippets, the
listing fixture, model file validation), then the JS unit tests. Needs no
samples and no Docker.`,
    options: {},
    async run() {
        let failed = 0;
        const work = tempDir('unit');
        const php = file => execAsync('php', ['-d', 'error_log=' + path.join(work, 'php-errors.log'), file]);
        const r = await selfcheck.run({ work, php, repo: ROOT });
        r.failures.forEach(f => console.log('FAIL ' + f));
        console.log(`${r.failures.length ? 'FAIL' : 'PASS'} PHP ${r.php}: ${r.summary || 'self-check'}`);
        failed += r.failures.length;
        for (const [name, fn] of jsTests()) {
            try { await fn(); console.log('PASS ' + name); } catch (e) {
                if (e.skip) { console.log(`SKIP ${name}: ${e.message}`); continue; }
                failed++;
                console.log(`FAIL ${name}: ${e.message}`);
            }
        }
        console.log(failed ? `${failed} failed` : 'all passed');
        return failed ? 1 : 0;
    },
};
