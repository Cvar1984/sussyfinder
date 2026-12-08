// `test/run whitelist`: adds release files to whitelist.txt, so main.php skips
// them. A file byte-identical to one an official release ships is the
// vendor's code.
//
// Only release files the scanner comes near flagging are added (flagged, or
// a threat score of at least --min-score); every other release file isn't
// flagged anyway, and the list stays small enough to download per scan.
// Never added: an MD5 that also occurs in a threat corpus (webshells, admin
// tools, vulnerable code) or in blacklist.txt, so a shell kit bundling a
// release file stays flagged.
// Existing entries are kept.
const fs = require('fs');
const path = require('path');
const { ROOT } = require('../lib/paths');
const { loadCorpora, isCheckedOut, corpusRows } = require('../lib/corpora');
const { loadScoring, constant, readModel } = require('../lib/scanner');
const ml = require('../lib/ml');

const OUT = path.join(ROOT, 'whitelist.txt');

async function build(minScore) {
    const corpora = loadCorpora().filter(c => isCheckedOut(c) && (c.label === 'shell' || c.release));
    const ctx = loadScoring({ model: readModel() });
    const z = constant(ctx, 'Z_THRESHOLD');
    const key = ml.featureKey();
    const shellMd5 = new Set(fs.readFileSync(path.join(ROOT, 'blacklist.txt'), 'utf8').split('\n').map(l => l.trim().toLowerCase()).filter(Boolean));
    const listed = new Map(); // md5 => family
    let benign = 0;
    for (const c of corpora) {
        const rows = corpusRows(c, await ml.extractCorpus(c, key));
        if (c.label === 'shell') {
            rows.forEach(r => shellMd5.add(r.md5));
            continue;
        }
        benign += rows.length;
        ctx.analyzeData(rows.map(ctx.withMlScore), z).forEach(d => {
            if (/^[0-9a-f]{32}$/.test(d.md5) && (d.isAnomaly || d.threatScore >= minScore)) listed.set(d.md5, c.family);
        });
    }
    const found = new Map([...listed].filter(([md5]) => !shellMd5.has(md5)));
    return { found, dropped: listed.size - found.size, benign, corpora: corpora.filter(c => c.label !== 'shell').length };
}

module.exports = {
    name: 'whitelist',
    summary: 'add release files main.php would come near flagging to whitelist.txt; --write saves it',
    about: `
Scores every file of the checked-out benign corpora (the releases under
test/corpora/noise/) with the shipped rules and model, and adds the MD5s of
the ones that are flagged or score at least --min-score to whitelist.txt.
An MD5 found in a threat corpus (test/corpora/positive/) or blacklist.txt is
never added; entries already in the list are kept.

Rerun with --write after retraining the model or changing the rules, since
which release files come near the anomaly bar depends on both.`,
    options: {
        'min-score': { type: 'string', default: '4', help: 'also add release files scoring at least this' },
        write: { type: 'boolean', help: 'write whitelist.txt' },
    },
    examples: ['test/run whitelist', 'test/run whitelist --write'],
    async run(args) {
        const minScore = parseFloat(args['min-score']);
        const { found, dropped, benign, corpora } = await build(minScore);
        const old = fs.readFileSync(OUT, 'utf8').split('\n').map(l => l.trim().toLowerCase()).filter(Boolean);
        const merged = [...new Set(old.concat([...found.keys()]))].sort();
        const families = new Map();
        found.forEach(f => families.set(f, (families.get(f) || 0) + 1));
        console.log(`${found.size} release files found (flagged or score >= ${minScore}) of ${benign} in ${corpora} corpora, ` +
            `${families.size} families; ${dropped} left out because the MD5 is also a shell or blacklisted`);
        console.log('most found: ' + [...families].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([f, n]) => `${f} ${n}`).join(', '));
        console.log(`whitelist.txt: ${old.length} entries, ${merged.length - old.length} new`);
        if (args.write) {
            fs.writeFileSync(OUT, merged.join('\n') + '\n');
            console.log('wrote whitelist.txt');
        }
        return 0;
    },
};
