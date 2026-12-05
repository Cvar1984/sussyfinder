// The sample corpora: git submodules under test/corpora/positive/ (webshells)
// and test/corpora/noise/ (legitimate code), and how a sample is labelled.
//
// Extra .gitmodules keys, which git ignores: "family" (corpora held out
// together in cross-validation), "subdir" (the part of the repository holding
// samples), "exclude" (comma-separated folders under it that aren't samples of
// that label, such as a backdoor collection inside a "benign" dataset: setup
// leaves them out of the checkout, see sparsePatterns()),
// "release = false" (benign code that isn't a release's own layout, such as a
// dataset of many projects, so checksums.txt doesn't list it) and "benchmark"
// (part of the quick benchmark set).
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { ROOT, CORPORA, MAX_BUFFER } = require('./paths');
const { parseRows } = require('./php');

function loadCorpora() {
    const subs = new Map();
    const cfg = execFileSync('git', ['config', '-f', path.join(ROOT, '.gitmodules'), '--get-regexp', '^submodule\\.'], { encoding: 'utf8' });
    for (const line of cfg.split('\n').filter(Boolean)) {
        const sp = line.indexOf(' '), key = line.slice(0, sp), dot = key.lastIndexOf('.');
        const name = key.slice('submodule.'.length, dot);
        if (!subs.has(name)) subs.set(name, {});
        subs.get(name)[key.slice(dot + 1)] = line.slice(sp + 1);
    }
    const pinned = new Map(execFileSync('git', ['ls-files', '-s'], { cwd: ROOT, encoding: 'utf8', maxBuffer: MAX_BUFFER })
        .split('\n').filter(l => l.startsWith('160000')).map(l => [l.split('\t')[1], l.split(' ')[1]]));
    const corpora = [];
    for (const s of subs.values()) {
        const m = /^test\/corpora\/(positive|noise)\/([^/]+)$/.exec(s.path);
        if (!m) continue;
        corpora.push({
            name: m[2], path: s.path, label: m[1] === 'positive' ? 'shell' : 'benign',
            family: s.family || m[2], subdir: s.subdir || '', dir: path.join(ROOT, s.path, s.subdir || ''),
            exclude: (s.exclude || '').split(',').map(x => x.trim().replace(/\/+$/, '')).filter(Boolean),
            release: s.release !== 'false',
            commit: pinned.get(s.path), benchmark: s.benchmark === 'true',
        });
    }
    return corpora;
}

/** An uninitialized submodule is an empty directory */
const isCheckedOut = c => fs.existsSync(c.dir) && fs.readdirSync(c.dir).length > 0;

const corpus = (name, list = loadCorpora()) => {
    const c = list.find(x => x.name === name);
    if (!c) throw new Error('no sample corpus named ' + name);
    return c;
};

/** The benchmark set (benchmark = true); throws naming the fetch command when some aren't checked out */
function benchmarkSet() {
    const bench = loadCorpora().filter(c => c.benchmark);
    const missing = bench.filter(c => !isCheckedOut(c));
    if (missing.length) throw new Error('benchmark samples not checked out; run: test/run setup');
    return bench;
}

/**
 * Whether a file can run as server code: it holds PHP, or main.php's
 * @foreign_code saw ASP/JSP/CGI. A shell-collection file that can't (a saved
 * 404 page, a robots.txt) is a labelling error, not a shell.
 */
const isRunnable = row => !!row.has_php || (row.matched_tokens || []).includes('@foreign_code');

/**
 * Files in the webshell collections that aren't webshells (libraries, empty
 * files, configuration, ...), listed by MD5 in test/corpora/not-shells.txt:
 * md5 => why. Every copy is left out of training and the benchmark.
 */
let notShellList = null;
function notShells() {
    if (!notShellList) {
        notShellList = new Map();
        for (const line of fs.readFileSync(path.join(CORPORA, 'not-shells.txt'), 'utf8').split('\n')) {
            const m = /^([0-9a-f]{32})\s+.*?#\s*(.*)$/.exec(line);
            if (m) notShellList.set(m[1], m[2]);
        }
    }
    return notShellList;
}

/** Whether a file from a webshell collection counts as a shell: it can run, and it isn't listed as not a shell */
const isShellSample = row => isRunnable(row) && !notShells().has(row.md5);

/** Timestamps say when a corpus was copied, not anything about the file: score on content only */
const contentOnly = rows => { rows.forEach(d => { d.mtime = 0; d.ctime = 0; }); return rows; };

/** A corpus's extracted rows (its cache file), timestamps zeroed */
const corpusRows = (c, cacheFile) => contentOnly(parseRows(fs.readFileSync(cacheFile, 'utf8')));

// Git (gitignore-style) patterns for the file names main.php's $pattern scans:
// .ph*, .inc, .htaccess and .sh* names (but not "x.sh3ll.txt"), names with a
// .ph* inner extension (x.php.jpg) and .user.ini / php*.ini. A little wider
// than $pattern, never narrower; the scanner checks every name again.
const SCANNED = ['*.[sS][hH]*', '!*.[sS][hH]*.*', '*.[pP][hH]*', '*.[iI][nN][cC]', '*.[hH][tT][aA][cC][cC][eE][sS][sS]',
    '.[uU][sS][eE][rR].[iI][nN][iI]', '[pP][hH][pP]*.[iI][nN][iI]'];

/**
 * The sparse checkout of a corpus: the files the scanner reads, under its
 * subdir, minus its exclude folders. Everything else in a sample repository
 * (READMEs, images, archives, JSP, a 1.7 GB pile of .txt) is never checked
 * out, and with a blob-less fetch never downloaded.
 */
function sparsePatterns(c) {
    const glob = p => p.replace(/[\\*?[\]!#]/g, '\\$&');
    const base = c.subdir ? '/' + glob(c.subdir.replace(/^\/+|\/+$/g, '')) : '';
    return SCANNED.map(p => p[0] === '!' ? '!' + base + '/**/' + p.slice(1) : base + '/**/' + p)
        .concat(c.exclude.map(x => '!' + base + '/' + glob(x) + '/**'));
}

module.exports = { loadCorpora, isCheckedOut, corpus, benchmarkSet, isRunnable, notShells, isShellSample, contentOnly, corpusRows, sparsePatterns };
