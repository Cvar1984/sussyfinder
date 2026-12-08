// `test/run setup`: fetch what the other commands need: the sample submodules,
// for the matrix PHTest and the official PHP images, and for train the Python
// packages (LightGBM) in test/.venv.
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { ROOT, PHTEST, REQUIREMENTS, VENV } = require('../lib/paths');
const { loadCorpora, sparsePatterns } = require('../lib/corpora');
const { DEFAULT_VERSIONS } = require('../lib/targets');

/** Run a command with its output shown; returns whether it succeeded */
function sh(cmd, args, input) {
    console.log('$ ' + [cmd].concat(args).join(' '));
    return spawnSync(cmd, args, { cwd: ROOT, input, stdio: [input === undefined ? 'inherit' : 'pipe', 'inherit', 'inherit'] }).status === 0;
}

/**
 * Check a corpus out at its pin, holding only what the scanner reads
 * (sparsePatterns()). A new one is fetched blob-less at depth 1, so git
 * downloads the pinned commit's trees and then only the files checked out,
 * a small part of most sample repositories. One already there just gets the
 * patterns again (they change with exclude).
 */
function checkoutCorpus(c) {
    const git = (...args) => sh('git', ['-C', c.path].concat(args));
    if (!fs.existsSync(path.join(ROOT, c.path, '.git'))) {
        const url = spawnSync('git', ['config', '-f', '.gitmodules', `submodule.${c.path}.url`], { cwd: ROOT, encoding: 'utf8' }).stdout.trim();
        const gitDir = path.join('.git', 'modules', c.path);
        const ok = sh('git', ['submodule', 'init', '--', c.path]) &&
            sh('git', ['init', '-q', '--separate-git-dir', gitDir, c.path]) &&
            // relative links, as git submodule writes them, so the clone can move
            sh('git', ['config', '-f', path.join(gitDir, 'config'), 'core.worktree', path.relative(gitDir, c.path)]) &&
            (fs.writeFileSync(path.join(ROOT, c.path, '.git'), 'gitdir: ' + path.relative(c.path, gitDir) + '\n'), true) &&
            git('remote', 'add', 'origin', url) &&
            git('fetch', '-q', '--depth', '1', '--filter=blob:none', 'origin', c.commit);
        if (!ok) return false;
    }
    return sh('git', ['-C', c.path, 'sparse-checkout', 'set', '--no-cone', '--stdin'], sparsePatterns(c).join('\n') + '\n') &&
        (git('cat-file', '-e', c.commit) || git('fetch', '-q', '--depth', '1', '--filter=blob:none', 'origin', c.commit)) &&
        git('checkout', '-q', '--detach', c.commit);
}

module.exports = {
    name: 'setup',
    summary: 'fetch the samples (benchmark set, or --all), PHTest and the Docker images',
    about: `
Initialises the sample submodules the other commands read, each at its pinned
commit only (depth 1, file contents fetched only for what is checked out), and
checks out only the files the scanner reads: under the corpus's subdir, minus
its exclude folders and files. Without options it fetches the benchmark set (enough for
unit, bench, ui and matrix); --all fetches every sample corpus, which train
uses (many GB), and --python the LightGBM it trains with. Run it again after
changing a corpus's exclude: corpora already there get the new checkout. The
samples are real, working webshells and vulnerable code: keep the checkout out
of any web root.`,
    options: {
        all: { type: 'boolean', help: 'every sample corpus, for train (many GB)' },
        corpus: { type: 'string', arg: 'name', help: 'just this corpus (e.g. after changing its exclude)' },
        phtest: { type: 'boolean', help: 'the PHTest submodule (legacy PHP builds for matrix --php all)' },
        docker: { type: 'boolean', help: `pull the php:<v>-apache images matrix uses (${DEFAULT_VERSIONS})` },
        python: { type: 'boolean', help: 'a virtualenv in test/.venv with the Python packages train needs (test/requirements.txt)' },
    },
    examples: ['test/run setup', 'test/run setup --docker', 'test/run setup --all --python', 'test/run setup --corpus 4shen-webshell'],
    run(args) {
        // One corpus at a time: all at once, git clones every repository
        // whole before checking any out, which can fill the disk first
        let ok = true;
        const corpora = loadCorpora().filter(c => args.corpus ? c.name === args.corpus : args.all || c.benchmark);
        if (args.corpus && !corpora.length) { console.log('no sample corpus named ' + args.corpus); return 1; }
        for (const c of corpora) ok = checkoutCorpus(c) && ok;
        if (args.phtest) ok = sh('git', ['submodule', 'update', '--init', path.relative(ROOT, PHTEST)]) && ok;
        if (args.docker) {
            for (const v of DEFAULT_VERSIONS.split(',')) ok = sh('docker', ['pull', '-q', `php:${v}-apache`]) && ok;
        }
        if (args.python) ok = sh('python3', ['-m', 'venv', VENV]) && sh(path.join(VENV, 'bin', 'pip'), ['install', '-q', '-r', REQUIREMENTS]) && ok;
        console.log(ok ? 'setup done' : 'setup FAILED (see above)');
        return ok ? 0 : 1;
    },
};
