# Development rules

The maintainer's standing rules and the decisions behind the current code. Read it before changing anything. Current numbers come from `test/run bench` and `test/run train`; past ones are in git history.

## Hard rules

1. **PHP 4 syntax in all PHP:** `array(...)`, no closures, `??`, `?:`, namespaces or type hints. The in-page JavaScript is ES2015+.
2. **PHP 4.3 is the floor.** Host and version differences live in the compatibility section of `main.php`: check builtins with `functionAvailable()` or call them through `callIfAvailable()`, write JSON with `jsonEncode()` (never define `json_encode`).
3. **No backward-compatibility shims.** When a field, format or signature changes, change every reader and writer in the same commit. PHP and JS ship together in one file.
4. **Never let the scanner delete test data.** Run the page against the corpora only read-only (`test/run matrix`) or on a copy with the lists off (`test/run ui`, `test/run perf`).
5. **Measure detection changes.** A change to needles, weights, signals or anomaly rules gets a before and after `test/run bench`; a tokenizer change also gets `test/run matrix`. Quote only numbers you ran.
6. **Git:** commit on `main` when asked. Stage files by name; `git add -A` would sweep in the corpora.
7. **`main-cli.php` is parked.** Don't port changes to it.
8. **Docs** describe mechanisms, not measurements: name the constant or command that holds a value. Keep them brief, write maths in GitHub-compatible LaTeX, no em dashes. Regenerate `screenshots/` when the interface changes.

## Invariants in main.php

- **Scoring block:** the client scoring sits between `// --- Client-side threat scoring` and `// --- End client-side threat scoring ---`. The tests run exactly that slice, so keep it free of the DOM and keep the markers. Needle weights and roles come from PHP (`$tokenTiers`, `$tokenRoles`); never copy them into the JS.
- **Library mode:** `define('SUSSY_LIB', true); include 'main.php';` stops before the request is handled. The tests depend on it.
- **Needles match global calls only.** A name used as a class, namespace segment or member is not a match. Don't widen it back: it removed most rule false positives.
- **A critical needle** needs both the critical tier in `$tokenTiers` and the `critical` role in `$tokenRoles`; the role alone scores it as routine.
- **Requests:** every AJAX call goes through `postAction()` with the `X-Sussy-Request` header (the CSRF check). Read input with `inputValue()` and `postList()`. Paths travel `rawurlencode()`d both ways. Lists are comma-separated strings, never NUL-separated: hardened hosts strip NUL.
- **Deletion:** `mhr_unlink` deletes only files whose current MD5 MHR confirms in the same request; never trust the browser's list.
- **Page output:** file names are attacker-controlled. Escape with `escapeHtml()`; pass data through `data-` attributes, never inline `onclick` strings.
- **Downloads** go through `httpRequest()` and `fetchText()`: verified TLS (the blacklist deletes files), cached until **Refresh lists**, network failures never cached. The cache folder is trusted only when `cacheDirIsOwn()` says the PHP user owns it and nobody else can write to it.
- **Scan flow** (`pumpScan()`): results are applied in batch order; rows keep `mlLogit` and `mlScore` and drop the ML bitmaps on arrival; `duplicate_of` and the site statistics are computed once every file is in; replies for any scan but the current one are dropped. A busy reply is retried whole later; no answer is retried once, then bisected.
- **Listing** (`listFiles()`) keeps no state between pages: the cursor is only compared with names, never opened. Symlinked folders are never followed.
- **Search:** a new field goes in `SEARCH_TEXT`, `SEARCH_EXACT`, `SEARCH_NUMBERS` or `SEARCH_FLAGS` and in the `#searchHelp` table. Code that sets a search writes a query (`is:blacklisted`, `path:"..."`).

## Testing

```sh
php -l main.php        # syntax
test/run unit          # PHP self-check and JS unit tests
test/run bench --list  # detection on the local PHP, with misses and false positives
test/run matrix        # every PHP version and php.ini profile, in Docker
test/run ui            # the page in headless Chrome
test/run all           # unit, bench and ui
```

Compare `test/run bench` before and after a change. `test/run matrix` must match the local PHP except for known tokenizer differences on old versions. The benchmark zeroes timestamps, so the mtime, ctime-gap, owner and `uploads/` signals are not measured by it.

**Corpora:** `test/run setup` checks out each corpus at its pin, holding only the files the scanner reads (`sparsePatterns()` in `test/lib/corpora.js`). A file in a shell collection that isn't a shell goes in `test/corpora/not-shells.txt` by MD5; a whole tree under the wrong label goes in the corpus's `exclude`. Call a file a non-shell only after reading it and finding a library, config, `phpinfo()` page, stub or asset, never because a scan found nothing: obfuscated shells are exactly what the detector is for. When unsure, keep it a shell.

**Training:** judge a model change on `test/run train`'s held-out scorecard (the objective and its guardrails), and only by a margin wider than the seed spread (`--repeat`). The lockbox (`LOCKBOX_SALT` in `test/lib/ml.js`) stays out of that scorecard: score it with `--lockbox` once a recipe is finished, never to pick between recipes, and never change the salt.

## Decisions

Each was measured when made. Re-measure before revisiting one, and add new ones with the reason, not the numbers.

- **Missing a shell is worse than a false positive** (owner's call): thresholds favour recall.
- Entropy is whole-file bytes and one-sided; longest-literal entropy was worse.
- Z-scores use median and MAD, with a mean absolute deviation fallback; the ctime gap has a one-day floor.
- `zSize`, `zSusp` and the residual are shown but don't flag: none caught a shell the others missed.
- `preg_replace`, `call_user_func` and the shutdown/tick registrars are routine weight; the dangerous `/e` form is `@preg_e`.
- Request input plus `@dyn_call` is not code execution (WordPress callbacks look the same); only `$_GET[...](...)` is.
- `assert` is critical only with a string or request argument (`@assert_exec`).
- No AST parser: it needs PHP 7+ or full sources in the browser, and fails on malformed malware.
- Short open tags and PHP 8 tokens are normalised so detection doesn't depend on the host.
- ML is part of the threat score (`mlPoints()`) and keeps climbing past the critical bar, because the rule score grows with file size. Past `ML_CRITICAL` it climbs along the logit (`ML_LOGIT_POINTS`): the 0..1 score saturates where shells and big benign files crowd, which left their order to the rule score. The model alone stops at `ML_POINTS_MAX`, short of the 100 a blacklist or MHR hit gets: the trees' logits are bounded, but the bound grows with the model, so tying `ML_LOGIT_POINTS` to it would flatten the order of critical files with every bigger retrain.
- The model's bias is fitted in training so that `ML_THRESHOLD` flags a fixed share of held-out benign files (`test/run train --fp`). The thresholds, the unit floor and the ML points are 0..1 scores, and how sharp a model's raw scores are changes with the model type and the retrain: the trees' raw scores were so much sharper than the network's that the thresholds tuned for the network flagged far fewer files and missed injected shells.
- Above the critical bar the rule score counts logarithmically (`rulePoints()`, `RULE_SPREAD`), so the order of critical files follows the model instead of file size. It changes no flag; sizing the rules by token count was not used, because it would hide shells injected into big files.
- Per-unit ML scoring counts a unit only when it clears `ML_UNIT_FLOOR` alone; ungated, odd benign functions flood the results. Shredding the whole body into windows was worse. Scoring a file's first and last PHP blocks as units too gained nothing beyond seed noise, flagged more big benign files and left a lone shell on top of its release less often.
- The model is gradient-boosted trees (`test/lib/gbdt.py`, LightGBM), evaluated by `mlLogit()`. It replaced a one-hidden-layer network ensemble: at every false-positive bar the trees catch more shells, one-of-a-kind ones most, and they flag about half as many big benign files. Benign files' units train as negatives: without them, functions of big benign files cleared the unit floor far more often. Leaves are rounded to the stored int16 grid before scoring, so what `test/run train` reports is the shipped model, bit for bit.
- Training runs in Python (`test/requirements.txt`, set up by `test/run setup --python`) because LightGBM has no JavaScript port; the scanner itself stays one PHP file with no dependency. Tests that train skip without it.
- With the network, wider layers, more buckets and extra features (string values naming a function, request data reaching a sink, token trigrams) gained nothing within seed noise. Thirty-odd WordPress plugins and themes as extra benign corpora didn't either, and made results swing more between seeds.
- The corpus grew again with nine more shell collections, and eight further application families pinned at their newest tips plus an old release each; whole-family folds held detection at its old level over the larger world. Trees in a shell collection that never get planted are excluded per corpus (`exclude`): slopShell's operator console and templates, DAws's bundled phpseclib. Relabeling them changed detection within seed noise.
- Training also sees each shell injected into a legitimate file of its fold (`--augment`, one copy weighing as much as the shell). Trained on lone shells only, the model missed most shells pasted into a host's code. One copy costs no standalone shells and more copies cost some. Standalone shells score lower, so one tops a release's files a little less often.
- The injection test also pastes shells into the host's code with no PHP tags around them: with every copy keeping its own tags, a model trained on the copies could learn the `?>...<?php` seam instead of the shell.
- The features include the code shapes the rules look for (`findTokenSignals()`) and functions called three times or more: with them the model caught more standalone and one-of-a-kind shells and flagged fewer big benign files. A change to those shapes or to the needle table is therefore a feature change.
- `ML_BUCKETS` is 4096: with fewer features sharing a bucket, the trees caught more shells of every kind, where the network had gained nothing from more buckets. It doubles the bitmaps sent to the browser, and a node's three hex digits can't name more.
- The trees are many and small (`test/run train`'s defaults): more trees caught more shells until the gain flattened, past which shells on their own slipped while injected ones held. Bigger trees caught fewer shells, one-of-a-kind ones most, and flagged more big benign files; smaller ones caught fewer injected shells and put a lone shell on top of its release less often. The model's download and the browser's time to score a file grow with the trees.
- A feature change needs an `ML_FEATURE_VERSION` bump, which makes older installs refuse the model; small gains don't justify it.
- Training scores each corpus alone, so site-level signals (entropy Z, folder bonuses) look useless there. Judge them on a real site's distribution.
- Release files the scanner comes near flagging are whitelisted by MD5 (`test/run whitelist`), not checked per install against vendor manifests (owner's call): no per-file network lookups and no path check. A backdoored release passes too; `_WHITELIST_` off scans everything. The whitelist wins over the blacklist. MD5, because PHP 4.3 has no `hash()`.
- Learning on the live site was rejected: a site can't label its own files.
- WordPress `xmlrpc.php` is blacklisted on purpose (owner's call): it is a common attack gateway and safe to delete.
- No login (owner's call); the CSRF header is the only request check.

## Known limits
- Multi-megabyte obfuscated shells (the big Alfa builds) can crash PHP's tokenizer during feature extraction; they are skipped, not scored.
- Charts draw every file, which gets slow on very large sites.

## Style

Match the surrounding code: 4-space PHP indent, docblocks on functions, comments that explain why. Keep diffs minimal; add no abstractions, files or dependencies a task doesn't need.
