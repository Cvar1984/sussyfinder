# Development rules

Read this before changing anything. It collects the maintainer's standing rules
and the decisions behind the current code, so they don't get re-litigated.
Numbers belong to the test commands, not this file: run `test/run bench` or
`test/run train` for the current ones, and git history for past measurements.

## What this is

A PHP webshell/malware scanner dropped onto (often old, cheap, shared) web
hosts. `main.php` is the whole product: PHP backend + HTML + client-side JS in
one self-contained file, no dependencies. `README.md` explains the scoring for
users.

| Path | Role |
|---|---|
| `main.php` | The scanner. The only file under active development. |
| `main-cli.php` | Old CLI variant. **Parked**, see rules. |
| `whitelist.txt` / `blacklist.txt` | MD5 lists, fetched from GitHub raw at runtime. `push.sh` dedupes and publishes them. |
| `ml-model.json`, `checksums.txt` | The model and the vendor checksums, also fetched at runtime; built by `test/run train --write` and `test/run checksums --write`. |
| `test/run` | The one entry point for tests, benchmark and ML training (`test/README.md` maps the tree). |
| `test/corpora/positive/`, `test/corpora/noise/` | Sample submodules: webshells vs legitimate code. Never commit changes inside them. |
| `test/PHTest/` | Submodule: Docker builds of legacy PHP versions. |

## Hard rules

1. **PHP4 syntax in all PHP.** `array(...)` never `[...]`; no closures, `fn`,
   `??`, `?:`, `?->`, namespaces, type hints, etc. Plain `cond ? a : b` is
   fine. Ignore IDE hints suggesting modern syntax.
2. **Runtime floor is PHP 4.3** (4.1/4.2 lack `token_get_all`). Version and
   host differences are settled once, in `main.php`'s compatibility section:
   check a builtin with `functionAvailable()` (it honours `disable_functions`)
   or call it through `callIfAvailable()`; write JSON with `jsonEncode()`
   (never define `json_encode`: PHP 5/7 can't redefine a disabled builtin);
   token constants a PHP lacks are defined there as negative sentinels, and
   `getFileTokens()` turns PHP 8's new tokens back into PHP 7's.
3. **No backward-compat shims.** When a field, format or signature changes,
   change every reader and writer in the same edit. Never accept "old or new".
   Client JS and server PHP ship together in one file.
4. **`main-cli.php` is parked.** Don't port `main.php` changes to it.
5. **Never let the scanner delete test data.** A blacklist hit `unlink()`s the
   file. Run the web UI / AJAX against the corpora only with the repo mounted
   read-only (as `test/run matrix` does) or on a copy with the lists off (as
   `test/run ui` and `test/run perf` do). Never run `main-cli.php` on `test/`.
6. **Measure detection changes.** Any change to needles, weights, signals or
   anomaly rules gets a before/after `test/run bench`, reported in the summary;
   touching the tokenizer helpers also gets `test/run matrix`. Don't claim
   numbers you didn't run.
7. **Git:** commit only when asked, on `main` (the maintainer's workflow).
   Stage specific files; never `git add -A` (it would sweep in the corpora).
8. The in-page JS is modern (ES2015+). The PHP4 rule is about PHP only.
9. **Docs** describe mechanisms, not measurements: name the constant or the
   command that holds a value instead of copying the value, so a retrain or a
   tuning change doesn't leave them stale. Keep them brief, write maths in
   GitHub-compatible LaTeX (`$...$`, `$$...$$`), and don't use em dashes.
   `README.md` opens with what the project does, how it works and what to
   watch out for, then screenshots, and ends with the installation guide;
   regenerate `screenshots/` when the interface changes.

## How main.php fits together

- **Server** (`scanReadablePaths`) reads each file once, hashes it, skips
  whitelisted files, and returns a feature row per file (path, stat fields,
  entropy, tokens, matched needles, ML bitmaps, flags). `verified` is set by
  `actionProcess()` through `checksumVerified()`, not during extraction, so
  the corpora's cached rows never depend on the network. Stat calls happen
  **before** a blacklist unlink.
- **Detection primitives:** `getFileTokens` (token_get_all, minus literal text
  inside strings, backticks and heredocs: old tokenizers emit it as
  `T_STRING`), `tokenTextSet` (ignores string/HTML/comment content and member
  names), `compareTokens` (lookups in the `$tokenNeedles` weight map),
  `findStructuralSignals` (pseudo-tokens, below), `shannonEntropy`.
  `codeTokens()` walks the tokens once and `analyzeContent()` hands the result
  to all of them.
- **Needle names match a global call only.** A needle name used as a class, a
  namespace segment or a member is not a match; a name counts only when a `(`
  follows. This removed most rule false positives (framework paths full of
  `...\system\...`). Don't widen it back.
- **Pseudo-tokens** are prefixed `@`, which no real PHP token can match. Their
  weights live in `$tokenTiers` next to real tokens; a critical one needs both
  the critical tier and the `critical` role in `$tokenRoles` (the role alone
  scores it as routine).
- **Client** scoring lives between `// --- Client-side threat scoring` and
  `// --- End client-side threat scoring ---`. The tests execute exactly that
  slice, so keep it self-contained (no DOM) and keep the markers. Weights and
  roles come from PHP; never copy needle lists into the JS. `HIGH_ENTROPY` is
  the single entropy threshold.
- **`define('SUSSY_LIB', true); include 'main.php';`** stops at the bootstrap
  (before AJAX and HTML). The tests rely on it. Settings are constants made
  with `settingDefault()`, so defining one first overrides it.
- **Access:** deliberately no login or access key (the maintainer doesn't want
  one). Every AJAX request carries the `X-Sussy-Request` header (the CSRF
  check), sent by `postAction()`. Read request values with `inputValue()` /
  `postList()`; never `$_POST` directly.
- **AJAX:** POST `ajax_action` = `scan` | `process` | `mhr_check` |
  `mhr_unlink` | `clear_cache`. Paths travel `rawurlencode()`d both ways, so
  names that aren't valid UTF-8 survive JSON; the page decodes them for
  display and sends back `pathRaw`. Lists go as comma-separated strings
  (`postList()`): one field stays under `max_input_vars` and old PHP needs no
  `json_decode`. Never use NUL as a separator (hardened hosts strip it, which
  once emptied every scan). Replies go through `ajaxRespond()`: warnings folded
  in, `jsonEncode()`, gzip when the browser takes it. `scan` returns one page
  (`after` = the previous `next`, until null), each directory once in `dirs`
  and files as flat `[dir index, name, ...]` lists. A file `process` can't
  find comes back as a `gone` row: a retried batch may have deleted it.
- **The scan in the page** (`pumpScan()`): listing pages and batches share
  `MAX_PARALLEL` request slots, starting at one (the first batch fills the
  download cache) and growing while batches succeed. A busy reply
  (`isOverloaded()`) halves the slots and retries the batch whole after a
  wait; no answer (`NoAnswer`: failed, reset or cut-off; Firefox reports a
  reset as AbortError) is retried whole once, then bisected like any other
  failure. A listing page with no answer is asked for again with half the
  `limit` and `seconds` (the server never goes above its own). Results are
  applied in batch order. `withMlScore()` stores each row's ML score on arrival
  and drops the bitmaps, so scoring reads `mlScore`. At the end
  `markDuplicates()` sets `duplicate_of` (newest copy is the original,
  independent of arrival order) and all rows are scored together, since the
  median/MAD statistics need every file; the scored rows then are the scan's
  rows (one copy per file). Replies for any scan but `_scan` are dropped.
- **`mhr_unlink`** deletes only files whose *current* md5 MHR confirms in that
  same request. Never make it trust the browser's path list.
- **Listing** (`listFiles()` → `listWalk()`): `$pattern` is one regex matched
  against the file name. Names are walked in byte order, so a page resumes
  after the last path it handled; the server keeps no state and the cursor is
  only compared with names, never opened. A page ends at `LIST_PAGE_FILES` or
  `listSeconds()`. Regular files only (a FIFO would hang). Symlinked dirs are
  never followed (inside the root they are listed at their real path anyway),
  which also rules out loops. Anything unscannable is reported, not skipped
  silently.
- **Search** (`compileSearch()`): compiled once per change into one test per
  row; `passesTableFilters()` only calls it. A new field goes in
  `SEARCH_TEXT` / `SEARCH_EXACT` / `SEARCH_NUMBERS` / `SEARCH_FLAGS` and in the
  `#searchHelp` table. `near:` (`nearTest()`) takes a path or a query of
  targets, looked up in `analyzedData` (so the compiled query is rebuilt when
  that changes), and matches by folder and by mtime or ctime, skipping a time
  shared by more than `NEAR_CROWD` of the files. Code that sets a search writes
  a query (`is:blacklisted`, `path:"..."`), never a magic value.
- **Charts** share one selection (`_chartSelection`) and one hover
  (`_chartHover`). `shouldShowFile()` = `passesTableFilters()` + that
  selection, used by both the table and the charts. `renderTable()` ends in
  `syncCharts()`. New charts go through `makeChart()`; don't add
  `document`/`window` listeners inside it.
- **Page output:** file names are attacker-controlled. Escape with
  `escapeHtml()`, and never put data inside inline `onclick="f('…')"`: use a
  `data-` attribute and the document click listener.
- **Downloads** all go through `httpRequest()` (verified TLS: the blacklist
  deletes files; cURL, else PHP streams; gzip where it can decode it).
  `fetchText()` is the one way to get a list, manifest or model. It keeps each
  download, and a 404, in `CACHE_DIR` until `cacheClear()` (the page's
  **Refresh lists**): "cache, but deletable" was the owner's call. The default
  folder is in the system temp folder (`tempDir()`), which other hosting
  accounts share, so `cacheDirIsOwn()` only trusts a folder owned by the PHP
  user with no group/other write bit: a planted blacklist deletes files, a
  planted whitelist hides shells. Writes go through a temp file and a rename.
  Network failures are never cached. A session cache was tried and dropped:
  it cost every batch memory and time and couldn't be cleared on demand.
- **MHR** needs PHP 5.2+ (`json_decode`) and HTTPS; older PHP gets a clear
  error. No `json_decode` fallback: legacy builds have no HTTPS anyway.

## Testing

```sh
php -l main.php            # syntax
test/run unit              # PHP self-check + JS unit tests
test/run bench --list      # detection on the local php, with misses and false positives
test/run matrix            # every PHP version x php.ini profile in Docker
test/run ui                # the page in headless Chrome
test/run all               # unit + bench + ui
```

The baseline is whatever `test/run bench` prints on the current commit: run it
before and after a change and compare. `test/run matrix` must match the local
php everywhere except known tokenizer differences: PHP 5.6 to 7.2 tokenize some
modern code differently, `total_tokens` differs slightly on old PHP, and with
PHTest's legacy builds 4.1/4.2 are below the floor, 4.3.0's tokenizer crashes
on some modern files (skipped and resumed), and 4.3/5.0 add `@dyn_call` on
nowdoc files.

The benchmark zeroes mtime/ctime (the corpora were copied at different
times), so the ctime-gap, mtime and owner signals and the `uploads/` rule are
**not** measured by it.

**Corpora:** `test/run setup` fetches each corpus at its pinned commit with
only the files the scanner reads checked out (`sparsePatterns()`): under its
`subdir`, minus its `exclude` folders. A corpus's `exclude` list is part of its
feature-cache key. Files inside a shell collection that aren't shells go in
`test/corpora/not-shells.txt` by MD5; whole trees filed under the wrong label
go in `exclude`. A file is a non-shell only when, by reading it, it positively
is a library, config, `phpinfo()` page, stub or UI asset: **never** because a
scan found "nothing". The collections are full of obfuscated shells whose
capability no scanner sees, and those are the cases the detector exists for.
When unsure, keep it labelled a shell.

## Decisions already made, so don't redo them

Each was measured when it was made (see git history). Re-measure with
`test/run bench` or `test/run train` before revisiting one.

- **Missing a shell is worse than a false positive** (owner's call): the
  thresholds are tuned for recall. A false-positive pass that missed shells
  was built, measured and not shipped; revisit only if the owner reverses
  the call.
- Entropy is whole-file bytes against `HIGH_ENTROPY`; entropy of the longest
  string literal was worse. Entropy Z is one-sided (high side only).
- Z-scores are median/MAD with a mean-absolute-deviation fallback when MAD is
  0; the ctime−mtime gap has a one-day scale floor.
- `zSize`, `zSusp` and the residual are shown but **not** anomaly triggers:
  each caught no shell the others missed and added false positives.
  `@string_heavy` was removed for the same reason.
- `preg_replace`, `call_user_func(_array)`, `register_shutdown/tick_function`
  are routine weight: everywhere in benign code; the `/e` form is `@preg_e`.
- User input + `@dyn_call` is **not** code execution (WordPress calls
  `$callback(...)` the same way); only `$_GET[...](...)` (`@input_call`) is.
  Real taint tracking would be the next step.
- `assert` is critical only through `@assert_exec` (a string or request
  argument): plain test assertions are the overwhelming benign use.
- An AST parser was rejected: it needs PHP 7+ or full sources in the browser,
  fails on malformed malware and would recover few misses.
- Short open tags are rewritten to `<?php ` and PHP 8 tokens mapped back to
  PHP 7's before tokenizing, so detection doesn't depend on the host.
- ASP/JSP/Perl shells saved as `.php` hold no PHP; `@foreign_code` catches them.
- **ML is part of the threat score** (`mlPoints()`), not a separate flag:
  points start at `ML_FLOOR`, reach `ANOMALY_SCORE` at `ML_THRESHOLD` and
  `CRITICAL_SCORE` at `ML_CRITICAL`, and keep climbing, because the rule score
  grows with file size and a confident model should outrank a big CMS file.
  `ruleScore` keeps the rules-only part. `test/run train` prints the floor
  sweep.
- **Per-unit ML scoring** (`mlFeatureUnits()`, `mlScoreUnits()`): an injected
  shell is diluted by its host file, so each top-level function and class,
  plus a head and a tail window, is scored on its own and the max taken. The
  gate (`ML_UNIT_FLOOR`, a unit counts only if it clears the bar alone) is the
  whole trick: ungated, odd-looking benign functions double the false
  positives. Each unit uses its own entropy. Rejected: retraining on per-unit
  samples (worse everywhere), shredding the whole body into windows (benign
  middle code scores like a shell), requiring a unit to carry its own critical
  token (loses the shells the rules can't see).
- `--augment` (training on injected copies) is a rebalance, not a win: it
  trades standalone shells for injected ones. Off by default.
- A hashed feature for identifier-like strings was reverted: its gain didn't
  earn the `ML_FEATURE_VERSION` bump (older installs then refuse the model).
- Trainer L2 is tuned for recall; stronger regularisation lowers false
  positives on some families but loses specific shells.
- Training scores each corpus alone, so population-dependent signals (the
  entropy Z, the suspicious-folder bonus) look useless in training. Measure
  them against a benign site's distribution before dropping them.
- **Vendor checksums** (`checksumVerified()`): mark, don't hide. A verified
  file is still listed with its tokens and a badge naming the release, since a
  release can be backdoored. Its score saturates below `VERIFIED_MAX` inside
  `scoreRows()` so every consumer follows without special cases. MD5 because
  PHP 4.3 has no `hash()`. Matching is path-bound (WordPress by install path,
  `checksums.txt` by path suffix). `checksums.txt` lists only release files
  near the anomaly bar, so it stays small enough to download per scan; never
  an MD5 that is also a shell or blacklisted. Only WordPress publishes
  per-file checksums; sources are data (`$checksumSources`). Shipping the
  trainer to learn on the live site was rejected: a site can't label its own
  files, so a shell already there would be learned as normal.
- **WordPress `xmlrpc.php` is blacklisted on purpose** (owner's call): it is
  the usual gateway for brute force and exploits, and deleting it is harmless
  for most sites. Don't remove those hashes, and expect the file to be flagged
  rather than verified.
- **Scan progress:** each batch is listed as it arrives, scored on its own;
  the statistics need the whole scan, so the final rescore flags outliers and
  redraws the table. Periodic full rescores during a scan blocked the page.

Add new decisions here, with the reason, not the numbers.

## Known limits

- **Charts draw every file.** On a site of hundreds of thousands of files the
  dots cost time and memory; sample or cap them if that becomes a problem.

## Style

Match the surrounding code: 4-space PHP indent, docblocks on functions,
comments that explain *why*. Keep diffs minimal and don't add abstractions,
files or dependencies that the task doesn't need.
