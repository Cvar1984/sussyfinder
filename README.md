# SussyFinder

[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](https://makeapullrequest.com)

A single PHP file that scans a web host for webshells and other malicious PHP. It combines token and structure rules, a small ML model, robust statistics (entropy, median/MAD Z-scores) and MD5 lists, and runs on anything from PHP 4.3 to the latest PHP, including cheap shared hosting.

> **⚠️ Use with caution:** files on the blacklist are deleted when found. Review flagged files before acting on them.

## Features

* **Big sites, small hosts:** the file list arrives a page at a time within the host's time limit, analysis starts on the first page, and several batches run at once. A busy host gets fewer requests and a retry later; a request that gets no answer is retried smaller, down to the one file that kills the server, which is skipped and named.
* **Rules:** weighted PHP tokens (execution, obfuscation, upload, user input) and structural signals for what names alone can't show: calls through variables or request values, function names hidden in strings, `preg_replace` with `/e`, backticks, payloads after `__halt_compiler()`, foreign server code in PHP-named files.
* **ML model:** a tiny logistic regression over hashed token features, run in the browser, scored on the whole file and on each function or class so a shell injected into a big file still shows. It can only add to a file's score.
* **Statistics:** files that stand out from the rest of the site by entropy, modification time, ctime–mtime gap or owner.
* **MD5 lists:** a whitelist skips known-good files, a blacklist deletes known-bad ones.
* **Vendor checksums:** a file byte-identical to an official release file is marked **VERIFIED** and held below the anomaly bar.
* **Interface:** sorting, filters, infinite scroll, linked charts (Threat Matrix, timeline, top scores, entropy), one-click copy, VirusTotal links and a search language (below).
* **Self-contained:** one file, no dependencies, no login (every request carries a CSRF header).

## Usage

Needs PHP 4.3 or later with the tokenizer and a web server (PHP's built-in one will do). MHR lookups and the WordPress checksums need PHP 5.2+ and outbound HTTPS; without network access, point the list settings at local copies.

1. Put `main.php` (any name) in a web-accessible directory and open it in a browser.
2. Enter the directory to scan and click **Scan**. Every file whose name matches `$pattern` is analysed: PHP-like and SSI extensions, names with a PHP inner extension (`x.php.jpg`), `.htaccess`, `.user.ini` and `php.ini`.
3. Review the table. Flagged files are marked; badges say why.
4. **MHR SCAN** looks the hashes up in Team Cymru's Malware Hash Registry and deletes files it flags, after the server confirms each file's current hash.

### Search

Press <kbd>/</kbd> to jump to the search box, <kbd>Esc</kbd> to clear it; the **?** button lists the syntax with clickable examples. Plain words must all match, in the path or a matched token.

| Query | Finds |
|---|---|
| `eval base64`, `eval OR assert`, `eval -vendor`, `(eval OR assert) -vendor` | both, either, `eval` without `vendor`, groups |
| `"two words"`, `/regex/` | exact text, a regular expression |
| `path:` `name:` `dir:` `token:` `ext:` `md5:` `owner:` `dup:` | one property |
| `score:>=15` `rules:>8` `ml:>80` `size:>100k` `entropy:>5.5` `tokens:<20` `hits:3..10` | numbers, with `>` `>=` `<` `<=` or a range `a..b` (`ml` in %) |
| `date:7d`, `date:2025-06`, `date:>=2025-01-01`, `date:2025-06-15T14..2025-06-15T16` | recent changes, a period, before or after it, a range |
| `near:"/path/shell.php"`, `near:is:blacklisted~6h` | files in the same folder as the target(s), or changed close to them in mtime or ctime (`~30m`, `~6h`, `~2d`) |
| `is:critical -is:verified` | flags: `anomaly` `critical` `blacklisted` `verified` `duplicate` `htaccess` `unreadable` `gone` `mhr` `ml` `mlonly` `rare` `entropy` |

`near:is:blacklisted -is:blacklisted -is:verified` lists what else an intruder dropped or touched. It works in the scan that found the blacklisted files, since they are deleted then. A time shared by a large part of the site (a deploy, an update, a restore) says nothing about the target and is left out, and the box's tooltip says so. A term that doesn't parse outlines the box in red, with the reason in its tooltip.

## How a file is scored

### Threat score

Each distinct matched needle adds its weight. Needles are grouped in tiers in `$tokenTiers` (critical execution, obfuscation, obfuscation helpers and I/O, user input, routine), and structural signals sit among them with an `@` prefix, which no real PHP token can match:

| Signal | Meaning |
|---|---|
| `@input_call` | calls a request value: `$_GET['a']($_GET['b'])` |
| `@assert_exec` | `assert()` of a string or request value (a plain `assert($x === 3)` is routine) |
| `@callback_exec` | an execution function passed by name as a callback: `array_map('assert', …)` |
| `@input_include`, `@wrapper_include` | `include` of a request value, or of a `php://` / `data:` stream |
| `@preg_e`, `` ` ``, `@com_exec` | `preg_replace` with `/e`, backticks, `new COM('WScript.Shell')` |
| `@foreign_code` | ASP, JSP or Perl CGI in a PHP-named file |
| `@concat_name` | a function name hidden in a string (`'ba'.'se64_decode'`); the name is matched too |
| `@halt_payload`, `@long_line`, `@dyn_call` | data after `__halt_compiler()`, a giant line, a call through a variable |

A function name counts only as a global call: the same name as a class, namespace segment or method (`$db->exec()`) is not a match.

`$tokenRoles` decides how needles combine (`calculateThreatScore()`):

* A critical token together with obfuscation, upload handling or user input multiplies the score.
* Without any critical token, obfuscation and upload needles are dampened: compression, mail and upload code use them legitimately.
* Bonuses: real code in an `uploads` folder; a suspicious folder (`upload`, `cache`, `tmp`, `images`, `media`) when the file is already suspicious; high entropy; two or more server-reconnaissance calls (`php_uname`, `get_current_user`, `disk_free_space`, …).

### ML points

The model's score $P$ adds points after the multipliers, so they are never multiplied. They rise linearly from nothing at `ML_FLOOR`, reach the anomaly bar (`ANOMALY_SCORE`) at `ML_THRESHOLD` and the critical bar (`CRITICAL_SCORE`) at `ML_CRITICAL`, and keep climbing above it:

$$
\text{points}(P) = \begin{cases}
0 & P \le P_{\text{floor}} \\
A \cdot \dfrac{P - P_{\text{floor}}}{P_{\text{bar}} - P_{\text{floor}}} & P_{\text{floor}} < P < P_{\text{bar}} \\
A + (C - A) \cdot \dfrac{P - P_{\text{bar}}}{P_{\text{crit}} - P_{\text{bar}}} & P \ge P_{\text{bar}}
\end{cases}
$$

with $A$ = `ANOMALY_SCORE`, $C$ = `CRITICAL_SCORE` and $P_{\text{floor}}$, $P_{\text{bar}}$, $P_{\text{crit}}$ = `ML_FLOOR`, `ML_THRESHOLD`, `ML_CRITICAL`. So a file the model is sure of is flagged on the ML alone, and a moderate score can lift a file with some rule evidence over the bar. The rule score grows with file size, one weight per needle, so a confident model is allowed to outrank a large legitimate file. Each row shows the split (`rules 3.2 + ML 4.0`). The thresholds are set for recall: a missed shell costs more than a false positive.

### Statistics

Entropy is computed over each file's bytes:

$$
H = -\sum_i p_i \log_2 p_i
$$

Plain PHP sits well below `HIGH_ENTROPY`; packed or encoded payloads sit above it.

Outliers are measured with robust Z-scores, because a mean and standard deviation get pulled toward the very outliers being hunted:

$$
Z = \frac{x - \tilde{x}}{s}, \qquad s = 1.4826 \cdot \mathrm{median}(|x_i - \tilde{x}|)
$$

with the mean absolute deviation ($s = 1.2533 \cdot \overline{|x_i - \tilde{x}|}$) when more than half the values tie. Z-scores are computed for size, modification time, tokens, suspicious-token count, entropy and the ctime − mtime gap. The gap matters because an attacker can backdate mtime with `touch` but not ctime; gaps under a day are ignored. A file whose owner owns only a small share of the site (the web server user among FTP-deployed files) is marked **RARE**.

### Anomalies

$$
\text{anomaly} = \text{score} \ge A \;\lor\; Z_{\text{entropy}} > T \;\lor\; |Z_{\text{mtime}}| > T \;\lor\; |Z_{\text{gap}}| > T \;\lor\; \text{rare owner}
$$

$T$ is the **Z-threshold** control (default `Z_THRESHOLD`). Blacklisted, MHR-flagged and unreadable files are always anomalies. Size, suspicious-token Z and the residual (matched tokens beyond what a file's length predicts) are shown and sortable but never flag a file on their own: none caught a shell the other signals missed. `.htaccess` files and duplicates get badges, not flags.

### Verified files

A file byte-identical to an official release file is vendor code, so what its content scored can't make it a threat: its score saturates below `VERIFIED_MAX` (half the anomaly bar) and its statistics don't count. The blacklist and MHR still lift it to 100. See [Vendor checksums](#vendor-checksums).

## ML model

`ml-model.json` holds a logistic regression with `ML_BUCKETS` int8 weights. On the server, `mlFeatures()` turns a file's tokens into short feature strings (token-type bigrams, called function and variable names, the shape of string literals, bucketed line length, token count and entropy), hashes them into buckets and sends the set as a hex bitmap. The browser adds up the weights:

$$
P = \sigma\left(b + s \sum_{i \in \text{set bits}} w_i\right)
$$

$P$ ranks files; it is not a calibrated probability, and a low score doesn't mean a file is safe. `.htaccess` files aren't scored.

**Per-unit scoring.** A backdoor is usually injected into a legitimate file, and the surrounding code dilutes the whole-file features. So each top-level function and class, and a head and a tail window where pasted code lands, are scored on their own. A unit counts only when it clears `ML_UNIT_FLOOR` ($\tau$) by itself:

$$
P = \max\left(P_{\text{file}},\ \max\lbrace P_u : P_u \ge \tau \rbrace\right)
$$

The whole-file score is always a term, so this never lowers a score. Small files send no units.

**Where it comes from.** Like the hash lists, the model is downloaded from this repository over verified TLS, so retraining updates every install. The file must match a strict format and carry the installed `ML_FEATURE_VERSION`, or it is refused with a warning and ML is off for that scan. Set `_ML_MODEL_URL_` to pin a copy or work offline, or `_ML_` to `false` to turn the model off (which also skips feature extraction on the server).

**Limits.** The weights are public, so a determined attacker can write a shell that scores low: the model is a second opinion beside the rules. Every training shell comes from public collections. Legitimate code written in an unusual style (WordPress is one) scores higher than most; verified release files are covered by checksums, but plugins and themes in that style are not.

## Configuration

Every setting is a constant at the top of `main.php`, defined with `settingDefault()`, where its default and a comment live. Change it there, or leave `main.php` untouched and define the constant first, e.g. from a file named in php.ini's `auto_prepend_file`:

```php
<?php
define('_BLACKLIST_', false);                    // never delete anything
define('_ML_MODEL_URL_', '/srv/ml-model.json');  // offline copy of the model
```

| Setting | Meaning |
|---|---|
| `_WHITELIST_`, `_BLACKLIST_`, `_MHR_`, `_CHECKSUMS_`, `_ML_` | turn a feature on or off |
| `_WHITELIST_URL_`, `_BLACKLIST_URL_`, `_CHECKSUMS_URL_`, `_ML_MODEL_URL_` | where lists, checksums and the model come from (a URL or a local file) |
| `_WP_CORE_CHECKSUMS_URL_`, `_WP_PLUGIN_CHECKSUMS_URL_` | WordPress checksum API templates (`{version}`, `{locale}`, `{slug}`) |
| `_MHR_URL_`, `_MHR_USER_`, `_MHR_PASS_` | MHR endpoint and the account used when the page sends none |
| `TIME_LIMIT`, `HTTP_CONNECT_TIMEOUT`, `HTTP_TIMEOUT` | time limits for a request and for downloads |
| `LIST_PAGE_FILES` | files per listing request (a page also ends within the host's time limit); `0` lists everything at once |
| `MAX_PARALLEL` | batches analysed at once, at most; `1` is one at a time |
| `TABLE_PAGE_ROWS` | rows drawn at a time; `0` draws all |
| `ANOMALIES_ONLY_ABOVE` | a scan of more files opens on "Only Anomalies"; `0` never |
| `CACHE_DIR` | where downloads are kept until deleted; `''` disables the cache |
| `MHR_BATCH`, `LONG_LINE_BYTES`, `HALT_PAYLOAD_BYTES` | MHR batch size and two signal thresholds |

Which files are scanned (`$pattern`), the needles and their weights (`$tokenTiers`) and how they combine (`$tokenRoles`) are defined next to the settings; the page reads them from the server. `main.php` copes with the host by itself: disabled functions are skipped or replaced, downloads use cURL or PHP's streams, and PHP 8's tokens and the host's `short_open_tag` are normalised so every PHP version extracts the same features.

## Hash lists and downloads

* **Whitelist:** MD5s of known-good files, skipped entirely. Harvested from common frameworks; trust or edit it as you see fit.
* **Blacklist:** MD5s of known malware, deleted when found. Contributions should come with the source file.

Both are fetched from this repository's `main` branch, like `checksums.txt` and the model. Downloads use verified TLS (the blacklist deletes files); a host without a CA bundle scans without them and says so. They are kept in a private cache folder (`sussyfinder-…` in the system temp folder, or `CACHE_DIR`) until **Refresh lists** clears it. On shared hosting the temp folder is shared, so the cache is only used when it belongs to the PHP user and nobody else can write to it: a planted blacklist would delete files. To avoid the network entirely, point the URL settings at local copies.

## Vendor checksums

Most false positives are vendor code that legitimately uses `eval`, `exec` or `base64_decode`. Content can't tell it from a shell; a checksum can. Sources, in order:

* **WordPress core:** each install is found by its `wp-includes/version.php`, whose version and locale pick the checksums from `api.wordpress.org`.
* **wordpress.org plugins:** a plugin's `Version:` header picks its checksums from `downloads.wordpress.org`. Premium plugins and themes have none.
* **`checksums.txt`:** release files of the projects in the test corpora that the scanner comes near flagging (anything else isn't flagged anyway), rebuilt by `test/run checksums --write`. A file's path must end the way it does in the release, so a release installed anywhere matches.

A shell can't hide this way: injecting code changes the MD5, a dropped file isn't in any release, and matching an existing MD5 needs a second preimage. (MD5, because PHP 4.3 has no `hash()`; MD5's known weakness is collisions, which need both files made by the attacker.) Not covered: modified files, custom code, and releases no list has hashed. Trusted, and worth knowing: an official release that was itself backdoored, which the badge names so it can be checked. The WordPress sources are rows of `$checksumSources`; a platform publishing per-file MD5s in the same shape needs only another row.

## Testing

Everything runs through `test/run`; [`test/README.md`](test/README.md) lists the commands and maps the tree.

```bash
test/run setup        # fetch the benchmark samples (once); --all for every sample
test/run all          # unit + bench + ui: run before a commit
test/run train        # cross-validated rates of the model; --write retrains ml-model.json
```

The samples are git submodules under `test/corpora/`: webshell collections in `positive/`, legitimate frameworks and CMSs across many releases in `noise/`. They are real, working shells: they are only read, never executed, but keep the checkout out of any web root.

`test/run bench` and `test/run train` print the current detection and false-positive rates. Quote those, not numbers from an older commit. `train` holds out whole project families and clusters of near-identical shells, so every rate is measured on code its model never saw, and it also tests each shell injected into a legitimate file.

Before training, exact duplicates, `.htaccess` files and shell-collection files with no server code are dropped, as are files listed in [`test/corpora/not-shells.txt`](test/corpora/not-shells.txt) (libraries, configs and other non-shells that ship in shell collections). In `.gitmodules`, a sample can carry `family` (held out together), `subdir`, `exclude` (folders that aren't samples of its label, never checked out), `release = false` (not listed in `checksums.txt`) and `benchmark = true`.

## Screenshots

![Charts](demo1.png)
![Results table](demo2.png)

## Security & disclaimer

This tool is for administrators and security researchers. It deletes files and can produce false positives: audit flagged files before acting. The author is not responsible for data loss or damage caused by its use.

Built-in protections: a CSRF header on every request, MHR confirmation on the server before an MHR deletion, verified TLS for downloads, an owner check on the download cache, and file names treated as untrusted in the page.

## Contributing

Pull requests are welcome; for major changes, open an issue first. See [CONTRIBUTING.md](CONTRIBUTING.md) and [RULES.md](RULES.md).

## License

[GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.en.html)
