<?php
// Injection job for `test/run bench`, `matrix` and `train`: the harder test.
// Real backdoors are usually injected into legitimate files, not dropped as
// files of their own, and the surrounding legitimate code dilutes what a
// detector sees. For each "shell<TAB>host<TAB>id" line of $SUSSY_PAIRS this
// builds the shell injected into the host (prepended, appended or pasted into
// its code, as attackers do) in memory, runs main.php's real analysis on it,
// and appends one JSON row
// (path = id) to $SUSSY_STATE/rows. Nothing is written to disk or executed.
// Set by the prelude (test/lib/php.js phpJob): $SUSSY_MAIN, $SUSSY_STATE,
// $SUSSY_PAIRS, $SUSSY_SKIP. Resumable like extract.php: finished ids go to
// $SUSSY_STATE/done, the current one to $SUSSY_STATE/progress.
//
// Must stay PHP 4.3-safe: `test/run matrix` runs it on every PHP version.
define('SUSSY_LIB', true);
include $SUSSY_MAIN;

/**
 * Whether PHP code is still open at the end of $code (so whatever follows it
 * would be read as PHP).
 */
function endsInPhp($code)
{
    $tokens = @token_get_all($code);
    $last = end($tokens);
    return !(is_array($last) && ($last[0] == T_INLINE_HTML || $last[0] == T_CLOSE_TAG));
}

/**
 * The code of a shell that is one PHP block, without its tags: what gets
 * pasted under a host's opening tag. False when the shell has HTML or more
 * than one block.
 */
function shellCode($shell)
{
    $tokens = @token_get_all($shell);
    $end = count($tokens);
    while ($end > 1 && is_array($tokens[$end - 1]) && $tokens[$end - 1][0] == T_INLINE_HTML && trim($tokens[$end - 1][1]) === '') {
        $end--;
    }
    if ($end > 1 && is_array($tokens[$end - 1]) && $tokens[$end - 1][0] == T_CLOSE_TAG) {
        $end--;
    }
    if ($end < 2 || !is_array($tokens[0]) || $tokens[0][0] != T_OPEN_TAG) {
        return false;
    }
    $tags = array(T_OPEN_TAG => 1, T_CLOSE_TAG => 1, T_INLINE_HTML => 1);
    $code = '';
    for ($i = 1; $i < $end; $i++) {
        if (is_array($tokens[$i]) && isset($tags[$tokens[$i][0]])) {
            return false;
        }
        $code .= is_array($tokens[$i]) ? $tokens[$i][1] : $tokens[$i];
    }
    return $code;
}

/**
 * $code (PHP without tags) closed for what follows: a ";" when its last
 * statement relied on the shell's "?>", then a line break.
 */
function closeCode($code)
{
    $tokens = @token_get_all('<?php ' . $code);
    $skip = insignificantTokenIds();
    for ($i = count($tokens) - 1; $i > 0; $i--) {
        if (!is_array($tokens[$i]) || !isset($skip[$tokens[$i][0]])) {
            return $code . (($tokens[$i] === ';' || $tokens[$i] === '}') ? "\n" : "\n;\n");
        }
    }
    return $code . "\n";
}

/**
 * $shell injected into $host. "prepend" puts it above the host's code, the
 * usual injected-index.php pattern, and "append" after it; either way each
 * part keeps its own PHP tags, so both still parse as they did alone. "top"
 * pastes the shell's code right under the host's first opening tag and
 * "bottom" after the host's last code, where no tag sets it apart; a shell
 * that isn't one block of PHP, or a host that ends in HTML, gets "prepend"
 * or "append" instead.
 */
function injectShell($shell, $host, $where)
{
    $code = ($where == 'top' || $where == 'bottom') ? shellCode($shell) : false;
    if ($where == 'top') {
        $offset = 0;
        foreach ($code === false ? array() : @token_get_all($host) as $token) {
            $offset += strlen(is_array($token) ? $token[1] : $token);
            if (is_array($token) && $token[0] == T_OPEN_TAG) {
                return substr($host, 0, $offset) . closeCode($code) . substr($host, $offset);
            }
        }
        $where = 'prepend';
    }
    if ($where == 'bottom') {
        if ($code !== false && endsInPhp($host)) {
            return $host . "\n" . closeCode($code);
        }
        $where = 'append';
    }
    if ($where == 'prepend') {
        return (endsInPhp($shell) ? $shell . "\n?>" : $shell) . $host;
    }
    return (endsInPhp($host) ? $host . "\n?>" : $host) . "\n" . $shell;
}

if (!is_dir($SUSSY_STATE)) {
    mkdir($SUSSY_STATE, 0777);
}
$skip = array();
foreach (array($SUSSY_SKIP, $SUSSY_STATE . '/done') as $list) {
    if (file_exists($list)) {
        foreach (explode("\0", file_get_contents($list)) as $id) {
            $skip[$id] = 1;
        }
    }
}
$rows = fopen($SUSSY_STATE . '/rows', 'a');
$done = fopen($SUSSY_STATE . '/done', 'a');
foreach (explode("\n", file_get_contents($SUSSY_PAIRS)) as $line) {
    $pair = explode("\t", $line);
    if (count($pair) < 3 || isset($skip[$pair[2]])) {
        continue;
    }
    list($shellPath, $hostPath, $id) = $pair;
    $fh = fopen($SUSSY_STATE . '/progress', 'w');
    fwrite($fh, $id);
    fclose($fh);
    $shell = file_get_contents($shellPath);
    $host = file_get_contents($hostPath);
    if (is_string($shell) && is_string($host)) {
        // Where by the id, so a rerun builds the same files
        $modes = array('prepend', 'append', 'top', 'bottom');
        $content = injectShell($shell, $host, $modes[(crc32($id) & 0x7fffffff) % 4]);
        $fields = analyzeContent($content, $tokenNeedles, true);
        $fields['size'] = strlen($content);
        $fields['md5'] = md5($content);
        $fields['mtime'] = 0;
        $fields['ctime'] = 0;
        $fields['owner'] = 0;
        $fields['is_unreadable'] = false;
        fwrite($rows, jsonEncode(featureRow($id, $fields)) . "\n");
    }
    fwrite($done, $id . "\0");
    fflush($rows);
    fflush($done);
}
echo jsonEncode(array('php' => PHP_VERSION));
