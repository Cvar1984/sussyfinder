<?php
// Feature dictionary job for `test/run viz`: tokenizes (never runs) every
// file in $SUSSY_LIST with main.php's own feature code and counts, per
// feature string, the files of each label it occurs in. Set by the prelude
// (test/lib/php.js phpJob): $SUSSY_MAIN, $SUSSY_LIST (one "label<TAB>path"
// line per file, label "shell" or "benign"), $SUSSY_OUT. Writes one
// "bucket<TAB>shells<TAB>benign<TAB>feature" line per feature string to
// $SUSSY_OUT, the bucket as mlFeatures() hashes it.
define('SUSSY_LIB', true);
include $SUSSY_MAIN;

$counts = array();
$list = fopen($SUSSY_LIST, 'r');
while (($line = fgets($list, 65536)) !== false) {
    $line = rtrim($line, "\r\n");
    $tab = strpos($line, "\t");
    if ($tab === false) {
        continue;
    }
    $column = substr($line, 0, $tab) == 'shell' ? 0 : 1;
    $content = @file_get_contents(substr($line, $tab + 1));
    if ($content === false) {
        continue;
    }
    $code = codeTokens(getFileTokens($content));
    foreach (mlFeatureSet($code['sig'], maxLineLength($content), shannonEntropy($content)) as $feature => $one) {
        if (!isset($counts[$feature])) {
            $counts[$feature] = array(0, 0);
        }
        $counts[$feature][$column]++;
    }
}
fclose($list);

$mask = ML_BUCKETS - 1;
$out = fopen($SUSSY_OUT, 'w');
foreach ($counts as $feature => $c) {
    fwrite($out, (crc32($feature) & $mask) . "\t" . $c[0] . "\t" . $c[1] . "\t" . $feature . "\n");
}
fclose($out);
echo '{"features":' . count($counts) . '}';
