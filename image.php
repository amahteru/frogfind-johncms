<?php

define('_IN_JOHNCMS', 1);

require_once '../incfiles/core.php';
require_once 'functions.php';

while (ob_get_level())
    ob_end_clean();
foreach (array ('Content-Encoding', 'Vary', 'Pragma', 'Expires') as $name)
    header_remove($name);

$url = web_input('u');
$error = web_access_error();
if (!$error && !preg_match('~^https?://~i', $url))
    $error = '图片地址无效';
$image = false;
if (!$error) {
    $image = web_image($url);
    if (isset ($image['error']))
        $error = $image['error'];
}

if ($error) {
    header('HTTP/1.1 404 Not Found');
    header('Content-Type: text/plain; charset=utf-8');
    echo strip_tags($error);
    exit;
}

header('Content-Type: image/jpeg');
header('Cache-Control: private, max-age=86400');
if (isset ($image['file'])) {
    header('Content-Length: ' . filesize($image['file']));
    readfile($image['file']);
}
else {
    header('Content-Length: ' . strlen($image['data']));
    echo $image['data'];
}
