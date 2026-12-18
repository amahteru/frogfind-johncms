<?php

define('_IN_JOHNCMS', 1);

require_once '../incfiles/core.php';
require_once 'functions.php';

while (ob_get_level())
    ob_end_clean();
foreach (array ('Pragma', 'Expires') as $name)
    header_remove($name);

$image = web_image(web_input('u'));

if (isset ($image['error'])) {
    header('HTTP/1.1 404 Not Found');
    header('Content-Type: text/plain; charset=utf-8');
    echo $image['error'];
    exit;
}

header('Content-Type: image/jpeg');
header('Cache-Control: private, max-age=86400');
header('Content-Length: ' . strlen($image['data']));
echo $image['data'];
