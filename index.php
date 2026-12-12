<?php

define('_IN_JOHNCMS', 1);

$headmod = 'web';
require_once '../incfiles/core.php';
require_once 'functions.php';

$q = mb_substr(web_input('q'), 0, 200);
$next = web_input('n');
$error = web_access_error();
$search = false;
if (!$error && $q !== '') {
    $search = web_search($q, $next);
    if (isset ($search['error']))
        $error = $search['error'];
}

$textl = $q !== '' ? web_esc($q) . ' - 网页搜索' : '网页搜索';
require_once '../incfiles/head.php';

echo '<div class="phdr"><b>网页搜索</b></div>';
echo web_search_form($q);
if ($error) {
    echo display_error($error);
}
elseif ($search) {
    if (!$search['results'])
        echo '<div class="menu">没有找到相关结果</div>';
    foreach ($search['results'] as $item) {
        echo '<div class="menu"><a href="' . web_read_link($item['url']) . '">' . web_esc($item['title'] !== '' ? $item['title'] : $item['url']) . '</a><br/>' .
            '<span class="gray">' . web_esc(web_short_url($item['url'])) . '</span>' .
            ($item['snippet'] !== '' ? '<br/>' . web_esc($item['snippet']) : '') . '</div>';
    }
    if ($search['next'] !== '')
        echo '<div class="phdr"><a href="index.php?q=' . rawurlencode($q) . '&amp;n=' . rawurlencode($search['next']) . '">下一页</a></div>';
}
else {
    echo '<div class="phdr"><b>直接打开网址</b></div>';
    echo web_url_form();
    echo '<div class="menu">网页会被转换成简单的文字页面，图片可以单独点开查看。</div>';
}
echo '<div class="menu"><span class="gray">搜索结果来自 ' . web_engine_name() . '</span></div>';

require_once '../incfiles/end.php';
