<?php

define('_IN_JOHNCMS', 1);

$headmod = 'web';
require_once '../incfiles/core.php';
require_once 'functions.php';

$url = web_input('u');
$q = mb_substr(web_input('q'), 0, 200);
$n = (int) web_input('n');
if ($url !== '' && !preg_match('~^[a-z][a-z0-9+.-]*://~i', $url))
    $url = 'http://' . $url;
$error = $url === '' ? '请输入网址' : false;
$article = false;
if (!$error) {
    $article = web_article($url);
    if (isset ($article['error']))
        $error = $article['error'];
}

$textl = $error ? '网页浏览' : web_esc($article['title']);
require_once '../incfiles/head.php';

echo '<div class="phdr"><a href="index.php"><b>网页搜索</b></a>' . ($q !== '' ? ' | <a href="index.php?q=' . rawurlencode($q) . '&amp;start=' . $n . '">返回结果</a>' : '') . ' | 网页浏览</div>';
echo web_url_form($url);
if ($error) {
    echo display_error($error, isset ($article['link']) ? '<a href="' . web_esc($article['link']) . '">直接打开这个链接</a>' : '');
}
else {
    $total = count($article['pages']);
    $start = min($start, $total - 1);
    echo '<div class="phdr"><b>' . web_esc($article['title']) . '</b></div>';
    echo '<div class="menu">' . ($article['pages'][$start] !== '' ? $article['pages'][$start] : '这个页面没有可以显示的内容') . '</div>';
    if ($total > 1)
        echo '<p>' . pagenav(web_read_link($url, $q, $n) . '&amp;', $start, $total, 1) . '</p>';
    echo '<div class="menu"><a href="' . web_esc($article['url']) . '">访问原网页</a></div>';
}

require_once '../incfiles/end.php';
