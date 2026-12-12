<?php

define('_IN_JOHNCMS', 1);

$headmod = 'web';
require_once '../incfiles/core.php';
require_once 'functions.php';

$url = web_input('u');
if ($url !== '' && !preg_match('~^[a-z][a-z0-9+.-]*://~i', $url))
    $url = 'http://' . $url;
$error = web_access_error();
if (!$error && $url === '')
    $error = '请输入网址';
$article = false;
if (!$error) {
    $article = web_article($url);
    if (isset ($article['error']))
        $error = $article['error'];
}

$textl = $error ? '网页浏览' : web_esc($article['title']);
require_once '../incfiles/head.php';

echo '<div class="phdr"><a href="index.php"><b>网页搜索</b></a> | 网页浏览</div>';
echo web_url_form($url);
if ($error) {
    echo display_error($error, isset ($article['link']) ? '<a href="' . web_esc($article['link']) . '">直接打开这个链接</a>' : '');
}
elseif ($article['kind'] === 'image') {
    echo '<div class="menu"><a href="' . web_image_link($article['url']) . '"><img src="' . web_image_link($article['url']) . '" alt="图片"/></a></div>';
}
else {
    $total = count($article['pages']);
    $page = min($page, $total);
    echo '<div class="phdr"><b>' . web_esc($article['title']) . '</b></div>';
    echo '<div class="menu">' . ($article['pages'][$page - 1] !== '' ? $article['pages'][$page - 1] : '这个页面没有可以显示的内容') . '</div>';
    if ($total > 1)
        echo '<div class="phdr">' . web_page_nav($url, $page, $total) . '</div>';
    echo '<div class="menu"><a href="' . web_esc($article['url']) . '">访问原网页</a></div>';
}

require_once '../incfiles/end.php';
