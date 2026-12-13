<?php

defined('_IN_JOHNCMS') or die('禁止直接访问');

require_once __DIR__ . '/vendor/autoload.php';

use fivefilters\Readability\Configuration;
use fivefilters\Readability\Readability;

$web = array_merge(require __DIR__ . '/config.example.php', is_file(__DIR__ . '/config.php') ? require __DIR__ . '/config.php' : array ());

function web_esc($str) {
    return htmlspecialchars((string) $str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function web_read_link($url, $page = 1) {
    return 'read.php?u=' . rawurlencode($url) . ($page > 1 ? '&amp;page=' . $page : '');
}

function web_image_link($url) {
    return 'image.php?u=' . rawurlencode($url);
}

function web_input($name) {
    if (!isset ($_GET[$name]))
        return '';
    $str = to_utf8((string) $_GET[$name]);
    return $str === false ? '' : trim(mb_substr($str, 0, 2000));
}

function web_access_error() {
    global $web, $user_id;
    if ($web['login_only'] && !$user_id)
        return '网页浏览仅对<a href="../login.php">已登录</a>用户开放';
    return false;
}

function web_search_form($q = '') {
    return '<div class="gmenu"><form action="index.php" method="get"><div>' .
        '<input type="text" name="q" value="' . web_esc($q) . '"/> ' .
        '<input type="submit" value="搜索"/></div></form></div>';
}

function web_url_form($url = '') {
    return '<div class="gmenu"><form action="read.php" method="get"><div>' .
        '<input type="text" name="u" value="' . web_esc($url) . '"/> ' .
        '<input type="submit" value="打开"/></div></form></div>';
}

function web_short_url($url) {
    $text = rawurldecode($url);
    if (!mb_check_encoding($text, 'UTF-8'))
        $text = $url;
    return mb_strimwidth(preg_replace('~^https?://(?:www\.)?~i', '', $text), 0, 48, '…', 'UTF-8');
}

function web_cache_dir() {
    $dir = __DIR__ . '/cache';
    if (!is_dir($dir))
        @mkdir($dir, 0755);
    return $dir;
}

function web_cache_file($key, $ext = 'json') {
    return web_cache_dir() . '/' . md5($key) . '.' . $ext;
}

function web_cache_get($key) {
    global $web;
    $file = web_cache_file($key);
    if (!is_file($file) || filemtime($file) < time() - $web['cache_ttl'])
        return false;
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : false;
}

function web_cache_set($key, $data) {
    @file_put_contents(web_cache_file($key), json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
    web_cache_clean();
}

function web_cache_clean() {
    global $web;
    if (mt_rand(1, 100) !== 1)
        return;
    $expire = time() - max($web['cache_ttl'], 86400);
    $dir = web_cache_dir();
    foreach (array_merge(glob($dir . '/*.json') ?: array (), glob($dir . '/*.jpg') ?: array (), glob($dir . '/*.tmp') ?: array ()) as $file) {
        if (filemtime($file) < $expire)
            @unlink($file);
    }
}

function web_rate_ok() {
    global $web, $user_id, $ipl;
    if ($web['rate_limit'] <= 0)
        return true;
    $fp = @fopen(web_cache_file('rate' . ($user_id ? 'u' . $user_id : 'ip' . $ipl)), 'c+');
    if (!$fp)
        return true;
    flock($fp, LOCK_EX);
    $now = time();
    $list = json_decode((string) stream_get_contents($fp), true);
    $list = array_values(array_filter(is_array($list) ? $list : array (), function ($t) use ($now) {
        return is_int($t) && $t > $now - 60;
    }));
    $ok = count($list) < $web['rate_limit'];
    if ($ok)
        $list[] = $now;
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, json_encode($list));
    flock($fp, LOCK_UN);
    fclose($fp);
    return $ok;
}

function web_public_ip($ip) {
    if (stripos($ip, '::ffff:') === 0 && filter_var(substr($ip, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4))
        $ip = substr($ip, 7);
    $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE | (defined('FILTER_FLAG_GLOBAL_RANGE') ? FILTER_FLAG_GLOBAL_RANGE : 0);
    if (filter_var($ip, FILTER_VALIDATE_IP, $flags) === false)
        return false;
    return !preg_match('~^(?:0\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)~', $ip);
}

function web_resolve($host) {
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = array ($host);
    }
    else {
        $ips = gethostbynamel($host) ?: array ();
        if (!$ips) {
            foreach (@dns_get_record($host, DNS_AAAA) ?: array () as $rec) {
                if (isset ($rec['ipv6']))
                    $ips[] = $rec['ipv6'];
            }
        }
    }
    if (!$ips)
        return false;
    foreach ($ips as $ip) {
        if (!web_public_ip($ip))
            return false;
    }
    return $ips[0];
}

function web_absolute_url($url, $base) {
    $url = trim(preg_replace('~#.*$~s', '', trim($url)));
    if ($url === '')
        return '';
    if (preg_match('~^[a-z][a-z0-9+.-]*:~i', $url))
        return $url;
    $b = parse_url($base);
    if (!$b || !isset ($b['scheme'], $b['host']))
        return '';
    if (strncmp($url, '//', 2) === 0)
        return $b['scheme'] . ':' . $url;
    $root = $b['scheme'] . '://' . $b['host'] . (isset ($b['port']) ? ':' . $b['port'] : '');
    $base_path = $b['path'] ?? '/';
    if ($url[0] === '?')
        return $root . $base_path . $url;
    $suffix = '';
    if (($pos = strpos($url, '?')) !== false) {
        $suffix = substr($url, $pos);
        $url = substr($url, 0, $pos);
    }
    $path = $url[0] === '/' ? $url : preg_replace('~[^/]*$~', '', $base_path) . $url;
    $out = array ();
    foreach (explode('/', $path) as $seg) {
        if ($seg === '..') {
            if (count($out) > 1)
                array_pop($out);
        }
        elseif ($seg !== '.') {
            $out[] = $seg;
        }
    }
    return $root . '/' . ltrim(implode('/', $out), '/') . $suffix;
}

function web_fetch($url, $post = null, $max_bytes = 0, $trusted = false) {
    global $web;
    if (!function_exists('curl_init'))
        return array ('error' => '服务器没有开启 curl 扩展');
    $max_bytes = $max_bytes ?: $web['max_bytes'];
    for ($hop = 0; $hop <= 5; $hop++) {
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!$parts || !isset ($parts['host']) || ($scheme !== 'http' && $scheme !== 'https') || isset ($parts['user']) || isset ($parts['pass']))
            return array ('error' => '网址无效');
        $host = trim($parts['host'], '[]');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        $ch = curl_init($url);
        if (!$trusted) {
            if ($port !== 80 && $port !== 443)
                return array ('error' => '只能访问 80 和 443 端口');
            $ip = web_resolve($host);
            if (!$ip)
                return array ('error' => '无法访问这个地址');
            curl_setopt($ch, CURLOPT_RESOLVE, array ($host . ':' . $port . ':' . (strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip)));
        }
        $headers = array ();
        $body = '';
        $too_big = false;
        curl_setopt_array($ch, array (
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => min(5, $web['timeout']),
            CURLOPT_TIMEOUT => $web['timeout'],
            CURLOPT_USERAGENT => $web['user_agent'],
            CURLOPT_HTTPHEADER => array ('Accept-Language: zh-CN,zh;q=0.9,en;q=0.6'),
            CURLOPT_ENCODING => '',
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers) {
                if (strncasecmp($line, 'HTTP/', 5) === 0)
                    $headers = array ();
                elseif (($pos = strpos($line, ':')) !== false)
                    $headers[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$body, &$too_big, $max_bytes) {
                $body .= $data;
                if (strlen($body) > $max_bytes) {
                    $too_big = true;
                    return 0;
                }
                return strlen($data);
            }
        ));
        if ($post !== null) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        unset ($ch);
        if ($too_big)
            return array ('error' => '内容太大，无法显示');
        if ($ok === false)
            return array ('error' => '连接失败，请稍后再试');
        if ($status >= 300 && $status < 400 && isset ($headers['location'])) {
            $url = web_absolute_url($headers['location'], $url);
            $post = null;
            continue;
        }
        return array (
            'url' => $url,
            'status' => $status,
            'type' => strtolower(trim(explode(';', $headers['content-type'] ?? '')[0])),
            'charset' => $headers['content-type'] ?? '',
            'body' => $body
        );
    }
    return array ('error' => '跳转次数太多');
}

function web_to_utf8($str, $type = '') {
    if (strncmp($str, "\xEF\xBB\xBF", 3) === 0)
        return substr($str, 3);
    $charset = '';
    if (preg_match('~charset\s*=\s*["\']?([\w.:-]+)~i', $type, $m) || preg_match('~<meta[^>]+charset\s*=\s*["\']?([\w.:-]+)~i', substr($str, 0, 8192), $m))
        $charset = strtoupper($m[1]);
    if (in_array($charset, array ('GB2312', 'GBK', 'X-GBK', 'CP936', 'EUC-CN', 'GB_2312-80'), true))
        $charset = 'GB18030';
    if ($charset === '' || $charset === 'UTF-8' || $charset === 'UTF8') {
        if (mb_check_encoding($str, 'UTF-8'))
            return $str;
        $charset = mb_check_encoding($str, 'GB18030') ? 'GB18030' : 'UTF-8';
    }
    try {
        return mb_convert_encoding($str, 'UTF-8', $charset);
    }
    catch (ValueError $e) {
        return mb_scrub($str, 'UTF-8');
    }
}

function web_dom($html) {
    $doc = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    return $doc;
}

function web_dom_depth(DOMNode $root) {
    $max = 0;
    $stack = array (array ($root, 0));
    while ($stack) {
        list ($node, $depth) = array_pop($stack);
        $max = max($max, $depth);
        foreach ($node->childNodes as $child) {
            if ($child instanceof DOMElement)
                $stack[] = array ($child, $depth + 1);
        }
    }
    return $max;
}

function web_token_encode($fields) {
    return rtrim(strtr(base64_encode(http_build_query($fields)), '+/', '-_'), '=');
}

function web_token_decode($token, $allowed) {
    parse_str((string) base64_decode(strtr($token, '-_', '+/'), true), $fields);
    $out = array ();
    foreach ($allowed as $key) {
        if (isset ($fields[$key]) && is_string($fields[$key]))
            $out[$key] = $fields[$key];
    }
    return $out;
}

function web_search($q, $next = '') {
    global $web;
    $key = 's' . $web['engine'] . "\n" . $q . "\n" . $next;
    if ($data = web_cache_get($key))
        return $data;
    if (!web_rate_ok())
        return array ('error' => '请求太频繁，请稍后再试');
    switch ($web['engine']) {
        case 'bing':
            $data = web_search_bing($q, $next);
            break;
        case 'searxng':
            $data = web_search_searxng($q, $next);
            break;
        default:
            $data = web_search_duckduckgo($q, $next);
    }
    if (!isset ($data['error']))
        web_cache_set($key, $data);
    return $data;
}

function web_engine_name() {
    global $web;
    $names = array ('bing' => '必应', 'searxng' => 'SearXNG');
    return $names[$web['engine']] ?? 'DuckDuckGo';
}

function web_bing_url($href) {
    if (strpos($href, '/ck/a?') === false)
        return $href;
    parse_str((string) parse_url($href, PHP_URL_QUERY), $query);
    $u = is_string($query['u'] ?? null) ? $query['u'] : '';
    if (strncmp($u, 'a1', 2) !== 0)
        return '';
    return (string) base64_decode(strtr(substr($u, 2), '-_', '+/'));
}

function web_search_bing($q, $next) {
    global $web;
    $params = array ('q' => $q, 'setlang' => $web['language']);
    $first = (int) $next;
    if ($first > 1)
        $params['first'] = $first;
    $res = web_fetch(rtrim($web['bing_url'], '/') . '/search?' . http_build_query($params));
    if (isset ($res['error']))
        return $res;
    if ($res['status'] !== 200)
        return array ('error' => '搜索服务暂时拒绝了请求，请稍后再试');
    if (parse_url($res['url'], PHP_URL_PATH) !== '/search')
        return array ('error' => '必应跳转到了其他页面，请检查 bing_url 设置');
    $xp = new DOMXPath(web_dom($res['body']));
    $results = array ();
    foreach ($xp->query('//li[contains(concat(" ", normalize-space(@class), " "), " b_algo ")]') as $node) {
        $a = $xp->query('.//h2//a', $node)->item(0);
        if (!$a)
            continue;
        $url = web_bing_url($a->getAttribute('href'));
        if (!preg_match('~^https?://~i', $url))
            continue;
        $snippet = $xp->query('.//div[contains(@class, "b_caption")]//p | .//p[contains(@class, "b_lineclamp")]', $node)->item(0);
        $results[] = array (
            'title' => trim(preg_replace('~\s+~u', ' ', $a->textContent)),
            'url' => $url,
            'snippet' => $snippet ? trim(preg_replace('~\s+~u', ' ', $snippet->textContent)) : ''
        );
    }
    if (!$results && !$xp->query('//li[contains(concat(" ", normalize-space(@class), " "), " b_no ")]')->length)
        return array ('error' => '搜索服务暂时拒绝了请求，请稍后再试');
    $more = $xp->query('//a[contains(@class, "sb_pagN")]')->length > 0;
    return array ('results' => $results, 'next' => $results && $more ? (string) (max(1, $first) + 10) : '');
}

function web_search_duckduckgo($q, $next) {
    global $web;
    $fields = array ('q' => $q, 'kl' => $web['region']);
    if ($next !== '')
        $fields = array_merge(web_token_decode($next, array ('s', 'nextParams', 'v', 'o', 'dc', 'api', 'vqd', 'kl')), array ('q' => $q));
    $res = web_fetch('https://html.duckduckgo.com/html/', $fields);
    if (isset ($res['error']))
        return $res;
    $xp = new DOMXPath(web_dom($res['body']));
    $results = array ();
    foreach ($xp->query('//div[contains(concat(" ", normalize-space(@class), " "), " result ")]') as $node) {
        if (strpos($node->getAttribute('class'), 'result--ad') !== false)
            continue;
        $a = $xp->query('.//a[contains(@class, "result__a")]', $node)->item(0);
        if (!$a)
            continue;
        $href = $a->getAttribute('href');
        if (strpos($href, 'uddg=') !== false) {
            parse_str((string) parse_url($href, PHP_URL_QUERY), $query);
            $href = is_string($query['uddg'] ?? null) ? $query['uddg'] : '';
        }
        if (!preg_match('~^https?://~i', $href))
            continue;
        $snippet = $xp->query('.//*[contains(@class, "result__snippet")]', $node)->item(0);
        $results[] = array (
            'title' => trim(preg_replace('~\s+~u', ' ', $a->textContent)),
            'url' => $href,
            'snippet' => $snippet ? trim(preg_replace('~\s+~u', ' ', $snippet->textContent)) : ''
        );
    }
    $next_token = '';
    foreach ($xp->query('//div[contains(@class, "nav-link")]//form') as $form) {
        $submit = $xp->query('.//input[@type="submit"]', $form)->item(0);
        if (!$submit || preg_match('~prev|上一~iu', $submit->getAttribute('value')))
            continue;
        $hidden = array ();
        foreach ($xp->query('.//input[@type="hidden"]', $form) as $input)
            $hidden[$input->getAttribute('name')] = $input->getAttribute('value');
        $next_token = web_token_encode($hidden);
    }
    if (!$results && ($res['status'] !== 200 || !$xp->query('//*[contains(@class, "no-results")]')->length))
        return array ('error' => '搜索服务暂时拒绝了请求，请稍后再试');
    return array ('results' => $results, 'next' => $next_token);
}

function web_search_searxng($q, $next) {
    global $web;
    if ($web['searxng_url'] === '')
        return array ('error' => '没有设置 SearXNG 地址');
    $page = max(1, (int) $next);
    $res = web_fetch(rtrim($web['searxng_url'], '/') . '/search?' . http_build_query(array ('q' => $q, 'format' => 'json', 'pageno' => $page, 'language' => $web['language'])), null, 0, true);
    if (isset ($res['error']))
        return $res;
    $json = json_decode($res['body'], true);
    if (!is_array($json) || !isset ($json['results']) || !is_array($json['results']))
        return array ('error' => 'SearXNG 没有返回 JSON，请检查是否开启了 json 格式');
    $results = array ();
    foreach ($json['results'] as $item) {
        if (!is_array($item) || !is_string($item['url'] ?? null) || !preg_match('~^https?://~i', $item['url']))
            continue;
        $results[] = array (
            'title' => trim((string) ($item['title'] ?? $item['url'])),
            'url' => $item['url'],
            'snippet' => trim((string) ($item['content'] ?? ''))
        );
    }
    return array ('results' => $results, 'next' => $results ? (string) ($page + 1) : '');
}

function web_article($url) {
    $key = 'a' . $url;
    if ($data = web_cache_get($key))
        return $data;
    if (!web_rate_ok())
        return array ('error' => '请求太频繁，请稍后再试');
    $res = web_fetch($url);
    if (isset ($res['error']))
        return $res;
    if ($res['status'] >= 400)
        return array ('error' => '对方网站返回错误 ' . $res['status']);
    $type = $res['type'];
    if (strncmp($type, 'image/', 6) === 0)
        $data = array ('kind' => 'image', 'url' => $res['url'], 'title' => web_short_url($res['url']));
    elseif ($type === 'text/plain')
        $data = web_plain_text($res);
    elseif ($type === '' || $type === 'text/html' || $type === 'application/xhtml+xml')
        $data = web_readable($res);
    else
        return array ('error' => '这个链接不是网页（' . web_esc($type) . '）', 'link' => $res['url']);
    web_cache_set($key, $data);
    return $data;
}

function web_plain_text($res) {
    $blocks = array ();
    foreach (preg_split('~\R{2,}~u', trim(web_to_utf8($res['body'], $res['charset']))) as $para) {
        $lines = array_map('web_esc', preg_split('~\R~u', trim($para)));
        if (implode('', $lines) !== '')
            $blocks[] = '<p>' . implode('<br/>', $lines) . '</p>';
    }
    return array ('kind' => 'html', 'url' => $res['url'], 'title' => web_short_url($res['url']), 'pages' => web_paginate($blocks));
}

function web_readable($res) {
    $html = web_to_utf8($res['body'], $res['charset']);
    $html = preg_replace('~<meta[^>]+charset[^>]*>~i', '', $html);
    $meta = '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">';
    $html = preg_replace('~<head\b[^>]*>~i', '$0' . $meta, $html, 1, $count);
    if (!$count)
        $html = $meta . $html;
    $title = '';
    $content = null;
    $level = error_reporting(error_reporting() & ~E_DEPRECATED);
    try {
        // 正文提取库的耗时随元素数和嵌套深度急剧增长，异常页面直接显示整页
        // libxml 只保留 256 层嵌套，到顶说明嵌套异常
        $probe = web_dom($html);
        if ($probe->getElementsByTagName('*')->length > 10000 || web_dom_depth($probe) >= 256)
            throw new RuntimeException('page too complex');
        $conf = new Configuration();
        $conf->setFixRelativeURLs(true)->setOriginalURL($res['url'])->setArticleByLine(false);
        $readability = new Readability($conf);
        $readability->parse($html);
        $content = (string) $readability->getContent();
        $title = (string) $readability->getTitle();
    }
    catch (Throwable $e) {
        $content = null;
        $title = '';
    }
    finally {
        error_reporting($level);
    }
    $doc = web_dom($content ?? $html);
    if ($content !== null && mb_strlen(trim(preg_replace('~\s+~u', ' ', $doc->textContent)), 'UTF-8') < 200)
        $doc = web_dom($html);
    if ($title === '') {
        $node = $doc->getElementsByTagName('title')->item(0);
        $title = $node ? $node->textContent : '';
    }
    $title = trim(preg_replace('~\s+~u', ' ', $title));
    $root = $doc->getElementsByTagName('body')->item(0) ?: $doc;
    $renderer = new web_renderer($res['url']);
    return array (
        'kind' => 'html',
        'url' => $res['url'],
        'title' => $title !== '' ? $title : web_short_url($res['url']),
        'pages' => web_paginate($renderer->render($root))
    );
}

function web_paginate($blocks) {
    global $web;
    $pages = array ();
    $cur = '';
    foreach ($blocks as $block) {
        if ($cur !== '' && strlen($cur) + strlen($block) > $web['page_bytes']) {
            $pages[] = $cur;
            $cur = '';
        }
        $cur .= $block;
    }
    if ($cur !== '' || !$pages)
        $pages[] = $cur;
    return $pages;
}

function web_page_nav($url, $page, $total) {
    $out = array ();
    if ($page > 1)
        $out[] = '<a href="' . web_read_link($url, $page - 1) . '">上一页</a>';
    $out[] = $page . '/' . $total;
    if ($page < $total)
        $out[] = '<a href="' . web_read_link($url, $page + 1) . '">下一页</a>';
    return implode(' | ', $out);
}

function web_image($url) {
    global $web;
    $file = web_cache_file('i' . $url, 'jpg');
    if (is_file($file) && filemtime($file) >= time() - max($web['cache_ttl'], 86400))
        return array ('file' => $file);
    if (!function_exists('imagecreatefromstring'))
        return array ('error' => '服务器没有开启 gd 扩展');
    if (!web_rate_ok())
        return array ('error' => '请求太频繁，请稍后再试');
    $res = web_fetch($url, null, $web['image_max_bytes']);
    if (isset ($res['error']))
        return $res;
    if ($res['status'] >= 400 || strncmp($res['type'], 'image/', 6) !== 0)
        return array ('error' => '无法获取图片');
    $size = @getimagesizefromstring($res['body']);
    if (!$size || $size[0] < 1 || $size[1] < 1 || $size[0] * $size[1] > 25000000)
        return array ('error' => '无法处理这张图片');
    $src = @imagecreatefromstring($res['body']);
    if (!$src)
        return array ('error' => '无法处理这种图片格式');
    $w = imagesx($src);
    $h = imagesy($src);
    $dw = min($w, $web['image_width']);
    $dh = max(1, (int) round($h * $dw / $w));
    $dst = imagecreatetruecolor($dw, $dh);
    imagefill($dst, 0, 0, imagecolorallocate($dst, 255, 255, 255));
    imagecopyresampled($dst, $src, 0, 0, 0, 0, $dw, $dh, $w, $h);
    $tmp = $file . '.' . getmypid() . '.tmp';
    if (!imagejpeg($dst, $tmp, $web['image_quality']) || !@rename($tmp, $file)) {
        @unlink($tmp);
        ob_start();
        imagejpeg($dst, null, $web['image_quality']);
        return array ('data' => ob_get_clean());
    }
    web_cache_clean();
    return array ('file' => $file);
}

class web_renderer {
    private $images = array ();
    private $blocks = array ();
    private $base;
    private $line = '';
    private $prefix = '';
    private $pending = '';
    private $in_link = false;
    private $quote = 0;
    private static $skip = array (
        'head' => 1, 'script' => 1, 'style' => 1, 'noscript' => 1, 'template' => 1, 'iframe' => 1, 'frame' => 1,
        'svg' => 1, 'math' => 1, 'canvas' => 1, 'object' => 1, 'embed' => 1, 'video' => 1, 'audio' => 1,
        'input' => 1, 'button' => 1, 'select' => 1, 'textarea' => 1, 'nav' => 1, 'aside' => 1
    );
    private static $block = array (
        'html' => 1, 'body' => 1, 'p' => 1, 'div' => 1, 'section' => 1, 'article' => 1, 'main' => 1, 'header' => 1,
        'footer' => 1, 'figure' => 1, 'figcaption' => 1, 'address' => 1, 'center' => 1, 'details' => 1, 'summary' => 1,
        'h1' => 1, 'h2' => 1, 'h3' => 1, 'h4' => 1, 'h5' => 1, 'h6' => 1, 'ul' => 1, 'ol' => 1, 'li' => 1,
        'dl' => 1, 'dt' => 1, 'dd' => 1, 'blockquote' => 1, 'pre' => 1, 'hr' => 1, 'table' => 1, 'thead' => 1,
        'tbody' => 1, 'tfoot' => 1, 'tr' => 1, 'caption' => 1
    );

    function __construct($base) {
        $this->base = $base;
    }

    function render(DOMNode $root) {
        $this->children($root);
        $this->flush();
        return $this->blocks;
    }

    private function children(DOMNode $node) {
        foreach ($node->childNodes as $child)
            $this->node($child);
    }

    private function node(DOMNode $node) {
        if ($node instanceof DOMText) {
            $this->line .= web_esc(preg_replace('~\s+~u', ' ', $node->data));
            return;
        }
        if (!$node instanceof DOMElement)
            return;
        $tag = strtolower($node->nodeName);
        if (isset (self::$skip[$tag]))
            return;
        switch ($tag) {
            case 'br':
                $this->line .= '<br/>';
                return;
            case 'img':
                $this->image($node);
                return;
            case 'a':
                $this->link($node);
                return;
            case 'b':
            case 'strong':
                $this->wrap($node, 'b');
                return;
            case 'i':
            case 'em':
                $this->wrap($node, 'i');
                return;
            case 'td':
            case 'th':
                $this->line .= ' ';
                $this->children($node);
                return;
            case 'pre':
                $this->flush();
                $text = rtrim($node->textContent);
                if (trim($text) !== '')
                    $this->blocks[] = '<pre>' . web_esc($text) . '</pre>';
                return;
            case 'h1':
            case 'h2':
            case 'h3':
            case 'h4':
            case 'h5':
            case 'h6':
                $this->flush();
                $text = trim(preg_replace('~\s+~u', ' ', $node->textContent));
                if ($text !== '')
                    $this->blocks[] = '<p><b>' . web_esc($text) . '</b></p>';
                return;
            case 'li':
                $this->flush();
                $this->prefix = $this->line = $this->bullet($node);
                $this->children($node);
                $this->flush();
                $this->line = $this->prefix = '';
                return;
            case 'blockquote':
                $this->flush();
                $this->quote++;
                $this->children($node);
                $this->flush();
                $this->quote--;
                return;
        }
        if (isset (self::$block[$tag])) {
            $this->flush();
            $this->children($node);
            $this->flush();
            return;
        }
        $this->children($node);
    }

    private function bullet(DOMElement $node) {
        $parent = $node->parentNode;
        if (!$parent instanceof DOMElement || strtolower($parent->nodeName) !== 'ol')
            return '· ';
        $n = max(1, (int) ($parent->getAttribute('start') ?: 1));
        for ($prev = $node->previousSibling; $prev; $prev = $prev->previousSibling) {
            if ($prev instanceof DOMElement && strtolower($prev->nodeName) === 'li')
                $n++;
        }
        return $n . '. ';
    }

    private function has_block(DOMNode $node) {
        foreach ($node->childNodes as $child) {
            if ($child instanceof DOMElement && (isset (self::$block[strtolower($child->nodeName)]) || $this->has_block($child)))
                return true;
        }
        return false;
    }

    private function wrap(DOMElement $node, $tag) {
        if ($this->has_block($node)) {
            $this->children($node);
            return;
        }
        $this->line .= '<' . $tag . '>';
        $this->children($node);
        $this->line .= '</' . $tag . '>';
    }

    private function link(DOMElement $node) {
        $url = web_absolute_url($node->getAttribute('href'), $this->base);
        if ($this->in_link || !preg_match('~^https?://~i', $url) || $this->has_block($node)) {
            $this->children($node);
            return;
        }
        $this->line .= '<a href="' . web_read_link($url) . '">';
        $mark = strlen($this->line);
        $this->in_link = true;
        $this->children($node);
        $this->in_link = false;
        if (trim(strip_tags(substr($this->line, $mark))) === '') {
            $img = $node->getElementsByTagName('img')->item(0);
            $label = trim(preg_replace('~\s+~u', ' ', $node->getAttribute('title') ?: ($img ? $img->getAttribute('alt') : '')));
            $this->line .= $label !== '' ? web_esc(mb_strimwidth($label, 0, 40, '…', 'UTF-8')) : '[链接]';
        }
        $this->line .= '</a>' . $this->pending;
        $this->pending = '';
    }

    private function image(DOMElement $node) {
        $src = '';
        foreach (array ('data-src', 'data-original', 'data-lazy-src', 'src') as $attr) {
            $src = trim($node->getAttribute($attr));
            if ($src !== '' && strncasecmp($src, 'data:', 5) !== 0)
                break;
            $src = '';
        }
        $url = web_absolute_url($src, $this->base);
        if (!preg_match('~^https?://~i', $url))
            return;
        $n = array_search($url, $this->images, true);
        if ($n === false) {
            $this->images[] = $url;
            $n = count($this->images) - 1;
        }
        $html = ' <a href="' . web_image_link($url) . '">[图' . ($n + 1) . ']</a> ';
        if ($this->in_link)
            $this->pending .= $html;
        else
            $this->line .= $html;
    }

    private function flush() {
        $line = preg_replace('~^(?:\s|<br/>)+|(?:\s|<br/>)+$~u', '', $this->line);
        if ($this->prefix !== '' && $line === trim($this->prefix)) {
            $this->line = $this->prefix;
            return;
        }
        $this->line = '';
        $this->prefix = '';
        if (trim(strip_tags($line)) === '')
            return;
        $this->blocks[] = $this->quote ? '<div class="quote">' . $line . '</div>' : '<p>' . $line . '</p>';
    }
}
