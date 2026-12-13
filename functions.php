<?php

defined('_IN_JOHNCMS') or die('禁止直接访问');

require_once __DIR__ . '/vendor/autoload.php';

use fivefilters\Readability\Configuration;
use fivefilters\Readability\Readability;

$web = array_merge(require __DIR__ . '/config.example.php', is_file(__DIR__ . '/config.php') ? require __DIR__ . '/config.php' : array ());

function web_esc($str) {
    return htmlspecialchars((string) $str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function web_read_link($url, $page = 1, $back = '') {
    return 'read.php?u=' . rawurlencode($url) . ($page > 1 ? '&amp;page=' . $page : '') . ($back !== '' ? '&amp;' . $back : '');
}

function web_back($q, $n) {
    return $q !== '' ? 'q=' . rawurlencode($q) . ($n > 1 ? '&amp;n=' . $n : '') : '';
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

function web_cache_file($key, $ext = 'json') {
    return __DIR__ . '/cache/' . md5($key) . '.' . $ext;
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
    foreach (array_merge(glob(__DIR__ . '/cache/*.json') ?: array (), glob(__DIR__ . '/cache/*.jpg') ?: array ()) as $file) {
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
    static $blocked = array (
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
        '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
        '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'
    );
    $bin = @inet_pton($ip);
    if ($bin === false)
        return false;
    if (strlen($bin) === 16) {
        if (strncmp($bin, str_repeat("\0", 10) . "\xff\xff", 12) === 0 || strncmp($bin, "\0\x64\xff\x9b" . str_repeat("\0", 8), 12) === 0)
            $bin = substr($bin, 12);
        elseif ((ord($bin[0]) & 0xe0) !== 0x20)
            return false;
    }
    foreach ($blocked as $cidr) {
        list ($net, $bits) = explode('/', $cidr);
        $net = inet_pton($net);
        $bits = (int) $bits;
        if (strlen($net) !== strlen($bin) || strncmp($bin, $net, intdiv($bits, 8)) !== 0)
            continue;
        $mask = (0xff << (8 - $bits % 8)) & 0xff;
        if ($bits % 8 === 0 || (ord($bin[intdiv($bits, 8)]) & $mask) === (ord($net[intdiv($bits, 8)]) & $mask))
            return false;
    }
    return true;
}

function web_resolve($host) {
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = array ($host);
    }
    else {
        $ips = gethostbynamel($host) ?: array ();
        foreach (@dns_get_record($host, DNS_AAAA) ?: array () as $rec) {
            if (isset ($rec['ipv6']))
                $ips[] = $rec['ipv6'];
        }
    }
    foreach ($ips as $ip) {
        if (!web_public_ip($ip))
            return false;
    }
    return $ips ?: false;
}

function web_clean_url($url) {
    return preg_replace_callback('~[^\x21-\x7E]~', function ($m) {
        return rawurlencode($m[0]);
    }, $url);
}

function web_fetch($url, $max_bytes = 0) {
    global $web;
    if (!function_exists('curl_init'))
        return array ('error' => '服务器没有开启 curl 扩展');
    $max_bytes = $max_bytes ?: $web['max_bytes'];
    if (session_status() === PHP_SESSION_ACTIVE) {
        csrf_token();
        session_write_close();
    }
    for ($hop = 0; $hop <= 5; $hop++) {
        $url = web_clean_url($url);
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!$parts || !isset ($parts['host']) || ($scheme !== 'http' && $scheme !== 'https') || isset ($parts['user']))
            return array ('error' => '网址无效');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        if ($port !== 80 && $port !== 443)
            return array ('error' => '只能访问 80 和 443 端口');
        $host = trim($parts['host'], '[]');
        $ips = web_resolve($host);
        if (!$ips)
            return array ('error' => '无法访问这个地址');
        $pin = array_map(function ($ip) {
            return strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip;
        }, $ips);
        $body = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, array (
            CURLOPT_RESOLVE => filter_var($host, FILTER_VALIDATE_IP) ? array () : array ($host . ':' . $port . ':' . implode(',', $pin)),
            CURLOPT_PROXY => '',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => min(5, $web['timeout']),
            CURLOPT_TIMEOUT => $web['timeout'],
            CURLOPT_USERAGENT => $web['user_agent'],
            CURLOPT_HTTPHEADER => array ('Accept-Language: zh-CN,zh;q=0.9,en;q=0.6'),
            CURLOPT_ENCODING => '',
            CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$body, $max_bytes) {
                $body .= $data;
                return strlen($body) > $max_bytes ? 0 : strlen($data);
            }
        ));
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $type = (string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        $next = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        unset ($ch);
        if (strlen($body) > $max_bytes)
            return array ('error' => '内容太大，无法显示', 'link' => $url);
        if ($ok === false)
            return array ('error' => '连接失败，请稍后再试');
        if ($status >= 300 && $status < 400 && $next !== '') {
            $url = $next;
            continue;
        }
        return array (
            'url' => $url,
            'status' => $status,
            'type' => strtolower(trim(explode(';', $type)[0])),
            'content_type' => $type,
            'body' => $body
        );
    }
    return array ('error' => '跳转次数太多');
}

function web_to_utf8($str, $content_type) {
    if (strncmp($str, "\xEF\xBB\xBF", 3) === 0)
        return substr($str, 3);
    $charset = '';
    if (preg_match('~charset\s*=\s*["\']?\s*([\w.:-]+)~i', $content_type, $m)
        || preg_match('~<meta\b[^>]*?charset\s*=\s*["\']?\s*([\w.:-]+)~i', substr($str, 0, 65536), $m))
        $charset = strtolower($m[1]);
    if (in_array($charset, array ('gb2312', 'gbk', 'x-gbk', 'cp936', 'euc-cn'), true))
        $charset = 'gb18030';
    if (in_array($charset, array ('utf-8', 'utf8', 'utf-16', 'utf-16le', 'utf-16be', 'unicode'), true))
        $charset = 'utf-8';
    elseif ($charset === '')
        $charset = mb_check_encoding($str, 'UTF-8') ? 'utf-8' : 'gb18030';
    if ($charset !== 'utf-8') {
        try {
            $str = mb_convert_encoding($str, 'UTF-8', $charset);
        }
        catch (ValueError $e) {
        }
    }
    return mb_scrub($str, 'UTF-8');
}

function web_dom($html) {
    $doc = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    return $doc;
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

function web_search($q, $first = 0) {
    global $web;
    $key = 's' . $q . "\n" . $first;
    if ($data = web_cache_get($key))
        return $data;
    if (!web_rate_ok())
        return array ('error' => '请求太频繁，请稍后再试');
    $params = array ('q' => $q, 'setlang' => $web['language']);
    if ($first > 1)
        $params['first'] = $first;
    $res = web_fetch('https://www.bing.com/search?' . http_build_query($params));
    if (isset ($res['error']))
        return $res;
    $blocked = array ('error' => '必应暂时拒绝了请求，请稍后再试');
    if ($res['status'] !== 200 || parse_url($res['url'], PHP_URL_PATH) !== '/search')
        return $blocked;
    $xp = new DOMXPath(web_dom(web_to_utf8($res['body'], $res['content_type'])));
    $results = array ();
    foreach ($xp->query('//li[contains(concat(" ", normalize-space(@class), " "), " b_algo ")]') as $node) {
        $a = $xp->query('.//h2//a', $node)->item(0);
        if (!$a)
            continue;
        $url = web_bing_url($a->getAttribute('href'));
        if (!preg_match('~^https?://~i', $url))
            continue;
        foreach ($xp->query('.//a[contains(@class, "b_algoReadMore")]', $node) as $more)
            $more->parentNode->removeChild($more);
        $snippet = $xp->query('.//div[contains(@class, "b_caption")]//p | .//p[contains(@class, "b_lineclamp")]', $node)->item(0);
        $results[] = array (
            'title' => trim(preg_replace('~\s+~u', ' ', $a->textContent)),
            'url' => $url,
            'snippet' => $snippet ? trim(preg_replace('~\s+~u', ' ', $snippet->textContent)) : ''
        );
    }
    if (!$results && !$xp->query('//li[contains(concat(" ", normalize-space(@class), " "), " b_no ")]')->length)
        return $blocked;
    $more = $xp->query('//a[contains(@class, "sb_pagN")]')->length > 0;
    $data = array ('results' => $results, 'next' => $results && $more ? max(1, $first) + 10 : 0);
    web_cache_set($key, $data);
    return $data;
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
        return array ('error' => '对方网站返回错误 ' . $res['status'], 'link' => $res['url']);
    if (strncmp($res['type'], 'image/', 6) === 0)
        return array ('error' => '这个链接是图片', 'link' => web_image_link($res['url']));
    if (!in_array($res['type'], array ('', 'text/html', 'application/xhtml+xml'), true))
        return array ('error' => '这个链接不是网页（' . web_esc($res['type']) . '）', 'link' => $res['url']);
    $html = web_to_utf8($res['body'], $res['content_type']);
    if (substr_count($html, '<') > 60000)
        return array ('error' => '网页太复杂，无法提取正文', 'link' => $res['url']);
    $doc = null;
    $title = '';
    $level = error_reporting(error_reporting() & ~E_DEPRECATED);
    try {
        if (!web_too_deep($html)) {
            $conf = new Configuration();
            $conf->setFixRelativeURLs(true)->setOriginalURL($res['url'])->setArticleByLine(false);
            $readability = new Readability($conf);
            $readability->parse($html);
            $doc = $readability->getDOMDocument();
            $title = (string) $readability->getTitle();
        }
    }
    catch (Throwable $e) {
    }
    finally {
        error_reporting($level);
    }
    if (!$doc instanceof DOMDocument) {
        $doc = web_dom($html);
        $node = $doc->getElementsByTagName('title')->item(0);
        $title = $node ? $node->textContent : '';
    }
    $render = new web_render();
    $render->box($doc);
    $render->end();
    $title = trim(preg_replace('~\s+~u', ' ', $title));
    $data = array (
        'url' => $res['url'],
        'title' => $title !== '' ? $title : web_short_url($res['url']),
        'pages' => web_paginate($render->blocks)
    );
    web_cache_set($key, $data);
    return $data;
}

function web_too_deep($html) {
    $html = preg_replace('~<(script|style)\b(?:[^<]++|<(?!/\1\b))*+</\1\s*>~i', '', $html) ?? $html;
    preg_match_all('~<(/?)(?!(?:area|base|br|col|embed|hr|img|input|link|meta|param|source|track|wbr|p|li|dt|dd|tr|td|th|thead|tbody|tfoot|option)[\s/>])[a-z][^\s/>]*(?:\s[^>]*?)?(/?)>~i', $html, $tags, PREG_SET_ORDER);
    $depth = 0;
    foreach ($tags as $tag) {
        $depth = max(0, $depth + ($tag[1] !== '' ? -1 : ($tag[2] !== '' ? 0 : 1)));
        if ($depth > 200)
            return true;
    }
    return false;
}

function web_split($block, $max) {
    if (strlen($block) <= $max || strncmp($block, '<p>', 3) !== 0)
        return array ($block);
    $parts = array ();
    $cur = '';
    $depth = 0;
    foreach (preg_split('~(<[^>]*>)~', substr($block, 3, -4), -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY) as $tok) {
        if ($tok === '<br/>' && !$depth && strlen($cur) >= $max) {
            $parts[] = '<p>' . $cur . '</p>';
            $cur = '';
            continue;
        }
        if ($tok[0] === '<' && $tok !== '<br/>')
            $depth += $tok[1] === '/' ? -1 : 1;
        $cur .= $tok;
    }
    if (trim(strip_tags($cur)) !== '')
        $parts[] = '<p>' . $cur . '</p>';
    return $parts;
}

function web_paginate($blocks) {
    global $web;
    $pages = array ();
    $cur = '';
    foreach ($blocks as $big) {
        foreach (web_split($big, $web['page_bytes']) as $block) {
            if ($cur !== '' && strlen($cur) + strlen($block) > $web['page_bytes']) {
                $pages[] = $cur;
                $cur = '';
            }
            $cur .= $block;
        }
    }
    if ($cur !== '' || !$pages)
        $pages[] = $cur;
    return $pages;
}

function web_page_nav($url, $page, $total, $back) {
    $out = array ();
    if ($page > 1)
        $out[] = '<a href="' . web_read_link($url, $page - 1, $back) . '">上一页</a>';
    $out[] = $page . '/' . $total;
    if ($page < $total)
        $out[] = '<a href="' . web_read_link($url, $page + 1, $back) . '">下一页</a>';
    return implode(' | ', $out);
}

class web_render {
    public $blocks = array ();
    private $images = array ();
    private $buf = '';
    private static $box = array (
        'html' => 1, 'body' => 1, 'div' => 1, 'section' => 1, 'article' => 1, 'main' => 1, 'header' => 1, 'footer' => 1,
        'figure' => 1, 'table' => 1, 'thead' => 1, 'tbody' => 1, 'tfoot' => 1, 'tr' => 1, 'ul' => 1, 'ol' => 1, 'dl' => 1,
        'blockquote' => 1, 'center' => 1, 'details' => 1, 'fieldset' => 1, 'form' => 1
    );
    private static $para = array (
        'p' => 1, 'h1' => 1, 'h2' => 1, 'h3' => 1, 'h4' => 1, 'h5' => 1, 'h6' => 1, 'li' => 1, 'pre' => 1,
        'dt' => 1, 'dd' => 1, 'figcaption' => 1, 'caption' => 1, 'address' => 1, 'summary' => 1
    );
    private static $skip = array (
        'head' => 1, 'script' => 1, 'style' => 1, 'noscript' => 1, 'template' => 1, 'iframe' => 1, 'svg' => 1,
        'math' => 1, 'canvas' => 1, 'object' => 1, 'embed' => 1, 'video' => 1, 'audio' => 1, 'input' => 1,
        'button' => 1, 'select' => 1, 'textarea' => 1, 'nav' => 1, 'aside' => 1
    );

    function box(DOMNode $node) {
        foreach ($node->childNodes as $child) {
            $tag = $child instanceof DOMElement ? strtolower($child->nodeName) : '';
            if (isset (self::$box[$tag])) {
                $this->end();
                $this->box($child);
                $this->end();
            }
            elseif (isset (self::$para[$tag])) {
                $this->end();
                $this->buf = $tag === 'pre' ? $this->inline($child, true) : $this->node($child, false);
                $this->end($tag === 'pre');
            }
            elseif ($tag === 'br') {
                $this->end();
            }
            else {
                $this->buf .= $this->node($child, false);
            }
        }
    }

    function end($pre = false) {
        $html = $this->buf;
        $this->buf = '';
        if (!$pre)
            $html = preg_replace(array ('~^(?:\s|<br/>)+|(?:\s|<br/>)+$~u', '~(?:<br/>\s*){2,}~u', '~ {2,}~'), array ('', '<br/>', ' '), $html);
        if (trim(strip_tags($html)) === '')
            return;
        $this->blocks[] = $pre ? '<pre>' . trim($html, "\r\n") . '</pre>' : '<p>' . $html . '</p>';
    }

    private function inline(DOMNode $node, $pre, $in_a = false, &$after = null) {
        $out = '';
        foreach ($node->childNodes as $child)
            $out .= $this->node($child, $pre, $in_a, $after);
        return $out;
    }

    private function node(DOMNode $node, $pre, $in_a = false, &$after = null) {
        if ($node instanceof DOMText)
            return web_esc($pre ? $node->data : preg_replace('~\s+~u', ' ', $node->data));
        if (!$node instanceof DOMElement)
            return '';
        $tag = strtolower($node->nodeName);
        if (isset (self::$skip[$tag]))
            return '';
        switch ($tag) {
            case 'br':
                return $pre ? "\n" : '<br/>';
            case 'img':
                $html = $this->image($node);
                if (!$in_a)
                    return $html;
                $after .= $html;
                return '';
            case 'a':
                $url = $node->getAttribute('href');
                if ($in_a || !preg_match('~^https?://~i', $url))
                    return $this->inline($node, $pre, $in_a, $after);
                $imgs = '';
                $inner = $this->inline($node, $pre, true, $imgs);
                if (trim(strip_tags($inner)) === '')
                    $inner = $imgs !== '' ? '[链接]' : '';
                return ($inner !== '' ? '<a href="' . web_read_link($url) . '">' . $inner . '</a>' : '') . $imgs;
            case 'b':
            case 'strong':
            case 'h1':
            case 'h2':
            case 'h3':
            case 'h4':
            case 'h5':
            case 'h6':
                return $this->wrap('b', $this->inline($node, $pre, $in_a, $after));
            case 'i':
            case 'em':
                return $this->wrap('i', $this->inline($node, $pre, $in_a, $after));
            case 'td':
            case 'th':
                return ' ' . $this->inline($node, $pre, $in_a, $after) . ' ';
            case 'li':
                return '<br/>' . $this->bullet($node) . $this->inline($node, $pre, $in_a, $after) . '<br/>';
        }
        $inner = $this->inline($node, $pre || $tag === 'pre', $in_a, $after);
        return isset (self::$box[$tag]) || isset (self::$para[$tag]) ? '<br/>' . $inner . '<br/>' : $inner;
    }

    private function wrap($tag, $inner) {
        return trim(strip_tags($inner)) === '' ? $inner : '<' . $tag . '>' . $inner . '</' . $tag . '>';
    }

    private function image(DOMElement $node) {
        $url = $node->getAttribute('src') ?: preg_split('~\s+~', trim(explode(',', $node->getAttribute('srcset'))[0]))[0];
        if (!preg_match('~^https?://~i', $url))
            return '';
        $n = array_search($url, $this->images, true);
        if ($n === false) {
            $this->images[] = $url;
            $n = count($this->images) - 1;
        }
        return ' <a href="' . web_image_link($url) . '">[图' . ($n + 1) . ']</a> ';
    }

    private function bullet(DOMElement $node) {
        $parent = $node->parentNode;
        if (!$parent instanceof DOMElement || strtolower($parent->nodeName) !== 'ol')
            return '· ';
        $n = is_numeric($parent->getAttribute('start')) ? (int) $parent->getAttribute('start') : 1;
        for ($prev = $node->previousSibling; $prev; $prev = $prev->previousSibling) {
            if ($prev instanceof DOMElement && strtolower($prev->nodeName) === 'li')
                $n++;
        }
        return $n . '. ';
    }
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
    $res = web_fetch($url, $web['image_max_bytes']);
    if (isset ($res['error']))
        return $res;
    $size = $res['status'] < 400 ? @getimagesizefromstring($res['body']) : false;
    if (!$size || $size[0] < 1 || $size[1] < 1 || $size[0] * $size[1] > 25000000 || $size[1] * min($size[0], $web['image_width']) / $size[0] > 65500)
        return array ('error' => '无法获取图片');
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
    ob_start();
    imagejpeg($dst, null, $web['image_quality']);
    $data = ob_get_clean();
    @file_put_contents($file, $data, LOCK_EX);
    web_cache_clean();
    return array ('data' => $data);
}
