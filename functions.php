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
    return $str === false ? '' : trim(preg_replace('~[\x00-\x1F\x7F]+~', ' ', mb_substr($str, 0, 2000)));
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

// 不能访问的地址段：本机、内网、保留段、组播，以及会转到 IPv4 的 IPv6 隧道段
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
        if (strncmp($bin, str_repeat("\0", 10) . "\xff\xff", 12) === 0)
            $bin = substr($bin, 12);
        elseif ((ord($bin[0]) & 0xe0) !== 0x20)
            return false;
    }
    foreach ($blocked as $cidr) {
        if (web_ip_in_cidr($bin, $cidr))
            return false;
    }
    return true;
}

function web_ip_in_cidr($bin, $cidr) {
    list ($net, $bits) = explode('/', $cidr);
    $net = inet_pton($net);
    if (strlen($net) !== strlen($bin))
        return false;
    $bytes = intdiv((int) $bits, 8);
    if (strncmp($bin, $net, $bytes) !== 0)
        return false;
    $mask = (0xff << (8 - $bits % 8)) & 0xff;
    return $bits % 8 === 0 || (ord($bin[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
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

// 中文等域名转成 punycode，空格、控制字符和非 ASCII 字符转成 %XX，curl 才肯接受
function web_clean_url($url) {
    if (function_exists('idn_to_ascii') && preg_match('~^(https?://)([^/?#:]+)(.*)$~is', $url, $m) && preg_match('~[^\x20-\x7E]~', $m[2])) {
        $host = idn_to_ascii($m[2], IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        if ($host !== false)
            $url = $m[1] . $host . $m[3];
    }
    return preg_replace_callback('~[^\x21-\x7E]~', function ($m) {
        return rawurlencode($m[0]);
    }, $url);
}

// 抓取可能要等很久，先释放会话锁，免得同一用户的其他页面跟着卡住
function web_release_session() {
    if (session_status() !== PHP_SESSION_ACTIVE)
        return;
    if (function_exists('csrf_token'))
        csrf_token();
    session_write_close();
}

function web_mime($content_type) {
    return strtolower(trim(explode(';', $content_type)[0]));
}

function web_type_allowed($type, $types) {
    foreach ($types as $allowed) {
        if ($type === $allowed || (substr($allowed, -1) === '/' && strncmp($type, $allowed, strlen($allowed)) === 0))
            return true;
    }
    return false;
}

// 选项：post 表单字段；max_bytes 大小上限；types 需要正文的内容类型，其他类型只取响应头；
// trusted 为真时第一跳免检（站长配置的 SearXNG 地址），跳转后的地址照常检查。
// 所有跳转共用 timeout 秒的总时限。
function web_fetch($url, $opts = array ()) {
    global $web;
    if (!function_exists('curl_init'))
        return array ('error' => '服务器没有开启 curl 扩展');
    $post = $opts['post'] ?? null;
    $max_bytes = $opts['max_bytes'] ?? $web['max_bytes'];
    $types = $opts['types'] ?? null;
    $deadline = microtime(true) + $web['timeout'];
    web_release_session();
    for ($hop = 0; $hop <= 5; $hop++) {
        $url = web_clean_url($url);
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!$parts || !isset ($parts['host']) || ($scheme !== 'http' && $scheme !== 'https') || isset ($parts['user']) || isset ($parts['pass']))
            return array ('error' => '网址无效');
        $host = trim($parts['host'], '[]');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        $resolve = array ();
        if ($hop > 0 || empty ($opts['trusted'])) {
            if ($port !== 80 && $port !== 443)
                return array ('error' => '只能访问 80 和 443 端口');
            $ip = web_resolve($host);
            if (!$ip)
                return array ('error' => '无法访问这个地址');
            $resolve[] = $host . ':' . $port . ':' . (strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip);
        }
        $left = $deadline - microtime(true);
        if ($left <= 0)
            return array ('error' => '连接超时，请稍后再试');
        $status = 0;
        $headers = array ();
        $body = '';
        $abort = '';
        $ch = curl_init();
        curl_setopt_array($ch, array (
            CURLOPT_URL => $url,
            CURLOPT_RESOLVE => $resolve,
            CURLOPT_PROXY => $web['proxy'],
            CURLOPT_NOPROXY => 'localhost,127.0.0.1,::1',
            CURLOPT_SUPPRESS_CONNECT_HEADERS => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT_MS => (int) (min(5, $left) * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($left * 1000),
            CURLOPT_USERAGENT => $web['user_agent'],
            CURLOPT_HTTPHEADER => array ('Accept-Language: zh-CN,zh;q=0.9,en;q=0.6'),
            CURLOPT_ENCODING => '',
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$status, &$headers, &$abort, $types) {
                if (preg_match('~^HTTP/\S+\s+(\d+)~i', $line, $m)) {
                    $status = (int) $m[1];
                    $headers = array ();
                }
                elseif (($pos = strpos($line, ':')) !== false) {
                    $headers[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
                }
                elseif (trim($line) === '' && $types !== null && $status >= 200 && ($status < 300 || $status >= 400)
                    && !web_type_allowed(web_mime($headers['content-type'] ?? ''), $types)) {
                    $abort = 'type';
                    return 0;
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$body, &$abort, $max_bytes) {
                $body .= $data;
                if (strlen($body) > $max_bytes) {
                    $abort = 'size';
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
        $errno = curl_errno($ch);
        unset ($ch);
        if ($abort === 'size')
            return array ('error' => '内容太大，无法显示');
        if ($ok === false && $abort === '')
            return array ('error' => $errno === CURLE_OPERATION_TIMEDOUT ? '连接超时，请稍后再试' : '连接失败，请稍后再试');
        if ($status >= 300 && $status < 400 && isset ($headers['location'])) {
            $url = web_absolute_url($headers['location'], $url);
            $post = null;
            continue;
        }
        return array (
            'url' => $url,
            'status' => $status,
            'type' => web_mime($headers['content-type'] ?? ''),
            'content_type' => $headers['content-type'] ?? '',
            'body' => $abort === '' ? $body : ''
        );
    }
    return array ('error' => '跳转次数太多');
}

// 网页声明的字符集名称（WHATWG 的别名）对应到 mbstring 的名称，不认识的返回空
function web_charset_name($label) {
    static $alias = array (
        'utf-8' => 'UTF-8', 'utf8' => 'UTF-8', 'unicode-1-1-utf-8' => 'UTF-8',
        'gbk' => 'GB18030', 'gb2312' => 'GB18030', 'gb_2312' => 'GB18030', 'gb_2312-80' => 'GB18030', 'x-gbk' => 'GB18030',
        'cp936' => 'GB18030', 'euc-cn' => 'GB18030', 'chinese' => 'GB18030', 'csgb2312' => 'GB18030', 'iso-ir-58' => 'GB18030',
        'gb18030' => 'GB18030',
        'big5' => 'CP950', 'big5-hkscs' => 'CP950', 'cn-big5' => 'CP950', 'csbig5' => 'CP950', 'x-x-big5' => 'CP950',
        'x-big5' => 'CP950', 'cp950' => 'CP950',
        'shift_jis' => 'CP932', 'shift-jis' => 'CP932', 'sjis' => 'CP932', 'x-sjis' => 'CP932', 'ms_kanji' => 'CP932',
        'windows-31j' => 'CP932', 'csshiftjis' => 'CP932', 'cp932' => 'CP932',
        'euc-jp' => 'eucJP-win', 'x-euc-jp' => 'eucJP-win', 'iso-2022-jp' => 'ISO-2022-JP-MS',
        'euc-kr' => 'UHC', 'ks_c_5601-1987' => 'UHC', 'korean' => 'UHC', 'ksc5601' => 'UHC', 'windows-949' => 'UHC',
        'cp949' => 'UHC', 'uhc' => 'UHC',
        'iso-8859-1' => 'Windows-1252', 'iso8859-1' => 'Windows-1252', 'latin1' => 'Windows-1252', 'l1' => 'Windows-1252',
        'us-ascii' => 'Windows-1252', 'ascii' => 'Windows-1252', 'windows-1252' => 'Windows-1252', 'cp1252' => 'Windows-1252',
        'x-cp1252' => 'Windows-1252',
        'windows-1251' => 'Windows-1251', 'cp1251' => 'Windows-1251', 'iso-8859-9' => 'Windows-1254', 'windows-1254' => 'Windows-1254',
        'koi8-r' => 'KOI8-R', 'koi8-u' => 'KOI8-U', 'ibm866' => 'CP866', 'cp866' => 'CP866',
        'utf-16' => 'UTF-16LE', 'utf-16le' => 'UTF-16LE', 'utf-16be' => 'UTF-16BE'
    );
    $label = strtolower(trim($label));
    if (isset ($alias[$label]))
        return $alias[$label];
    if (preg_match('~^iso[-_]?8859[-_](\d+)$~', $label, $m) && in_array((int) $m[1], array (2, 3, 4, 5, 6, 7, 8, 10, 13, 14, 15, 16), true))
        return 'ISO-8859-' . (int) $m[1];
    return '';
}

// 没有声明字符集或声明为 UTF-8 却不合法时，看高位字节有多少能组成合法的 UTF-8，
// 大部分能组成就按 UTF-8（个别坏字节替换掉），否则按 GB18030
function web_guess_charset($str) {
    if (mb_check_encoding($str, 'UTF-8'))
        return 'UTF-8';
    $sample = substr($str, 0, 65536);
    $high = preg_match_all('~[\x80-\xFF]~', $sample);
    preg_match_all('~[\xC2-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF4][\x80-\xBF]{3}~', $sample, $m);
    return strlen(implode('', $m[0])) * 5 >= $high * 4 ? 'UTF-8' : 'GB18030';
}

// 按 BOM、HTTP 头、页面里的声明依次确定字符集，转成 UTF-8；返回值一定是合法的 UTF-8
function web_to_utf8($str, $content_type = '') {
    $charset = '';
    if (strncmp($str, "\xEF\xBB\xBF", 3) === 0) {
        $str = substr($str, 3);
        $charset = 'UTF-8';
    }
    elseif (strncmp($str, "\xFF\xFE", 2) === 0 || strncmp($str, "\xFE\xFF", 2) === 0) {
        $charset = $str[0] === "\xFF" ? 'UTF-16LE' : 'UTF-16BE';
        $str = substr($str, 2);
    }
    elseif (preg_match('~charset\s*=\s*["\']?\s*([\w.:-]+)~i', $content_type, $m)) {
        $charset = web_charset_name($m[1]);
    }
    if ($charset === '' && preg_match('~<meta\b[^>]*?charset\s*=\s*["\']?\s*([\w.:-]+)|<\?xml\b[^>]*?encoding\s*=\s*["\']([\w.:-]+)~i', substr($str, 0, 65536), $m)) {
        $charset = web_charset_name($m[1] !== '' ? $m[1] : $m[2]);
        // 页面里写 UTF-16 的声明不可信（能读到这句说明它不是 UTF-16）
        if (strncmp($charset, 'UTF-16', 6) === 0)
            $charset = 'UTF-8';
    }
    if ($charset === '' || $charset === 'UTF-8')
        $charset = web_guess_charset($str);
    if ($charset !== 'UTF-8')
        $str = mb_convert_encoding($str, 'UTF-8', $charset);
    return mb_scrub($str, 'UTF-8');
}

// 非 ASCII 字符先转成实体再交给 libxml，页面里残留的字符集声明就不会让它换编码
function web_dom($html) {
    $doc = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $html = mb_encode_numericentity($html, array (0x80, 0x10FFFF, 0, 0x1FFFFF), 'UTF-8');
    $doc->loadHTML($html !== '' ? $html : '<html></html>', LIBXML_NONET | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    return $doc;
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

// 各搜索源返回 results、next 和 none（页面明确写着没有结果）。
// 没有结果也没有 none 的，多半是验证码或拦截页，报错且不缓存。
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
    if (isset ($data['error']))
        return $data;
    if (!$data['results'] && !$data['none'])
        return array ('error' => '搜索服务暂时拒绝了请求，请稍后再试');
    unset ($data['none']);
    web_cache_set($key, $data);
    return $data;
}

function web_engine_name() {
    global $web;
    $names = array ('bing' => '必应', 'searxng' => 'SearXNG');
    return $names[$web['engine']] ?? 'DuckDuckGo';
}

function web_search_fetch($url, $opts = array ()) {
    $res = web_fetch($url, $opts);
    if (!isset ($res['error']) && $res['status'] !== 200)
        return array ('error' => '搜索服务暂时拒绝了请求，请稍后再试');
    return $res;
}

function web_search_xpath($res) {
    return new DOMXPath(web_dom(web_to_utf8($res['body'], $res['content_type'])));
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
    $res = web_search_fetch(rtrim($web['bing_url'], '/') . '/search?' . http_build_query($params));
    if (isset ($res['error']))
        return $res;
    if (parse_url($res['url'], PHP_URL_PATH) !== '/search')
        return array ('error' => '必应跳转到了其他页面，请检查 bing_url 设置');
    $xp = web_search_xpath($res);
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
    $more = $xp->query('//a[contains(@class, "sb_pagN")]')->length > 0;
    return array (
        'results' => $results,
        'next' => $results && $more ? (string) (max(1, $first) + 10) : '',
        'none' => $xp->query('//li[contains(concat(" ", normalize-space(@class), " "), " b_no ")]')->length > 0
    );
}

function web_search_duckduckgo($q, $next) {
    global $web;
    $fields = array ('q' => $q, 'kl' => $web['region']);
    if ($next !== '')
        $fields = array_merge(web_token_decode($next, array ('s', 'nextParams', 'v', 'o', 'dc', 'api', 'vqd', 'kl')), array ('q' => $q));
    $res = web_search_fetch('https://html.duckduckgo.com/html/', array ('post' => $fields));
    if (isset ($res['error']))
        return $res;
    $xp = web_search_xpath($res);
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
    return array (
        'results' => $results,
        'next' => $next_token,
        'none' => $xp->query('//*[contains(@class, "no-results")]')->length > 0
    );
}

function web_search_searxng($q, $next) {
    global $web;
    if ($web['searxng_url'] === '')
        return array ('error' => '没有设置 SearXNG 地址');
    $page = max(1, (int) $next);
    $url = rtrim($web['searxng_url'], '/') . '/search?' . http_build_query(array ('q' => $q, 'format' => 'json', 'pageno' => $page, 'language' => $web['language']));
    $res = web_search_fetch($url, array ('trusted' => true));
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
    return array ('results' => $results, 'next' => $results ? (string) ($page + 1) : '', 'none' => true);
}

function web_article($url) {
    $key = 'a' . $url;
    if ($data = web_cache_get($key))
        return $data;
    if (!web_rate_ok())
        return array ('error' => '请求太频繁，请稍后再试');
    $res = web_fetch($url, array ('types' => array ('', 'text/html', 'application/xhtml+xml', 'text/plain')));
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

// 把一段文字切成不超过 $limit 字节的几段，尽量在空白或标点后切，不会切断字符
function web_text_chunks($text, $limit) {
    $out = array ();
    while (strlen($text) > $limit) {
        $cut = mb_strcut($text, 0, $limit, 'UTF-8');
        if (preg_match('~^.+[\s。！？；，、.!?;,]~su', $cut, $m) && strlen($m[0]) > $limit / 2)
            $cut = $m[0];
        $out[] = $cut;
        $text = (string) substr($text, strlen($cut));
    }
    if ($text !== '')
        $out[] = $text;
    return $out;
}

function web_plain_text($res) {
    global $web;
    $blocks = array ();
    foreach (preg_split('~\R{2,}~u', trim(web_to_utf8($res['body'], $res['content_type']))) as $para) {
        foreach (web_text_chunks(trim($para), $web['page_bytes']) as $chunk) {
            $lines = array_map('web_esc', preg_split('~\R~u', trim($chunk)));
            if (implode('', $lines) !== '')
                $blocks[] = '<p>' . implode('<br/>', $lines) . '</p>';
        }
    }
    return array ('kind' => 'html', 'url' => $res['url'], 'title' => web_short_url($res['url']), 'pages' => web_paginate($blocks));
}

// 懒加载图片的真实地址放在各种 data-* 属性里，src 往往只是占位图
function web_image_src(DOMElement $img) {
    foreach (array ('data-src', 'data-original', 'data-actualsrc', 'data-lazy-src', 'data-lazyload', 'data-url', 'file', 'zoomfile', 'src') as $attr) {
        $src = trim($img->getAttribute($attr));
        if ($src !== '' && !web_placeholder_image($src))
            return $src;
    }
    $sets = array ($img->getAttribute('data-srcset'), $img->getAttribute('srcset'));
    // libxml 不认识 <source>，会把后面的 <img> 当成它的子元素
    $parent = $img->parentNode;
    while ($parent instanceof DOMElement && strtolower($parent->nodeName) === 'source')
        $parent = $parent->parentNode;
    if ($parent instanceof DOMElement && strtolower($parent->nodeName) === 'picture') {
        foreach ($parent->getElementsByTagName('source') as $source)
            $sets[] = $source->getAttribute('srcset');
    }
    foreach ($sets as $set) {
        $src = preg_split('~\s+~', trim(explode(',', $set)[0]))[0];
        if ($src !== '' && !web_placeholder_image($src))
            return $src;
    }
    return '';
}

function web_placeholder_image($src) {
    return strncasecmp($src, 'data:', 5) === 0
        || preg_match('~(?:^|/)(?:blank|none|spacer|pixel|placeholder|transparent|loading|lazy)[^/]*\.(?:gif|png|svg)(?:\?|$)~i', $src);
}

// 页面只解析一次：标题、<base> 和整页内容都从同一个 DOM 取；
// 再用正文提取库挑出正文，正文太少（只挑中页脚之类）时显示整页
function web_readable($res) {
    global $web;
    $doc = web_dom(web_to_utf8($res['body'], $res['content_type']));
    $xp = new DOMXPath($doc);
    $base = $res['url'];
    $node = $xp->query('//base[@href]')->item(0);
    if ($node && preg_match('~^https?://~i', $href = web_absolute_url($node->getAttribute('href'), $res['url'])))
        $base = $href;
    $node = $xp->query('//title')->item(0);
    $title = $node ? $node->textContent : '';
    // 图片的真实地址统一写回 src，正文提取库和渲染器看到的是同一个地址
    foreach (iterator_to_array($doc->getElementsByTagName('img')) as $img) {
        $src = web_image_src($img);
        if ($src !== '')
            $img->setAttribute('src', $src);
        else
            $img->parentNode->removeChild($img);
    }
    $renderer = new web_renderer($base, $web['page_bytes']);
    $blocks = $renderer->render($doc);
    $article = web_extract($doc, $base);
    if ($article) {
        $len = web_text_length($article['blocks']);
        if ($len >= 200 && ($len >= 1000 || $len * 5 >= web_text_length($blocks))) {
            $blocks = $article['blocks'];
            if ($article['title'] !== '')
                $title = $article['title'];
        }
    }
    $title = trim(preg_replace('~\s+~u', ' ', $title));
    return array (
        'kind' => 'html',
        'url' => $res['url'],
        'title' => $title !== '' ? $title : web_short_url($res['url']),
        'pages' => web_paginate($blocks)
    );
}

// 正文提取库：用 libxml 解析已经整理过的页面；耗时随元素数急剧增长，元素太多的页面跳过
function web_extract(DOMDocument $doc, $base) {
    global $web;
    if ($doc->getElementsByTagName('*')->length > 10000)
        return null;
    $level = error_reporting(error_reporting() & ~E_DEPRECATED);
    try {
        $conf = new Configuration();
        $conf->setParser('libxml')->setFixRelativeURLs(false)->setArticleByLine(false);
        $readability = new Readability($conf);
        $readability->parse($doc->saveHTML());
        $content = $readability->getDOMDocument();
        if (!$content instanceof DOMDocument)
            return null;
        $renderer = new web_renderer($base, $web['page_bytes']);
        return array ('title' => (string) $readability->getTitle(), 'blocks' => $renderer->render($content));
    }
    catch (Throwable $e) {
        return null;
    }
    finally {
        error_reporting($level);
    }
}

function web_text_length($blocks) {
    $text = html_entity_decode(strip_tags(implode(' ', $blocks)), ENT_QUOTES, 'UTF-8');
    return mb_strlen(preg_replace('~\s+~u', '', $text), 'UTF-8');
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
    $res = web_fetch($url, array ('max_bytes' => $web['image_max_bytes'], 'types' => array ('image/')));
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

// 把 DOM 转成简单的段落。b、i、a 记在一个栈里，用到时才输出开始标签；
// 换段时关闭已输出的标签，下一段有内容时再重新打开，所以链接或粗体里套着块级元素也能保留
class web_renderer {
    private $base;
    private $limit;
    private $images = array ();
    private $blocks = array ();
    private $line = '';
    private $prefix = '';
    private $stack = array ();
    private $pending = '';
    private $quote = 0;
    private $pre = 0;
    private static $skip = array (
        'title' => 1, 'meta' => 1, 'link' => 1, 'base' => 1, 'script' => 1, 'style' => 1, 'noscript' => 1, 'template' => 1,
        'iframe' => 1, 'frame' => 1, 'svg' => 1, 'math' => 1, 'canvas' => 1, 'object' => 1, 'embed' => 1, 'video' => 1,
        'audio' => 1, 'map' => 1, 'input' => 1, 'button' => 1, 'select' => 1, 'textarea' => 1,
        'nav' => 1, 'aside' => 1
    );
    private static $block = array (
        'html' => 1, 'head' => 1, 'body' => 1, 'p' => 1, 'div' => 1, 'section' => 1, 'article' => 1, 'main' => 1, 'header' => 1,
        'footer' => 1, 'figure' => 1, 'figcaption' => 1, 'address' => 1, 'center' => 1, 'details' => 1, 'summary' => 1,
        'form' => 1, 'fieldset' => 1, 'legend' => 1, 'ul' => 1, 'ol' => 1, 'dl' => 1, 'dt' => 1, 'dd' => 1, 'hr' => 1,
        'table' => 1, 'thead' => 1, 'tbody' => 1, 'tfoot' => 1, 'tr' => 1, 'caption' => 1
    );

    function __construct($base, $limit) {
        $this->base = $base;
        $this->limit = max(500, (int) $limit);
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
            $this->text($node->data);
            return;
        }
        if (!$node instanceof DOMElement)
            return;
        $tag = strtolower($node->nodeName);
        if (isset (self::$skip[$tag]))
            return;
        switch ($tag) {
            case 'br':
                $this->write($this->pre ? "\n" : '<br/>');
                return;
            case 'img':
                $this->image($node);
                return;
            case 'a':
                $this->link($node);
                return;
            case 'b':
            case 'strong':
                $this->inline($node, 'b', '<b>');
                return;
            case 'i':
            case 'em':
                $this->inline($node, 'i', '<i>');
                return;
            case 'td':
            case 'th':
                $this->text(' ');
                $this->children($node);
                return;
            case 'h1':
            case 'h2':
            case 'h3':
            case 'h4':
            case 'h5':
            case 'h6':
                $this->flush();
                $this->inline($node, 'b', '<b>');
                $this->flush();
                return;
            case 'li':
                $this->flush();
                $this->prefix = $this->bullet($node);
                $this->children($node);
                $this->flush();
                $this->prefix = '';
                return;
            case 'pre':
            case 'blockquote':
                $counter = $tag === 'pre' ? 'pre' : 'quote';
                $this->flush();
                $this->$counter++;
                $this->children($node);
                $this->flush();
                $this->$counter--;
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

    private function text($str) {
        if (!$this->pre)
            $str = preg_replace('~\s+~u', ' ', $str);
        if (trim($str) === '') {
            if ($this->pre)
                $this->line .= $str;
            elseif ($this->line !== '' && substr($this->line, -1) !== ' ')
                $this->line .= ' ';
            return;
        }
        foreach (web_text_chunks($str, $this->limit) as $chunk) {
            if (strlen($this->line) + strlen($chunk) > $this->limit)
                $this->flush();
            $this->write(web_esc($chunk));
        }
    }

    // 写入内容前，先输出栈里还没输出的开始标签
    private function write($html) {
        foreach ($this->stack as $i => $item) {
            if (!$item['open']) {
                $this->line .= $item['html'];
                $this->stack[$i]['open'] = $this->stack[$i]['used'] = true;
            }
        }
        $this->line .= $html;
    }

    private function push($tag, $html) {
        $this->stack[] = array ('tag' => $tag, 'html' => $html, 'open' => false, 'used' => false);
    }

    private function pop() {
        $item = array_pop($this->stack);
        if ($item['open'])
            $this->line .= '</' . $item['tag'] . '>';
        return $item;
    }

    private function inside($tag) {
        foreach ($this->stack as $item) {
            if ($item['tag'] === $tag)
                return true;
        }
        return false;
    }

    private function inline(DOMElement $node, $tag, $html) {
        if ($this->inside($tag)) {
            $this->children($node);
            return;
        }
        $this->push($tag, $html);
        $this->children($node);
        $this->pop();
    }

    // 链接不能嵌套：链接里的图片先记下，链接结束后再输出
    private function link(DOMElement $node) {
        $url = web_absolute_url($node->getAttribute('href'), $this->base);
        if ($this->inside('a') || !preg_match('~^https?://~i', $url)) {
            $this->children($node);
            return;
        }
        $this->push('a', '<a href="' . web_read_link($url) . '">');
        $this->children($node);
        $item = end($this->stack);
        if (!$item['used']) {
            // 链接里没有文字：用 title 或图片的 alt 当文字；什么都没有的图标链接直接丢掉
            $img = $node->getElementsByTagName('img')->item(0);
            $label = trim(preg_replace('~\s+~u', ' ', $node->getAttribute('title') ?: ($img ? $img->getAttribute('alt') : '')));
            if ($label !== '' || $img)
                $this->write($label !== '' ? web_esc(mb_strimwidth($label, 0, 40, '…', 'UTF-8')) : '[链接]');
        }
        $this->pop();
        if ($this->pending !== '') {
            $pending = $this->pending;
            $this->pending = '';
            $this->write($pending);
        }
    }

    private function image(DOMElement $node) {
        $url = web_absolute_url($node->getAttribute('src'), $this->base);
        if (!preg_match('~^https?://~i', $url))
            return;
        $n = array_search($url, $this->images, true);
        if ($n === false) {
            $this->images[] = $url;
            $n = count($this->images) - 1;
        }
        $html = ' <a href="' . web_image_link($url) . '">[图' . ($n + 1) . ']</a> ';
        if ($this->inside('a'))
            $this->pending .= $html;
        else
            $this->write($html);
    }

    private function bullet(DOMElement $node) {
        $parent = $node->parentNode;
        if (!$parent instanceof DOMElement || strtolower($parent->nodeName) !== 'ol')
            return '· ';
        $items = array ();
        foreach ($parent->childNodes as $child) {
            if ($child instanceof DOMElement && strtolower($child->nodeName) === 'li')
                $items[] = $child;
        }
        $step = $parent->hasAttribute('reversed') ? -1 : 1;
        $start = trim($parent->getAttribute('start'));
        $n = is_numeric($start) ? (int) $start : ($step > 0 ? 1 : count($items));
        foreach ($items as $item) {
            $value = trim($item->getAttribute('value'));
            if (is_numeric($value))
                $n = (int) $value;
            if ($item === $node)
                break;
            $n += $step;
        }
        return $n . '. ';
    }

    // 结束当前段落：关闭已输出的行内标签，下一段有内容时再重新打开
    private function flush() {
        for ($i = count($this->stack) - 1; $i >= 0; $i--) {
            if ($this->stack[$i]['open']) {
                $this->line .= '</' . $this->stack[$i]['tag'] . '>';
                $this->stack[$i]['open'] = false;
            }
        }
        $line = $this->line . $this->pending;
        $this->line = $this->pending = '';
        $line = $this->pre ? rtrim($line) : preg_replace('~^(?:\s|<br/>)+|(?:\s|<br/>)+$~u', '', $line);
        if (trim(strip_tags($line)) === '')
            return;
        $line = $this->prefix . $line;
        $this->prefix = '';
        if ($this->pre)
            $this->blocks[] = '<pre>' . ltrim($line, "\r\n") . '</pre>';
        elseif ($this->quote)
            $this->blocks[] = '<div class="quote">' . $line . '</div>';
        else
            $this->blocks[] = '<p>' . $line . '</p>';
    }
}
