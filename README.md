# frogfind-johncms

给 JohnCMS 3.x 用的网页搜索和简化浏览模块，让老手机（塞班、S40、早期 Opera Mini、山寨机自带浏览器）也能搜索和阅读现代网站。

思路来自 Action Retro 的 [FrogFind](https://github.com/ActionRetro/FrogFind)：先搜索，再由服务器替手机抓取网页，提取正文，转成几 KB 的简单页面。在此基础上改成了 JohnCMS 模块：

- 套用 JohnCMS 的页面模板和登录状态，输出符合 XHTML Mobile
- 长文章自动分页，图片压缩成小图单独查看
- 自动识别 GBK、GB2312 等编码并转成 UTF-8
- 搜索源可替换，目前支持 DuckDuckGo、必应和自建的 SearXNG
- 禁止访问内网和本机地址，按用户限速，结果缓存

## 安装

要求 PHP 8.0 以上，开启 `curl`、`dom`、`mbstring`、`gd` 扩展。

1. 把本仓库的全部文件上传到 JohnCMS 根目录下的一个新目录，例如 `web/`
2. 确认 `web/cache/` 可写
3. 需要修改配置时，新建 `config.php`，只写要改的项，例如：

```php
<?php

return array (
    'engine' => 'searxng',
    'searxng_url' => 'http://127.0.0.1:8888'
);
```

4. 可选：在 `pages/mainmenu.php` 里加一行入口

```php
echo '<div class="menu"><a href="web/">网页搜索</a></div>';
```

`vendor/` 已经随仓库提交，服务器上不需要 Composer。

## 卸载

删除 `web/` 目录；如果加过首页入口，再删掉那一行。模块不建数据表，也不修改 JohnCMS 的其他文件。

## 配置

默认值见 `config.example.php`。

| 项 | 默认值 | 说明 |
|---|---|---|
| `engine` | `duckduckgo` | 搜索源：`duckduckgo`、`bing` 或 `searxng` |
| `region` | `cn-zh` | DuckDuckGo 的地区 |
| `bing_url` | `https://cn.bing.com` | 必应的地址 |
| `searxng_url` | 空 | SearXNG 地址，需要在 SearXNG 设置里开启 `json` 格式 |
| `language` | `zh-CN` | 必应和 SearXNG 的搜索语言 |
| `login_only` | `true` | 只对登录用户开放 |
| `rate_limit` | `30` | 每个用户每分钟最多抓取几次，`0` 为不限 |
| `allow_cidrs` | 空 | 放行的保留地址段。服务器用了 Clash 等代理的 fake-ip 模式时，域名都会解析到 `198.18.0.0/15`，需要在这里加上这一段 |
| `cache_ttl` | `1800` | 缓存秒数 |
| `timeout` | `10` | 抓取超时秒数 |
| `max_bytes` | `2097152` | 网页最大字节数 |
| `image_max_bytes` | `5242880` | 图片最大字节数 |
| `page_bytes` | `6000` | 每页正文大约多少字节 |
| `image_width` | `220` | 压缩后图片的最大宽度 |
| `image_quality` | `60` | 压缩后 JPEG 的质量 |
| `user_agent` | 桌面版 Chrome | 抓取时使用的 User-Agent |

DuckDuckGo 在中国大陆无法访问，并且经常把机房和代理的 IP 当成机器人拦截，这时请改用必应或 SearXNG。

使用 nginx 时 `.htaccess` 不生效，请自行禁止访问 `cache/` 和 `vendor/`：

```nginx
location ~ ^/web/(cache|vendor)/ { deny all; }
```

## 许可证

GPL-3.0，与 FrogFind 和 JohnCMS 相同。原 FrogFind 由 Action Retro 编写。
