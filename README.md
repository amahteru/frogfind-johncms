# FrogFind for JohnCMS (老手机网页搜索模块)

给 JohnCMS 3.x 用的网页搜索和简化浏览模块，让塞班、S40、早期 Opera Mini 等老手机也能搜索和阅读现代网站。基于 Action Retro 的 [FrogFind](https://github.com/ActionRetro/FrogFind) 改写。

## 功能

- **简化浏览**：由服务器抓取网页并提取正文，转成几 KB 的 XHTML Mobile 页面，套用 JohnCMS 的页面模板和登录状态。
- **分页与图片**：长文章自动分页，图片压缩成小图单独查看。
- **编码转换**：自动识别 GBK、GB2312 等编码并转成 UTF-8。
- **多搜索源**：支持 DuckDuckGo、必应和自建的 SearXNG。
- **安全限制**：禁止访问内网和本机地址，按用户限速，结果缓存。

## 安装

要求 PHP 8.0 以上，开启 `curl`、`dom`、`mbstring`、`gd` 扩展。`vendor/` 已随仓库提交，服务器上不需要 Composer。

1. 把本仓库的全部文件上传到 JohnCMS 根目录下的一个新目录，例如 `web/`。
2. 确认 `web/cache/` 可写。
3. 可选：在 `pages/mainmenu.php` 里加一行入口。

```php
echo '<div class="menu"><a href="web/">网页搜索</a></div>';
```

使用 nginx 时 `.htaccess` 不生效，需要自行禁止访问 `cache/` 和 `vendor/`：

```nginx
location ~ ^/web/(cache|vendor)/ { deny all; }
```

模块不建数据表，也不修改 JohnCMS 的其他文件。卸载时删除 `web/` 目录和首页入口即可。

## 配置

新建 `config.php`，只写要改的项：

```php
<?php

return array (
    'engine' => 'searxng',
    'searxng_url' => 'http://127.0.0.1:8888'
);
```

| 项 | 默认值 | 说明 |
|---|---|---|
| `engine` | `duckduckgo` | 搜索源：`duckduckgo`、`bing` 或 `searxng` |
| `region` | `cn-zh` | DuckDuckGo 的地区 |
| `bing_url` | `https://cn.bing.com` | 必应的地址 |
| `searxng_url` | 空 | SearXNG 地址，需要在 SearXNG 设置里开启 `json` 格式 |
| `language` | `zh-CN` | 必应和 SearXNG 的搜索语言 |
| `login_only` | `true` | 只对登录用户开放 |
| `rate_limit` | `30` | 每个用户每分钟最多抓取几次，`0` 为不限 |
| `allow_cidrs` | 空 | 放行的保留地址段。服务器用了 Clash 等代理的 fake-ip 模式时，需要加上 `198.18.0.0/15` |
| `cache_ttl` | `1800` | 缓存秒数 |
| `page_bytes` | `6000` | 每页正文大约多少字节 |
| `image_width` | `220` | 压缩后图片的最大宽度 |

超时、大小上限、User-Agent 等其余项见 `config.example.php`。

DuckDuckGo 在中国大陆无法访问，并且经常拦截机房和代理的 IP，这时请改用必应或 SearXNG。

## 协议

本项目采用 [GNU GPL v3.0 许可证](./LICENSE) 开源，与 FrogFind 和 JohnCMS 相同。
