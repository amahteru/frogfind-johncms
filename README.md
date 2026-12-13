# FrogFind for JohnCMS

给 JohnCMS 3.x 用的网页搜索和简化浏览模块，基于 Action Retro 的 [FrogFind](https://github.com/ActionRetro/FrogFind) 改写。

## 功能

- **简化浏览**：由服务器抓取网页并提取正文，转成几 KB 的 XHTML Mobile 页面，长文自动分页，图片压缩成小图。
- **网页搜索**：搜索结果来自必应国际版。
- **安全限制**：禁止访问内网和本机地址，按用户限速。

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
    'rate_limit' => 60,
    'page_bytes' => 4000
);
```

| 项 | 默认值 | 说明 |
|---|---|---|
| `language` | `zh-CN` | 必应的搜索语言 |
| `login_only` | `true` | 只对登录用户开放 |
| `rate_limit` | `30` | 每个用户每分钟最多抓取几次，`0` 为不限 |
| `cache_ttl` | `1800` | 缓存秒数 |
| `page_bytes` | `6000` | 每页正文大约多少字节 |
| `image_width` | `220` | 压缩后图片的最大宽度 |

超时、大小上限、User-Agent 等其余项见 `config.example.php`。

服务器需要放在中国大陆以外：在大陆访问必应会被转到 `cn.bing.com`，返回的结果与搜索词无关，翻页也无效。服务器的 DNS 不能是 fake-ip 模式，否则所有域名都解析到保留地址，网页会无法打开。

模块同时支持 IPv4 和 IPv6：域名的所有 A 和 AAAA 地址都会检查，连接时由 curl 选择能连上的地址。

## 协议

本项目采用 [GNU GPL v3.0 许可证](./LICENSE) 开源，与 FrogFind 和 JohnCMS 相同。
