# DomainWatch — 域名公开资产监控台

纯基于公开协议与免费公开查询接口构建的域名监控面板，无需任何 API Key，**同时支持本地 Node.js 运行与直接部署到 Cloudflare Workers**。

## 部署到 Cloudflare Workers（推荐）

本项目已内置 [wrangler.jsonc](wrangler.jsonc) 与 Worker 入口 [src/worker.js](src/worker.js)，通过 Cloudflare Workers + Static Assets 统一托管前端页面与 `/api/*` 后端接口：

1. 编辑根目录的 `domains.json`，填入你要监控的域名。
2. 登录 Cloudflare（如尚未登录）：
   ```bash
   npx wrangler login
   ```
3. 一键部署（无需额外配置即可使用 Cloudflare Cache API 缓存扫描结果）：
   ```bash
   npm run deploy
   # 或直接运行: wrangler deploy
   ```
4. 本地使用 Cloudflare 运行时预览调试：
   ```bash
   npm run dev
   # 或直接运行: wrangler dev
   ```

> **可选增强（KV 持久化 + 在线编辑 + 定时巡检）**：
> - 如希望在网页端直接增删 `domains.json` 并跨边缘节点持久化缓存，可执行 `npx wrangler kv namespace create DOMAIN_CACHE`，然后将返回的 `id` 取消注释并填入 `wrangler.jsonc` 中的 `kv_namespaces`。
> - 如希望后台定时自动刷新缓存，可取消 `wrangler.jsonc` 中 `triggers.crons` 的注释。
> - 也支持将仓库关联到 Cloudflare Dashboard（Workers Builds），每次修改 `domains.json` 推送 Git 即可自动重新部署。

## 本地 Node.js 运行

```bash
node server.js
# 或
npm start
```

启动后访问 `http://127.0.0.1:3456`。

## 独立配置文件：`domains.json`

所有监控域名均保存在根目录的 `domains.json` 中，支持纯域名字符串或带备注/标签的对象混用：

```json
{
  "refreshIntervalMinutes": 60,
  "alertThresholds": {
    "domainExpiryDays": 30,
    "sslExpiryDays": 14
  },
  "domains": [
    {
      "domain": "github.com",
      "name": "GitHub",
      "tags": ["示例", "代码托管"],
      "notes": "可附带自定义名称、标签和备注"
    },
    "example.com"
  ]
}
```

## 采集的公开信息维度

1. **域名注册信息 (RDAP + WHOIS)**：通过 IANA RDAP Bootstrap 自动定位权威 RDAP 服务器；不支持 RDAP 的后缀在 Node.js 中回退本机 `whois`，在 Cloudflare Workers 中通过 `cloudflare:sockets` 直连 TCP 43 端口 WHOIS 服务器。
2. **SSL / TLS 证书检测**：Node.js 下直连 443 端口（SNI）读取完整信任链；Cloudflare Workers 下通过 `networkcalc.com` 公开 TLS 检查接口与 HTTPS 握手校验获取证书详情、有效期及 SAN 列表。
3. **证书透明度子域名发现 (CT Logs)**：通过 `crt.sh`（自动回退 `CertSpotter` / `HackerTarget`）查询域名下曾签发的证书，提取并去重公开子域名及近期证书签发历史。
4. **公共 DNS 解析与邮件安全 (DoH)**：通过 Cloudflare / Google DoH 查询 `A`、`AAAA`、`CNAME`、`MX`、`NS`、`TXT`、`CAA`、`SOA`、`DS` 与 `_dmarc` 记录，并评估 `SPF`、`DMARC`、`CAA`、`DNSSEC` 与 `IPv6` 配置。
5. **HTTP 探测与安全头**：检测可达性、状态码、响应延迟、重定向链、`HTTP -> HTTPS` 自动跳转、`Server` 头、页面标题以及 `HSTS`、`CSP`、`X-Frame-Options`、`X-Content-Type-Options`、`Referrer-Policy`。
6. **IP 归属地、公开文件与历史存档**：查询解析 IP 的国家/城市、ASN 与运营商信息（`ipwho.is` / `ipinfo.io`），检查 `robots.txt` 与 `.well-known/security.txt`，并查询 Internet Archive Wayback Machine 最新网页快照。
