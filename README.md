# script-roles

面向 **Loon**（同时兼容 Surge / Shadowrocket / Egern）的 **Apple 全生态精细分流规则集**。

核心设计目标：
- **解决公司网络拦截 / HTTPS 审计导致的 Apple Music 报错**（如 `There was a temporary problem completing your request.`）与推送延迟；
- **按 12 个业务模块精细拆分**，支持为 APNs、Music、News、TV+、AI、App Store、云上贵州、iCloud 等分别指定不同出口；
- **`Apple News` 与 `Apple Intelligence` 严格分离**，零域名重叠；
- **全量校验防踩坑**：自动检查语法、跨组重复、前序后缀覆盖后序规则，以及 `IP-CIDR` / `IP-CIDR6` 的 `no-resolve`。

---

## 模块总览（严格按 `01` → `12` 顺序匹配）

| 顺序 | 文件 | 涵盖业务 | 建议策略 |
| :---: | :--- | :--- | :--- |
| 01 | `rules/01_Apple_APNs.list` | APNs 推送（`*.push.apple.com` + TCP 5223/2197 + 专用网段） | `🏢 公司网自动`（平时直连，公司封 5223 时切代理） |
| 02 | `rules/02_Apple_Music.list` | Apple Music API / 无损与空间音频流 / MV / 电台 / Shazam | `🏢 公司网自动` 或固定代理 |
| 03 | `rules/03_Apple_News.list` | Apple News / News+（与 AI 严格分离） | 锁区解锁节点（美/英/加/澳） |
| 04 | `rules/04_Apple_TV.list` | Apple TV+ 视频流与目录 API | 账号对应地区代理节点 |
| 05 | `rules/05_Apple_AI_Relay.list` | Apple Intelligence / Siri / PCC / iCloud Private Relay | 支持 AI 的地区节点（如美国） |
| 06 | `rules/06_Apple_AppStore.list` | App Store / iTunes Store / TestFlight / 播客 / 图书 / 开发者 | `🏢 公司网自动` 或直连 |
| 07 | `rules/07_Apple_iCloud_CN.list` | iCloud 中国大陆（云上贵州 `icloud.com.cn` / `apzones.com`） | **`DIRECT`**（强烈建议直连防风控） |
| 08 | `rules/08_Apple_iCloud.list` | iCloud 通用与国际云服务（Drive / Photos / CloudKit / Find My） | 国区选 `🏢 公司网自动`，外区选稳定节点 |
| 09 | `rules/09_Apple_Account_Pay.list` | Apple Account 登录认证 / iMessage / FaceTime / Apple Pay | 固定稳定出口（避免频繁跳节点） |
| 10 | `rules/10_Apple_Maps_Weather.list` | Apple 地图 / 定位（`ls.apple.com`）/ Apple Weather | 直连或按需切代理 |
| 11 | `rules/11_Apple_System_CDN.list` | OTA 系统更新 / 激活 / OCSP 证书 / 企业签名 / `mzstatic` 等共享 CDN | `🏢 公司网自动`（防止公司封封面图/证书） |
| 12 | `rules/12_Apple_Common.list` | 其余 `*.apple.com` 与 `17.0.0.0/8` / Apple IPv6 全局兜底 | `🏢 公司网自动` 或直连 |

> **关键顺序说明**：
> - `02_Apple_Music` 与 `04_Apple_TV` 已提前精准剥离各自的 `itunes.apple.com` 子域，因此必须位于 `06_Apple_AppStore` 之前。
> - `05_Apple_AI_Relay` 优先匹配 `mask*.icloud.com` 与 `gspe1-ssl.ls.apple.com`，因此必须位于 `08_Apple_iCloud` 和 `10_Apple_Maps_Weather` 之前。
> - `03_Apple_News` 与 `05_Apple_AI_Relay` 保持严格解耦、无重叠域名。
> - `12_Apple_Common` 必须放在所有 Apple 规则最后，且整个 Apple 分组应放在 `GEOIP,CN` 与 `FINAL` 之前。

> **⚠️ 重要避坑：检查 Loon `[General]` 的 `real-ip` 配置**
> 很多现成配置会默认写 `real-ip = *.apple.com,*.icloud.com,...`。如果保留通配符 `*.apple.com`，Loon 会对所有 Apple 域名禁用 Fake-IP 并用国内 DNS 解析出国内 CDN IP（阿里云/金山云/网宿），导致 macOS/iOS 的 HTTP/3（QUIC/UDP 443）和 CNAME 跳转直接落入 `GEOIP,CN -> DIRECT` 被公司网络拦截。
>
> **建议改为只保留极少数系统域名**：
> ```ini
> real-ip = captive.apple.com,time.apple.com,time-ios.apple.com,time-macos.apple.com,time.asia.apple.com,*.push.apple.com,*.icloud.com.cn,msftconnecttest.com,msftncsi.com
> ```

---

## 使用方式

### 方式 A：本地 / Private 仓库阶段（推荐先这样用）

由于仓库目前为本地或私有（private），Loon 的 `[Remote Rule]` 无法直接拉取无鉴权的私有 GitHub Raw 链接，你可以直接一键导出标准 Loon 内联 `[Rule]` 片段：

```bash
python3 scripts/export_local_rules.py --output dist/loon-local-rules.conf
```

1. 先将 `examples/loon-apple-example.conf` 中的 `[Proxy Group]` 片段复制到你的 Loon 配置中，并把 `"Company-WiFi"` 替换为公司真实 Wi-Fi 名称；
2. 再将生成的 `dist/loon-local-rules.conf` 内容粘贴到 Loon 配置的 `[Rule]` 顶部即可立即生效。

### 方式 B：通过 GitHub 远程订阅

1. 如果将 `script-roles` 改为 **Public**，直接把 `examples/loon-apple-example.conf` 里的 `[Remote Rule]` 粘贴到 Loon 配置即可。
2. 如果仓库保持 **Private**，由于 `raw.githubusercontent.com` 不允许无鉴权拉取私有仓库，可选以下任一方式：
   - **快速临时验证**：在 GitHub 网页打开对应 `.list` 文件并点击 **Raw** 按钮，复制地址栏带临时 `?token=...` 的链接（有效期较短，仅适合快速测试）；
   - **长期私有订阅**：在 Loon 中配置私有仓库鉴权插件（对 `raw.githubusercontent.com/Auraxc/script-roles` 注入 `Authorization: token <PAT>` 请求头），或使用 Cloudflare Worker 反代转发。切勿将真实 Token 提交到任何仓库。

---

## 本地维护与校验

每次修改或增补 `rules/*.list` 后，运行校验脚本确保零语法错误、零重复、零顺序覆盖：

```bash
python3 scripts/validate.py
```

### 推送命令参考

```bash
git push origin main
```
