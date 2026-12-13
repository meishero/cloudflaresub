<h1 align="center">
  <img src="./public/icons/auto.svg" alt="CloudflareSub Logo" height="40" align="absmiddle" /> CloudflareSub
</h1>

<p align="center"><em>一个轻量化的优选IP订阅器</em></p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-2ea44f" alt="License MIT" />
  <img src="https://img.shields.io/badge/platform-Windows-0078D6" alt="Windows" />
  <img src="https://img.shields.io/badge/platform-macOS-111111" alt="macOS" />
  <img src="https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black" alt="Linux" />
  <img src="https://img.shields.io/badge/runtime-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/status-active-00C853" alt="Status Active" />
</p>

## 功能特性

- 支持 `vmess`、`vless`、`trojan` 节点解析
- 支持 ECH：节点链接里的 `ech=`（Xray 的 `echConfigList`）会保留——raw/v2rayN 订阅原样回写 `ech=`；Clash 输出 `ech-opts.config`（base64）。`ech` 写成 `域名+DoH地址` 时，服务端会按该 DoH 查询域名的 HTTPS(65) 记录、把其中的 ECHConfig 编码成 base64 填进 `config`，客户端不需要自己查 DNS（查不到时才退回 `query-server-name`）
- 支持 Base64 订阅文本自动展开
- 支持 `host[:port][#remark]` 格式的优选地址
- 支持在优选地址栏直接填 `http(s)` 列表 URL（含 GitHub raw/blob 链接），自动拉取展开并跳过 `#` 注释行、按 `IP:端口` 去重
- 支持在优选地址栏填 `http(s)` 链接：内容会自动识别——是地址列表就原样使用；是**节点订阅**（`vless`/`vmess`/`trojan` 等，含 base64）就把其中的 **IP/域名、端口、备注** 抠出来，变成 `IP:端口#备注` 与手写地址等价处理，再和节点链接组装
- 配置保存在 Workers KV，订阅链接固定为 `/sub/default`，反复保存也不会变化
- 每次读取订阅都按保存的配置实时展开列表，列表更新后自动生效（5 分钟缓存，`&refresh=1` 可强制刷新）
- 面板打开时自动回显上次保存的配置
- 后台入口只有 `/admin`：打开后弹出密码框，输入 Worker 变量 `PASSWORD` 的值即可进入面板（登录状态保持 7 天，可主动退出）
- 密码错误返回 401 并提示重试；除 `/admin` 与订阅链接以外的任意路径，统一返回 nginx 默认欢迎页作为伪装
- 订阅链接用 `?token=<SUB_ACCESS_TOKEN>` 鉴权，客户端不需要登录；兼容旧的 `/<PASSWORD>/sub/default` 地址
- 兼容历史 `/sub/:id?token=` 随机短链
- 支持导出：Raw（Base64）/ Clash（YAML）/ Surge（文本）
- Clash 导出会完整保留传输层与 TLS 参数：`ws` 的 `path`/`Host`、`xhttp` 的 `path`/`host`/`mode`/`x-padding-bytes`/`reuse-settings`（对应链接里的 `extra.xmux`），以及 `alpn`、`client-fingerprint`（`fp`）、`flow`、`encryption`

## 项目结构

```text
cloudflaresub/
├─ src/
│  ├─ worker.js      # Worker 入口（API + 订阅输出）
│  └─ core.js        # 解析/渲染核心函数（测试使用）
├─ public/           # 前端静态资源
├─ tests/smoke.mjs   # Smoke test
├─ wrangler.toml
└─ package.json
```

## 快速开始（Cloudflare 网页端）
```text
视频部署流程：https://youtu.be/E5PI0LsQ43M
```
下面按 Cloudflare Dashboard 流程操作，尽量不依赖命令行。

### 1) 准备代码

- 把本项目代码放到本地（你现在已经有）
- 确认 `wrangler.toml` 中 `name`、`main`、`assets` 路径与项目一致

### 2) 在 Dashboard 创建 Worker

- 打开 Cloudflare Dashboard
- 进入 `Workers & Pages`
- 点击 `Create application` -> `Create Worker`
- 先创建一个 Worker（用于初始化项目）

### 3) 绑定到 GitHub 仓库（推荐）

- 在 `Workers & Pages` 点击 `Create` -> `Import a repository`
- 授权 GitHub，并选择仓库 `InfiCheesy/cloudflaresub`
- 构建设置建议：
  - Framework preset: `None`
  - Build command: 留空
  - Build output directory: 留空
- 保存并开始部署

说明：这个项目是 Worker 项目，入口在 `src/worker.js`，静态资源在 `public/`。

### 4) 创建 KV Namespace

- 进入 `Storage & Databases` -> `KV`
- 点击 `Create namespace`
- 名称建议：`SUB_STORE`

### 5) 给 Worker 绑定 KV

- 回到 Worker 项目页面
- 进入 `Settings` -> `Bindings`
- 点击 `Add binding`，类型选择 `KV namespace`
- Variable name 填：`SUB_STORE`
- Namespace 选择上一步创建的 KV
- 保存并重新部署

### 6) 配置登录密码与订阅 token

- 在 Worker 项目中进入 `Settings` -> `Variables and Secrets`
- 添加：
  - Key: `PASSWORD`
  - Value: 你的面板登录密码（建议直接用浏览器随机生成的强密码，或 8 位以上字母数字）
- 建议同时添加：
  - Key: `SUB_ACCESS_TOKEN`
  - Value: 一长串随机字符串（订阅链接里的 `token` 就是它）
- 保存后重新部署

说明：
- 只有 `https://<域名>/admin` 会弹出登录框，登录成功才进入面板
- 登录态是 `PASSWORD` 参与签名的 Cookie，改 `PASSWORD` 会让所有已登录设备立即失效
- 访问 `/` 或其他任意路径都返回 nginx 默认欢迎页，不暴露服务存在
- 订阅链接是 `https://<域名>/sub/default?token=<SUB_ACCESS_TOKEN>&target=...`，客户端直接填这条即可
- 没配 `SUB_ACCESS_TOKEN` 时，会用 `PASSWORD` 派生一个 token，链接同样可用

### 7) 验证线上服务

- 打开 `https://<域名>/admin`，输入 `PASSWORD` 后应看到前端表单
- 在页面输入节点和优选地址，点击“保存并生成”
- 固定链接格式：
  - `https://<域名>/sub/default?token=<TOKEN>&target=raw`
  - `https://<域名>/sub/default?token=<TOKEN>&target=clash`
  - `https://<域名>/sub/default?token=<TOKEN>&target=surge`

### 8) 后续更新代码

- 如果你使用 GitHub 自动部署：直接 push 到对应分支，Cloudflare 会自动重新部署
- 如果你不用 GitHub 自动部署：可在 Dashboard 在线编辑器中修改后手动部署

## API 说明

所有接口都在 `/admin` 下，需要携带登录后的 Cookie（浏览器会自动带），未登录返回 401。

### `POST /admin/api/generate`

保存配置，返回固定订阅链接。

请求体示例：

```json
{
  "nodeLinks": "vmess://...\nvless://...",
  "preferredIps": "104.16.1.2#HK\n104.17.2.3:2053#US",
  "namePrefix": "CF",
  "keepOriginalHost": true
}
```

字段说明：
- `nodeLinks`: 多行节点链接
- `preferredIps`: 多行优选地址，格式 `host[:port][#remark]`；也可以填 `http(s)` 链接，服务端拉取后自动识别内容（忽略 `#` 开头的整行注释，并按 `IP:端口` 去重）
  - 内容是**地址列表**：直接按 `host[:port][#remark]` 使用
  - 内容是**节点订阅**（`vless`/`vmess`/`trojan` 等明文或 base64）：只抠出每个节点的 **IP/域名、端口、备注**，变成等价的 `IP:端口#备注`，协议/path/SNI 等一律用自己的节点，例如 `https://58807.cc.cd/sub?uuid=...&type=ws`
  - 拉回来的地址与手写地址统一按 `server:端口` 去重；节点名沿用订阅里的备注，重名会自动加序号
  - 也可以在优选栏直接粘一条节点链接，同样只取它的地址与端口
  - **端口规则**：地址行写了 `:端口` 就用该端口；**不写端口一律落到 443**（CF 边缘 443 恒可用），节点链接里的原端口会被覆盖。若节点是非 Cloudflare 的自建机且不在 443 监听，需在地址行显式写回它的端口
- `namePrefix`: 节点名附加前缀
- `keepOriginalHost`: 是否保留原始 Host/SNI（默认 `true`）

返回示例（节选）：

```json
{
  "ok": true,
  "fixed": true,
  "urls": {
    "auto": "https://<worker>/sub/default?token=...",
    "raw": "https://<worker>/sub/default?token=...&target=raw",
    "clash": "https://<worker>/sub/default?token=...&target=clash",
    "surge": "https://<worker>/sub/default?token=...&target=surge"
  }
}
```

### `GET /admin/api/config`

回显已保存的配置，用于面板刷新后恢复输入内容。

### `GET /sub/:id`

需要 `?token=<SUB_ACCESS_TOKEN>`，或带上有效的登录 Cookie；两者都没有时返回 nginx 伪装页。

`id` 为 `default` 时，按保存的配置**实时生成**；`id` 为历史随机短链时，读取旧的快照记录。

按 `target` 返回订阅内容：
- `target=raw`（默认）
- `target=clash`
- `target=surge`

示例：

```bash
curl "https://<worker>/sub/default?target=clash&token=<SUB_ACCESS_TOKEN>"
```

## 前端页面

`/admin`（登录后）提供网页表单（来自 `public/`）：
- 粘贴节点链接
- 粘贴优选 IP / 域名
- 生成并展示各客户端订阅链接
- 一键复制 / 生成二维码


## 注意事项

- `src/worker.js` 当前是 KV 配置方案：KV 只存原始输入，订阅内容在每次请求时实时生成
- 配置永久保存（无 TTL），订阅链接固定为 `/sub/default`
- Surge 导出当前仅包含 `vmess` / `trojan`；`vless` 节点在 Surge 订阅里会显示为空，属正常现象
- 列表内容在 Worker 实例内缓存 5 分钟；想立刻拿到最新列表，在订阅链接后加 `&refresh=1`
- 历史 `/sub/:id` 随机短链仍可读取（需带 `SUB_ACCESS_TOKEN`）；其中“URL 被当成 server”的旧记录会自动重新展开
- 面板鉴权在 Worker 内部完成：Cookie 值是 `过期时间 + HMAC-SHA256(PASSWORD)`，不依赖 KV 存会话；改 `PASSWORD` 即让所有登录态失效
- `wrangler.toml` 的 `run_worker_first` 必须为 `true`，否则 `/admin` 与伪装逻辑会被静态资源兜底绕过
- 旧地址 `/<PASSWORD>/sub/default` 仍可用（只放行订阅，不放行面板），方便已导入的客户端继续工作
- 列表 URL 只发起 `http(s)` 请求，10 秒超时、最大 2MB

## License

MIT
