# CFSM Plus 运维使用指南（A1）

已有 CFSM 服务器不需要重装探针。内置后台列出同一份主机清单，但 **监控、人工 SSH 和 MCP 授权互相独立**。本版本不需要 OneSSH 网关，也不提供 MCP 命令执行、文件访问、凭据托管、任务或记忆。前端运维面板暂为中文。

## 1. 准备站点

1. 使用此分支构建，保留现有的 `DB`、`ASSETS`、`API_SECRET`、`MetricsBroadcaster` 和 `v1` 迁移。新入口是 `src/worker.js`，另有 `OPS_TERMINAL` 绑定和 `v2` SQLite Durable Object 迁移。仓库 Wrangler 配置与部署工作流均包含这些设置。**不要把本地示例的 Worker 名称当成生产名称**，先核对 Worker、D1 ID、路由和环境。将变更推到 `main` 可能触发原仓库的部署工作流。
2. 给同一 Worker 绑定一个可信 HTTPS 域名，例如 `https://ops.example.org`。只用内置前端且从未加载第三方脚本时，可以用原域名。已使用主题、自定义脚本或第三方 Service Worker 的站点请使用全新独立域名，不要在旧域名上解锁。不要在可信域名通过代理、分析服务或 HTML 重写注入脚本。启用 Turnstile 时也要允许这个域名。
3. 先确认该域名的 `/admin` 能正常登录并显示服务器。请给 CFSM 管理员单独设置登录密码，不要继续把探针共享密钥当作登录密码。
4. 本地运行 `node scripts/hash-ops-password.js`，按提示两次输入独立的长随机口令（12–512 个字符，输入不回显）。工具仅输出带盐校验值，格式为 `pbkdf2_sha256$…`。不可复用探针密钥、管理员密码或 App 口令。不要把明文、校验值、SSH 私钥或 MCP 令牌放进仓库、日志、截图或聊天记录。
5. 在**目标 Worker** 设置以下两项，保存后访问 `https://ops.example.org/admin`。可在 Cloudflare 控制台配置，工作流的 `keep_vars` 保留服务端变量。使用本地 `.dev.vars` 时请用单引号包住包含 `$` 的校验值。

| 名称 | 类型 | 值 |
| --- | --- | --- |
| `OPS_ORIGIN` | 变量 | 唯一 HTTPS 来源，例如 `https://ops.example.org`。不含路径、末尾 `/`、通配符或多个域名；非默认端口必须保留。 |
| `OPS_PASSWORD_HASH` | **Secret** | 上一步输出的完整校验值，非口令明文。 |

默认不开放 `/ops/*` 和 `/mcp`。设定 `OPS_ORIGIN` 后，即便暂时移除口令，可信来源也只提供内置页面，不注入主题、预览、自定义脚本或外站 API 地址。其他来源继续使用原有监控页面，不开放运维。GitHub Pages 静态版不能承载这些接口。

## 2. 连接服务器

在可信后台用 **运维 · MCP** 或主机行的 **⚙** 解锁。首次尝试解锁时自动在原 D1 增加 `ops_*` 表，不更改 `servers` 字段。每个来源 IP 每分钟最多尝试 5 次；运维会话与当前管理员登录绑定，最长 30 分钟。关闭面板会断开当前终端，但不会锁定会话。离开时点 **锁定** 或退出后台。

1. 在目标服务器的可信控制台核对 SSH 主机公钥指纹，例如在使用 ED25519 主机密钥的 Linux 服务器执行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256`。取输出中完整的 `SHA256:…` 字段。应核对服务实际提供的密钥类型，不能用用户公钥或未经确认的网络返回值代替。
2. 设置明确的公网 IPv4、端口、登录用户名和指纹。只接受标准点分十进制的公网 IPv4；不支持域名、IPv6、私网、回环、保留网段、端口 25 或跳板。地址通过格式检查不代表从 Worker 一定可达。**不自动使用上报 IP**。保存配置会使旧票据和该主机的终端失效，不会改变探针。
3. 点主机行的 **>_**，核对用户名、地址和指纹后，临时输入 SSH 密码或未加密私钥。浏览器通过 WSS 把凭据送到可信 Worker/DO，由其在内存中处理；**不是浏览器到主机端到端直连**。SSH 主机验证通过后才向远端认证。凭据不写入运维数据库、DO 持久化存储或应用本地存储。不要在不信任的 Worker、终端设备或浏览器扩展下操作。

每张票据 30 秒、一次有效；每个运维会话最多 3 条连接。握手 15 秒超时，15 分钟无输入断开，单向未处理数据超过 1 MiB 断开。连接每 20 秒复查会话和配置，检查失败即关闭。断线、DO 重启或部署后需手动重连。指纹不符时先复核主机身份和换钥原因，不提供自动接受新指纹的按钮。

## 3. 给 MCP 客户端只授权监控读取

打开 **MCP 授权**，填写名称、有效期（1–90 天），勾选 1–32 台主机，点 **签发只读令牌**。不要求主机启用 SSH。完整令牌只显示一次，复制后存入客户端私有配置，并清理共享剪贴板。不同客户端的配置文件格式可能不同，通用要求为：

```text
Transport: Streamable HTTP（无状态，POST）
URL: https://ops.example.org/mcp
Authorization: Bearer <签发的令牌>
```

不要把令牌放到 URL。使用标准 MCP SDK 处理初始化和协议协商；不提供独立 GET 事件流。浏览器请求必须同源，非浏览器客户端可以省略 `Origin`。请求体上限 64 KiB。令牌过期或撤销后下次请求返回 401。

| 工具 | 返回内容 |
| --- | --- |
| `hosts_list` | 仅获授权的主机；`name` 是稳定的 CFSM ID，`display_name` 为显示名。 |
| `host_status` | 传入 `host` = 上面的 `name`。返回 D1 最近的探针样本、毫秒时间戳、CPU、内存、磁盘和可用的负载数据。没有样本时 `no_data=true`；`fresh:true` 不支持。 |
| `monitor_overview` | 仅授权范围的 `total`、`online`、`offline`、`no_data`、`unavailable`（历史范围异常）。5 分钟以内有上报算在线，不表示 SSH 可用。 |

查询覆盖现有历史表和轮转后仍保留的上一张表。按服务器 ID 和分区同时匹配，允许首条采样比主机登记时间早 60 秒。明显超出范围的采样不计入结果。

按主机 ID 授权，重名不混用，改名不丢失。删除主机级联移除运维配置及该主机的授权，重新导入同 ID 不恢复。解除 SSH 绑定不等于撤销 MCP 授权；锁定面板、退出管理员或轮换运维口令也**不撤销独立 MCP 令牌**。请在列表中单独撤销不再使用的客户端。

## 4. 审计、停用与验证

**审计**显示最近 50 条事件。只记录主体、事件、主机 ID、结果、时间和事件 ID，不记录终端会话内容、请求原文或凭据。每小时分批清理 30 天前的审计。CFSM 普通导出不包含运维表；完整 D1 备份仍含敏感配置，应限制访问。

停用时先撤销不再信任的客户端、锁定运维，再移除 `OPS_PASSWORD_HASH`，保留 `OPS_ORIGIN` 以维持页面隔离。重新启用前检查未过期授权；短暂停用不等于永久吊销。回退时保留已应用的 DO 迁移和 D1 数据，不要删除监控表或重置探针。

本地验证建议使用 Node.js 22.13+ 或 24，在项目目录运行：

```sh
npm ci
npm run test:all
npm run build:frontend
npx wrangler deploy --dry-run --outdir .wrangler/ops-dry-run
```

`npm run test:ops` 使用临时 D1、workerd、MCP SDK 客户端和只监听本机的 SSH 测试服务。要重测已打包 Worker，在运行 `node --test test/ops-runtime.test.js` 时设置 `CFSM_WORKER_BUNDLE=.wrangler/ops-dry-run/worker.js`。本地测试不能代表云端 TCP 可达性、实际配额或持续成本。上线前应在隔离站点验证真实域名及证书、旧探针上报、WebSocket、SSH 指纹与断连、MCP 客户端授权隔离和撤销，然后核对 Worker CPU、DO 时长和 D1 读写量。

## 来源与许可

基于 [CF-Server-Monitor](https://github.com/huilang-me/CF-Server-Monitor) 的 MIT 代码。通过 npm 固定使用 [CloudSSH](https://github.com/newbietan/CloudSSH) 提交 `3341fd76e58743cbd5ccf2976e685ce5630d6840` 的 SSH 会话模块；不修改其源码，另写 Worker 入口、连接约束、授权及前端适配。保留上游 [NOTICE](../public/licenses/cloudssh/NOTICE.txt) 和 [Apache-2.0 许可证](../public/licenses/cloudssh/LICENSE.txt)。[OneSSH](https://github.com/Lynricsy/OneSSH) 仅作工具语义参考，本版未复制 Go 源码，亦非完整兼容实现。
