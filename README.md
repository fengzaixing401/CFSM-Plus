<h1 align="center">CFSM Plus</h1>

<p align="center">在 Cloudflare 上集中监控多台服务器，通过浏览器或 MCP 客户端按权限运维。</p>

<p align="center"><a href="./README.md">简体中文</a> | <a href="./README-en.md">English</a></p>

<p align="center">
  <a href="./version.json"><img src="https://img.shields.io/badge/CFSM%20Plus-2.9.0-F59E0B?style=flat-square" alt="CFSM Plus 2.9.0"></a>
  <a href="./wrangler.toml"><img src="https://img.shields.io/badge/Cloudflare-Workers-4B5563?style=flat-square" alt="Cloudflare Workers"></a>
  <a href="./package.json"><img src="https://img.shields.io/badge/Node.js-22.13%2B-3776AB?style=flat-square" alt="Node.js 22.13+"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="MIT License"></a>
</p>

## 项目简介

CFSM Plus 基于 [CF-Server-Monitor](https://github.com/huilang-me/CF-Server-Monitor) 二次开发，保留原有监控探针、历史图表、通知告警和主题系统，新增 WebSSH、SFTP 和面向 AI Agent 的 [MCP 运维服务](./docs/operations.md)。

**监控不需要 SSH。** 探针负责上报指标，不接收远程命令。需要排查问题时，Worker 独立连接你配置的 SSH 服务，无需重新安装探针或额外部署网关。

已有站点可直接看[快速开始](#快速开始)；想先试用面板，可用[本地模拟数据](#本地开发与测试)，无需创建云端数据库。

## 项目亮点

| 你想做什么 | 面板提供的能力 |
| --- | --- |
| 找出异常主机 | 在列表、图表或地图查看在线状态，进入详情对照历史指标 |
| 跟踪网络质量 | 查看实时网速、月度流量、延迟和丢包率 |
| 减少空闲上报 | 支持动态间隔的 WSS 探针在无人订阅时降低上报频率 |
| 从浏览器排障 | 使用 WebSSH 终端，或通过 SFTP 浏览目录、上传和下载文件 |
| 让 AI Agent 协助运维 | 按主机授予监控、文件或命令权限，按客户端撤销令牌并查看审计记录 |

## 快速部署

### 使用 Workers Builds 更新已有站点

**此流程用于更新已有的 `cfsm-plus` Worker，不会初始化空站点。** 你需要能管理该 Worker 的 Cloudflare 账户和可连接项目仓库的 GitHub 账户。先确认当前有且只有一个版本承载 100% 流量，且该版本已绑定 D1（`DB`）和运行时 Secret `API_SECRET`。

1. 在 [Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages) 选择已有的 `cfsm-plus`，进入「设置 → 构建」，连接 GitHub 仓库。
2. 按下表配置 [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/)，保留开发依赖，关闭非生产分支预览构建。

| 设置 | 值 |
| --- | --- |
| 生产分支 | `main` |
| 根目录 | `/` |
| 构建命令 | `npm run build:workers` |
| 部署命令 | `npm run deploy:workers` |

构建先运行完整测试，再生成前端资源。[部署脚本](./scripts/deploy-worker.js) 在 Workers Builds 中只允许 `main` 发布，并复用当前版本的 D1 数据库 ID。分流发布、绑定缺失或无法读取配置时，脚本会停止。不要改用裸 `wrangler deploy` 跳过检查。

### 部署后核对

在 Cloudflare 确认生效版本对应预期提交，访问 `/api/config` 查看版本号，再打开 `/admin` 验证登录。[wrangler.toml](./wrangler.toml) 声明了以下资源：

| 绑定或触发器 | 用途 |
| --- | --- |
| `DB` | D1：服务器、设置、历史指标和运维数据 |
| `ASSETS` | `dist` 中的前端资源 |
| `METRICS_BROADCASTER` | `MetricsBroadcaster`：实时指标与 WebSocket 广播 |
| `OPS_TERMINAL` | `OpsTerminal`：浏览器终端和文件连接 |
| `*/1 * * * *` | 每分钟检测；UTC 整点由 Worker 同时调度维护任务，无需第二个 Cron |

## 快速开始

### 1. 登录管理后台

打开 Worker 域名下的 `/admin`。未自定义登录信息时，用户名为 `admin`，初始密码为 `API_SECRET` 的值。请先设置独立管理员密码，退出后重新登录。探针仍使用原上报密钥。

### 2. 接入第一台服务器

1. 在「服务器管理」填写名称，点击「添加服务器」。
2. 在该服务器行复制安装命令，选择目标系统和探针版本。
3. 在目标服务器执行命令。命令含上报凭据，请勿公开分享。
4. 等待首次上报，返回首页查看在线状态、CPU、内存和网络速度。点击主机查看历史曲线。

批量接入可在站点设置中开启自动发现。安装、升级和卸载步骤见 [Go 探针文档](https://github.com/huilang-me/cfsm-agent)。

### 3. 选择运维方式（可选）

仅查看监控数据可跳过此步。打开「运维 · MCP」后，可直接为 MCP 客户端签发只读监控令牌。要使用终端或文件管理，请先在可信页面配置 SSH 账号，并通过独立渠道核对主机指纹。

## 监控与告警

- **资源与流量**：查看 CPU、GPU、内存、交换分区、磁盘 IO、系统负载、进程数、TCP/UDP 连接数和月度流量。
- **网络质量**：按探测节点对照延迟和丢包率，结合历史图表判断异常发生的时间。
- **通知**：配置离线与恢复、资源负载、月度流量阈值和到期提醒。可通过 SMTP 邮件或自定义 Webhook 等渠道发送，保存前建议先发测试通知。
- **展示**：支持条形图、环形图、表格、地图、多语言、第三方主题和多 Worker 聚合。GitHub Pages 仅提供静态前台，不能承载运维接口。

### 实时速度多久更新一次？

启用 Agent WSS 且探针支持动态间隔提示时，服务端根据是否有前端实时订阅，建议探针何时再次上报。一个或多个订阅者使用相同的间隔。

| 场景 | 上报间隔 |
| --- | --- |
| WSS 有实时订阅 | `wss_report_interval`，默认 2 秒，可选 1–5 秒 |
| WSS 无实时订阅 | `report_interval` 与 60 秒中的较大值 |
| HTTP 普通上报 | `report_interval`，默认 60 秒，可选 30、60、120 或 180 秒 |

这是上报频率，不是本地采样频率。WSS 首次成功上报后，D1 历史写入按普通间隔单独控制。空闲降频能减少上报消息，但不代表 Durable Objects 运行时长同比下降。实际消耗请查看 Cloudflare 用量统计。

## WebSSH 与 SFTP

终端和文件页可以临时输入凭据，也可以复用 Worker 加密托管的凭据。浏览器 SFTP 从登录目录开始，单文件上传和下载上限均为 **8 MiB**，上传只新建文件，不覆盖现有文件。

托管前请设置独立的 `OPS_CREDENTIAL_KEY`。凭据由 Worker 加密后保存在 D1，连接时 Worker 会处理明文。丢失或直接更换该密钥后，需要重新录入原有凭据。

## 接入 MCP 客户端

在「运维 · MCP → MCP 授权」填写客户端名称，选择 1–32 台主机，设置 **1–90 天或永久** 的有效期。建议先签发短期只读令牌，按需再授予其他权限。

| 权限 | 用途 |
| --- | --- |
| 只读监控 | `hosts_list`、`host_status`、`monitor_overview` 查询授权主机及最近上报，无需 SSH |
| 文件读取 | `file_list`、`file_read` 列出目录、读取文本 |
| 文件写入 | 包含读取权限，可在授权主机上写入文件 |
| 命令执行 | `exec` 执行非交互命令；`memory_recall` 和 `memory_remember` 读取和保存运维笔记 |

文件与命令工具要求对应主机已托管 SSH 凭据。**命令执行具有该 SSH 账号的命令权限，包括读写文件；文件选项不能限制命令。** 建议使用专用低权限账号。

签发后，在结果页复制或下载通用 JSON 或 Codex TOML，导入对应客户端。服务使用 Streamable HTTP（`POST /mcp`），令牌通过 `Authorization` 请求头以 Bearer 方式发送，不要放入 URL。

完整令牌只显示一次，导出的配置也含令牌。请将其存到客户端私有配置中。永久令牌不会自动过期，退出后台或修改管理员密码也不会撤销它，请在授权列表中单独撤销。

## 环境变量与安全

| 名称 | 配置方式与用途 |
| --- | --- |
| `API_SECRET` | 必填运行时 Secret，供探针上报和首次后台登录使用 |
| `OPS_CREDENTIAL_KEY` | 托管 SSH 凭据时必填的独立 Secret，使用 32 个随机字节的 64 位十六进制表示 |
| `OPS_ENABLED` | HTTPS 下运维入口默认启用；设为 `false` 停用运维和 MCP |
| `OPS_ORIGIN` | 可选，限制为一个可信 HTTPS 来源，不含路径或末尾斜杠 |
| `API_BASE` | 可选，指定前端使用的 Worker API 地址，多个地址以英文逗号分隔 |
| `CORS_ALLOWED_ORIGINS` | 可选，允许跨域调用 API 的来源列表 |

未设置 `OPS_ORIGIN` 时，该 Worker 的所有 HTTPS 入口都提供运维接口，仍需相应认证。使用第三方主题或自定义脚本时，请在托管凭据前用全新专用域名设置 `OPS_ORIGIN`。该来源只提供隔离的内置页面。

> **升级提醒**：新版不再读取 `OPS_PASSWORD_HASH`。如果以前靠删除旧密钥停用运维，请在升级前显式设置 `OPS_ENABLED=false`。停用不会永久撤销 MCP 授权。

生产密钥只放在 Worker 运行时 Secret 中，不要提交到 Git 或放入前端构建变量。主机绑定、审计和停用流程见[运维指南](./docs/operations.md)。

## 本地开发与测试

使用 Node.js 22.13 或更高版本，在项目根目录安装依赖并构建前端：

```bash
git clone https://github.com/fengzaixing401/CFSM-Plus.git
cd CFSM-Plus
npm ci
npm run build:frontend
```

在根目录 `.dev.vars` 中设置仅供本地测试的随机 `API_SECRET`，再启动 Worker：

```bash
npm run dev
```

访问 `https://localhost:8787/api/config` 初始化本地 D1，然后打开 `https://localhost:8787/admin`。没有可用服务器时，可按[测试指南](./test/README.md)导入模拟数据。**模拟 SQL 会删除并重建相关表，只能用于可丢弃的本地数据库。**

| 命令 | 用途 |
| --- | --- |
| `npm run dev:frontend` | 单独启动 Vite 前端 |
| `npm test` | 运行基础测试 |
| `npm run test:ops` | 测试运维、文件传输和 MCP |
| `npm run test:all` | 运行完整测试 |
| `npm run build:workers` | 运行完整测试并构建前端，不发布 Worker |

## 常见问题

### 只做监控，需要开放 SSH 吗？

不需要。监控探针主动上报，设置 `OPS_ENABLED=false` 即可停用运维入口。若需要 MCP 查询监控数据，请保持 MCP 启用，仅签发只读监控令牌。

### 部署后提示 `API_SECRET is required` 怎么办？

确认 Secret 设置在目标 Worker 的运行时环境中，并检查当前生效版本是否有该绑定。构建变量不能替代运行时 Secret。

### 为什么 MCP 状态与实时图表不同？

`host_status` 读取 D1 最近保存的探针样本，而前端可通过 WebSocket 接收更频繁的更新。监控在线不代表 SSH 一定可达。

## 版本记录

**[v2.9.0](./version.json)** 基于上游 `2.8.8 Beta3`，加入 WebSSH、SFTP、SSH 凭据托管、MCP 逐主机授权与审计，支持永久授权和客户端配置导出。此版本号属于 CFSM Plus，监控探针独立发布。

## 相关文档

| 任务 | 参考资料 |
| --- | --- |
| 安装、升级或排查探针 | [cfsm-agent](https://github.com/huilang-me/cfsm-agent) |
| 管理 SSH、文件与 MCP 授权 | [运维指南](./docs/operations.md) |
| 对接 REST API 和 WebSocket | [API 参考](./API.md) |
| 自定义前台 | [主题开发](./theme-develop.md) · [主题 AI 提示词](./theme-ai-prompt.md) |
| 生成模拟数据和验证功能 | [本地测试](./test/README.md) |

## 致谢

- [CF-Server-Monitor](https://github.com/huilang-me/CF-Server-Monitor)：本项目的上游，提供监控面板、探针接入、历史存储和实时推送架构。
- [CloudSSH](https://github.com/newbietan/CloudSSH)：本项目直接使用其 SSH 会话模块，固定依赖版本见[运维指南](./docs/operations.md)。
- [OneSSH](https://github.com/Lynricsy/OneSSH)：MCP 运维工具设计参考。CFSM Plus 未复制其 Go 源码，也不宣称完整兼容。
- 感谢上游致谢的 [CF-Server-Monitor-Pro](https://github.com/a63414262/CF-Server-Monitor-Pro)，以及 [Cloudflare Workers](https://workers.cloudflare.com/)、[Vue](https://vuejs.org/)、[Vite](https://vite.dev/)、[Chart.js](https://www.chartjs.org/) 和 [Leaflet](https://leafletjs.com/)。

## 许可证

本项目采用 [MIT License](./LICENSE)，保留原作者版权声明。CloudSSH 模块保留其 [Apache-2.0 许可证](./public/licenses/cloudssh/LICENSE.txt) 和 [NOTICE](./public/licenses/cloudssh/NOTICE.txt)。
