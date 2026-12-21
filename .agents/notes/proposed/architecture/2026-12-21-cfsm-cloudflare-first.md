# Agent Note: CFSM 先提供原生 Cloudflare 运维，再接可选 OneSSH 网关

Status: proposed

## Problem

用户希望从 CFSM 的一条主机记录打开 WebSSH 并授权 MCP，不想先维护一台主控。探针能上报不代表能登录，展示监控的页面也不能因此获得终端权限。CFSM 的导入可复用服务器 ID，而 OneSSH 依赖主机名查找；直接按名称关联会让改名或重名影响授权。

## Proposal

第一阶段把 CFSM 的服务器 ID 作为运维入口，用独立授权表约束主机生命周期。监控继续读 CFSM，终端复用 CloudSSH 组件；OneSSH 提供工具契约参考。先交付终端和只读监控工具，再按能力增加文件、任务和记忆。第二阶段才允许将单台主机绑定到 OneSSH 网关，不从客户端接收临时目标或自动切换后端。

详细范围见[设计规格](../../../../docs/superpowers/specs/2026-12-21-cfsm-cloudflare-design.md)。

## Alternatives considered

- 先部署 Go 网关能最快获得完整的任务与记忆功能，但把额外主机变成每次安装的前提。保留为 B，不让 A 依赖它。
- 分别部署三个站点并在 CFSM 放链接，升级上游最容易，但三份主机清单和授权无法同步撤销，也无法保证删除后重导不继承权限。

## Acceptance criteria

不运行 Go 服务也能从 CFSM 打开已授权的测试终端；只获监控权限的客户端只能读指定主机。停用运维或删除主机时旧授权不再允许访问；原有探针无需重装。

## Risks

CloudSSH 会话模块与分享、Agent、用户库耦合；按依赖范围复用并核对包体。CFSM 的部署工作流会重写本地 Wrangler 配置，需验证两条部署路径。原生模式不能承诺 TCP 永久在线；需要持久任务或私网接入时，再评估 B 的适用范围。
