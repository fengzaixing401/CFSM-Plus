# CFSM 管理员单次登录运维 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 已登录管理员打开运维面板不再输入额外口令。

**Architecture:** 在已签名管理员登录中绑定当前账户配置。`POST /ops/session {}` 按登录建立短期会话，沿用原有票据、CSRF 和退出机制。MCP 独立认证。

**Tech Stack:** Workers、D1、Vue、Node test、Miniflare。

## Global Constraints

按[规格](../specs/2026-12-22-cfsm-admin-ops.md)保留可信来源、独立管理员密码、最长 30 分钟的运维会话和独立客户端授权。不增加依赖，不改线上资源。

### 1. 登录和会话

- [x] 在 `test/ops.test.js`、`test/ops-runtime.test.js`、`test/ops-terminal.test.js`、`test/ops-files.test.js` 先覆盖来源、默认登录、凭据变更、CSRF、MCP 和登出断连；运行 `node --test test/ops.test.js test/ops-runtime.test.js` 确认旧接口不满足需求。
- [x] 修改 `src/middleware/auth.js`、`src/ops/{router,store,mcp}.js`，校验登录和独立密码，移除手动解锁，绑定部署和会话，保留审计。用同一命令复验。
- [x] 在 `test/passkey-security.test.js` 和运维测试中覆盖 Passkey、首次设置后台密码、改密断连、停用运维和 D1 故障。保存新凭据与撤销运维会话使用同一事务。

### 2. 面板和交付

- [x] 在 `test/ops-ui.test.js` 挂载面板验证自动加载和错误显示，先确认失败。修改 `src/frontend/views/admin/components/OpsPanel.vue`，删除 `scripts/hash-ops-password.js`。执行 `npm run test:ops`。
- [x] 同步 `README.md`、`docs/operations.md` 和架构记录。执行 `npm run test:all`、`npm run build:frontend`、Wrangler dry-run、打包后运行时测试和 `git diff --check`。
