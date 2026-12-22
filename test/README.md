# 本地测试工具

本目录包含用于本地测试聚合功能的完整工具，可以无需部署到 Cloudflare 就验证效果。

## 自动化测试

使用 Node.js 22.13 或更高版本（CI 使用 24），先执行 `npm ci`，再执行 `npm test`。Passkey 安全测试使用 Node 内置 SQLite 和软件验证器生成真实 WebAuthn 注册响应及签名。

`npm run test:all` 还会运行 Agent 配置、历史查询、运维功能和 Workers Builds 测试。`npm run build:workers` 会在这些测试通过后构建前端，不发布 Worker。自动化测试不替代 iCloud 钥匙串、Windows Hello 和实体 FIDO2 密钥的设备验证。

## 快速开始

### 使用 Wrangler 本地模式

在项目根目录的 `.dev.vars` 中设置仅供本地测试的随机 `API_SECRET`。以下命令使用本地 D1，不需要在 Cloudflare 上创建数据库。不要对远程数据库导入模拟数据。

1. **生成模拟数据 SQL**
   ```bash
   npm ci
   npm run build:frontend
   node test/generate-sql.js
   ```

2. **初始化数据库结构**
   ```bash
   npm run dev
   # 访问一次 https://localhost:8787/api/config 初始化本地表结构
   # 然后按 Ctrl+C 停止
   ```

3. **导入模拟数据**
   ```bash
   npx wrangler d1 execute DB --local --file=test/mock-data.sql
   ```

4. **启动本地开发服务器**
   ```bash
   npm run dev
   ```

5. **访问界面**
   - 首页仪表盘: https://localhost:8787
   - 服务器详情页: https://localhost:8787/?id=s550e8400-e29b-41d4-a716-446655440001
   - 后台管理: https://localhost:8787/admin

## 模拟数据说明

### 服务器配置

- **US-East-Fast** (`s550e8400-e29b-41d4-a716-446655440001`)
  - 位置: 美国东部
  - 上报间隔: 60 秒
  - 配置: 4 核 / 32G RAM

- **JP-Tokyo-Stable** (`550e8400-e29b-41d4-a716-446655440002`)
  - 位置: 日本东京
  - 上报间隔: 120 秒
  - 配置: 2 核 / 16G RAM

### 数据特点

- 72 小时完整历史数据
- 指标带有真实波动（白天负载高、晚上负载低）
- 包含完整的 CPU、RAM、网络、Ping 等指标
- 聚合表保持空，方便测试聚合逻辑

## 文件说明

- `generate-sql.js` - 生成 SQL 格式模拟数据的脚本
- `mock-data.sql` - 生成后的 SQL 文件（运行脚本后产生）
- `README.md` - 本文档

## 测试流程建议

1. **测试仪表盘显示** - 访问 https://localhost:8787 查看是否正常显示两台服务器
2. **测试历史图表** - 点击服务器查看详情页，验证历史数据展示
