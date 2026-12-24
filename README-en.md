<h1 align="center">CFSM Plus</h1>

<p align="center">Monitor multiple servers on Cloudflare and manage them through a browser or a scoped MCP client.</p>

<p align="center"><a href="./README.md">简体中文</a> | <a href="./README-en.md">English</a></p>

<p align="center">
  <a href="./version.json"><img src="https://img.shields.io/badge/CFSM%20Plus-2.9.0-F59E0B?style=flat-square" alt="CFSM Plus 2.9.0"></a>
  <a href="./wrangler.toml"><img src="https://img.shields.io/badge/Cloudflare-Workers-4B5563?style=flat-square" alt="Cloudflare Workers"></a>
  <a href="./package.json"><img src="https://img.shields.io/badge/Node.js-22.13%2B-3776AB?style=flat-square" alt="Node.js 22.13+"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="MIT License"></a>
</p>

## Overview

CFSM Plus is a fork of [CF-Server-Monitor](https://github.com/huilang-me/CF-Server-Monitor). It keeps the monitoring Agent, history charts, alerts and themes, and adds WebSSH, SFTP and a [scoped MCP service](./docs/operations.md) for AI agents.

**Monitoring requires no SSH access.** The Agent reports metrics and does not accept remote commands. For troubleshooting, the Worker connects separately to the SSH service you configure. You need neither a new monitoring Agent nor a separate gateway.

If your site is running, go to [Quick start](#quick-start). To try the dashboard without a cloud database, use [local sample data](#local-development-and-tests).

## Highlights

| Task | How it works |
| --- | --- |
| Find a struggling server | Check status in a list, chart or map, then compare historical metrics on the detail page |
| Track network quality | Review transfer rates, monthly traffic, latency and packet loss |
| Reduce idle reports | Compatible WSS Agents report less often when there are no live subscribers |
| Troubleshoot in the browser | Open a WebSSH terminal or browse and transfer files over SFTP |
| Connect an AI agent | Grant monitoring, file or command access per host, revoke individual tokens and review audit events |

## Quick deployment

### Update an existing site with Workers Builds

**This procedure updates an existing `cfsm-plus` Worker. It does not provision a new site.** You need access to the Cloudflare account that manages the Worker and a GitHub account that can connect the repository. Check that one active version serves 100% of traffic and has both a D1 binding named `DB` and a runtime Secret named `API_SECRET`.

1. In [Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages), select the existing `cfsm-plus` Worker. Open Settings → Builds and connect the GitHub repository.
2. Configure [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) as follows. Keep development dependencies and disable preview builds for non-production branches.

| Setting | Value |
| --- | --- |
| Production branch | `main` |
| Root directory | `/` |
| Build command | `npm run build:workers` |
| Deploy command | `npm run deploy:workers` |

The build runs the full test suite before generating frontend assets. The [deployment script](./scripts/deploy-worker.js) allows only `main` to deploy from Workers Builds and reuses the active D1 database ID. It stops on split traffic, missing bindings or unreadable configuration. A direct `wrangler deploy` skips these checks.

### Verify the deployment

Confirm the active commit in Cloudflare, check the version at `/api/config` and sign in at `/admin`. The [Wrangler configuration](./wrangler.toml) declares the following resources:

| Binding or trigger | Purpose |
| --- | --- |
| `DB` | D1 storage for servers, settings, metric history and operations data |
| `ASSETS` | Frontend assets from `dist` |
| `METRICS_BROADCASTER` | `MetricsBroadcaster` for live metrics and WebSocket broadcasts |
| `OPS_TERMINAL` | `OpsTerminal` for browser terminals and file connections |
| `*/1 * * * *` | Minute checks; the Worker also schedules maintenance at the top of each UTC hour. No second Cron trigger is needed. |

## Quick start

### 1. Sign in

Open `/admin` on the Worker domain. Unless you have customized the credentials, the username is `admin` and the initial password is the value of `API_SECRET`. Set a separate admin password, then sign out and back in. The Agent keeps its original reporting secret.

### 2. Connect your first server

1. Enter a name in server management and select **Add server**.
2. Use the copy action on that server's row and choose the target operating system and Agent version.
3. Run the generated install command on the server. It contains reporting credentials, so do not share it publicly.
4. After the first report, check the dashboard for online status, CPU, memory and network rates. Open the server to view its history.

For larger fleets, you can enable auto-discovery in site settings. See the [Go Agent guide](https://github.com/huilang-me/cfsm-agent) for installation, upgrades and removal.

### 3. Choose an access method (optional)

Skip this step if you only need the dashboard. In **Operations · MCP**, you can issue a read-only monitoring token without setting up SSH. For the browser terminal or file manager, configure an SSH account on a trusted page and verify the host fingerprint through an independent channel.

## Monitoring and alerts

- **Resources and traffic:** CPU, GPU, memory, swap, disk IO, load, process count, TCP/UDP connections and monthly traffic.
- **Network quality:** compare latency and packet loss across probe targets, then use history charts to locate the start of an incident.
- **Notifications:** configure offline and recovery events, resource thresholds, monthly traffic limits and expiry reminders. Send a test notification before saving SMTP, custom webhook or other channel settings.
- **Views:** bar, ring, table and map views, multiple languages, third-party themes and aggregation across Workers. GitHub Pages hosts only a static frontend, not operations endpoints.

### How often do transfer rates update?

When Agent WSS is enabled and the Agent supports interval hints, the server recommends the next report time based on live frontend subscriptions. One subscriber and many subscribers use the same interval.

| Scenario | Reporting interval |
| --- | --- |
| WSS with a live subscriber | `wss_report_interval`, 2 seconds by default, configurable from 1 to 5 seconds |
| WSS without subscribers | The greater of `report_interval` and 60 seconds |
| Regular HTTP reports | `report_interval`, 60 seconds by default; options are 30, 60, 120 or 180 seconds |

These intervals govern reporting, not local sampling. After the first successful WSS report, D1 history writes follow the regular interval independently. Fewer idle messages do not imply a proportional drop in Durable Objects duration. Check Cloudflare usage for actual consumption.

## WebSSH and SFTP

The terminal and file manager accept temporary logins or reuse credentials encrypted by the Worker. Browser SFTP starts in the login directory. Uploads and downloads are limited to **8 MiB per file**. Uploads create new files only and never overwrite existing files.

Set a dedicated `OPS_CREDENTIAL_KEY` before storing credentials. The Worker encrypts credentials for storage in D1 and handles plaintext when connecting. Losing or directly replacing the key requires re-entering existing credentials.

## Connect an MCP client

Open **Operations · MCP → MCP authorization**. Name the client, select 1–32 hosts and choose **1–90 days or permanent access**. Start with a short-lived read-only token and grant additional access only when needed.

| Permission | Capabilities |
| --- | --- |
| Read-only monitoring | `hosts_list`, `host_status` and `monitor_overview` return authorized hosts and recent reports without SSH |
| File read | `file_list` and `file_read` list directories and read text |
| File write | Includes read access and allows writes on authorized hosts |
| Command execution | `exec` runs non-interactive commands; `memory_recall` and `memory_remember` retrieve and save operations notes |

File and command tools require managed SSH credentials for the target host. **Command execution grants the SSH account's command privileges, including file access. File permission checkboxes do not restrict shell commands.** Use a dedicated, least-privileged account.

After issuing a token, copy or download generic JSON or Codex TOML from the result screen and import it into your client. The endpoint uses Streamable HTTP (`POST /mcp`) with a Bearer token in the `Authorization` header. Never put the token in a URL.

The full token appears only once and is included in the exported configuration. Keep it in private client settings. Permanent tokens do not expire. Signing out or changing the admin password does not revoke them; revoke unused tokens in the authorization list.

## Environment variables and security

| Name | Configuration and purpose |
| --- | --- |
| `API_SECRET` | Required runtime Secret for Agent reports and initial admin login |
| `OPS_CREDENTIAL_KEY` | Separate Secret required for managed SSH credentials: 32 random bytes encoded as 64 hexadecimal characters |
| `OPS_ENABLED` | Operations are enabled by default over HTTPS. Set to `false` to disable operations and MCP. |
| `OPS_ORIGIN` | Optional restriction to one trusted HTTPS origin without a path or trailing slash |
| `API_BASE` | Optional comma-separated Worker API addresses for the frontend |
| `CORS_ALLOWED_ORIGINS` | Optional list of origins allowed to access the API across origins |

With `OPS_ORIGIN` unset, operations endpoints are available on all HTTPS hostnames of the Worker and still require authentication. If you use third-party themes or custom scripts, set `OPS_ORIGIN` to a fresh, dedicated hostname before saving credentials. That origin serves only the isolated built-in UI.

> **Upgrade note:** `OPS_PASSWORD_HASH` is no longer read. If you previously disabled operations by removing that secret, explicitly set `OPS_ENABLED=false` before upgrading. Disabling operations does not permanently revoke MCP grants.

Store production secrets as Worker runtime Secrets, never in Git or frontend build variables. See the [operations guide](./docs/operations.md) for host binding, auditing and shutdown procedures.

## Local development and tests

Use Node.js 22.13 or later. Install dependencies and build the frontend from the repository root:

```bash
git clone https://github.com/fengzaixing401/CFSM-Plus.git
cd CFSM-Plus
npm ci
npm run build:frontend
```

Set a random, local-only `API_SECRET` in `.dev.vars` at the project root, then start the Worker:

```bash
npm run dev
```

Visit `https://localhost:8787/api/config` to initialize local D1, then open `https://localhost:8787/admin`. To try the dashboard without a server, follow the [sample data guide](./test/README.md). **The sample SQL drops and recreates tables. Use a disposable local database only.**

| Command | Purpose |
| --- | --- |
| `npm run dev:frontend` | Start the standalone Vite frontend |
| `npm test` | Run the base tests |
| `npm run test:ops` | Test operations, file transfers and MCP |
| `npm run test:all` | Run the full test suite |
| `npm run build:workers` | Run all tests and build the frontend without deploying |

## FAQ

### Do I need SSH for monitoring?

No. The Agent reports outbound. Set `OPS_ENABLED=false` to disable operations. To query metrics over MCP, leave MCP enabled and grant read-only monitoring access only.

### Why does the Worker return `API_SECRET is required`?

Check that the target Worker's active version has the runtime Secret. A build variable does not replace a runtime Secret.

### Why can MCP status differ from a live chart?

`host_status` reads the latest Agent sample stored in D1. The frontend may receive more frequent WebSocket updates. Online monitoring status does not guarantee SSH reachability.

## Version notes

**[v2.9.0](./version.json)** builds on upstream `2.8.8 Beta3` with WebSSH, SFTP, managed SSH credentials, per-host MCP grants, auditing, permanent tokens and client configuration export. This version identifies CFSM Plus; the monitoring Agent is released separately.

## Documentation

| Task | Reference |
| --- | --- |
| Install, update or troubleshoot an Agent | [cfsm-agent](https://github.com/huilang-me/cfsm-agent) |
| Manage SSH, files and MCP grants | [Operations guide](./docs/operations.md) |
| Integrate REST APIs and WebSocket | [API reference](./API.md) |
| Customize the dashboard | [Theme development](./theme-develop.md) · [AI prompt for themes](./theme-ai-prompt.md) |
| Generate sample data and verify behavior | [Local testing](./test/README.md) |

## Credits

- [CF-Server-Monitor](https://github.com/huilang-me/CF-Server-Monitor): the upstream project behind the monitoring UI, Agent integration, history storage and real-time broadcasts.
- [CloudSSH](https://github.com/newbietan/CloudSSH): the SSH session module used directly by this project. See the [operations guide](./docs/operations.md) for the pinned revision.
- [OneSSH](https://github.com/Lynricsy/OneSSH): design reference for the MCP tools. CFSM Plus does not copy its Go source or claim full compatibility.
- Thanks also to [CF-Server-Monitor-Pro](https://github.com/a63414262/CF-Server-Monitor-Pro), acknowledged by upstream, and to [Cloudflare Workers](https://workers.cloudflare.com/), [Vue](https://vuejs.org/), [Vite](https://vite.dev/), [Chart.js](https://www.chartjs.org/) and [Leaflet](https://leafletjs.com/).

## License

This project retains the upstream copyright notice under the [MIT License](./LICENSE). The CloudSSH module retains its [Apache-2.0 license](./public/licenses/cloudssh/LICENSE.txt) and [NOTICE](./public/licenses/cloudssh/NOTICE.txt).
