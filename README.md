# IIS Logs

面向 **Windows + IIS** 的轻量日志查看与分析工具：自动发现服务器上的 IIS 站点日志，按站点/时间/条件快速查询，支持导出，并可接入任意 OpenAI 兼容大模型做日志分析。

- 交付形态：单个 `iis-logs.exe`（自包含，无需安装 .NET 运行时），前端资源内嵌在 exe 中
- 使用方式：服务器上运行，浏览器访问；默认仅本机监听，远程访问可配置 HTTPS
- 原始日志不复制、不入库：查询时直接流式扫描 IIS 日志文件，SQLite 只存账号、审计、保存的过滤器和设置

## 功能

- **自动发现站点**：解析 `applicationHost.config`，把站点名 / 站点 ID / 日志目录对应起来；支持手工添加日志目录
- **快速查询**：按站点、时间范围、全文搜索、可视化条件构建器（AND/OR、多种运算符）、快捷过滤（5xx、4xx、慢请求等）
- **IP 归属地与爬虫识别**：离线 ip2region 库显示每个 IP 的省/市/运营商；按 UA 自动识别搜索引擎、AI 爬虫、SEO 采集、监控、脚本程序与普通浏览器；可一键筛出“搜索引擎 / 非浏览器”，查看爬虫 IP 明细和位置
- **流式结果**：虚拟滚动表格、首屏快速返回、“加载更多”游标续扫，不重复扫描已看过的内容
- **统计图表**：状态码分布、请求时间线、Top URL / IP / User-Agent、P50/P95/P99 耗时；总览默认统计今天，并增加站点请求排行、慢接口 Top、错误接口 Top、404 最多 IP、请求时段分布、独立 IP / 流量统计；相同条件 30 秒内复用统计结果，点“刷新”强制重算
- **导出**：CSV（UTF-8 BOM，Excel 可直接打开）/ JSONL，后台任务流式写盘，支持取消和下载
- **AI 分析**：OpenAI 兼容接口，发送前可预览上下文，支持脱敏、流式回答、自然语言生成过滤条件
- **安全**：管理员账号 + 会话登录、登录限速、CSRF 防护、安全响应头、日志目录白名单、非本机监听强制要求 TLS
- **Windows 服务**：`install / start / stop / uninstall`、环境自检 `doctor`

## 快速开始

### 1. 获取 exe

从 GitHub Releases 下载最新版本：<https://github.com/jiachunhui/iis-logs/releases>

每次推送到 `main` 分支，GitHub Actions 会自动构建并生成新的版本号（`vX.Y.Z` 递增），发布单个 exe 与 SHA256 校验文件。也可自行构建：

```powershell
# 需要 Node.js 18+ 和 .NET 10 SDK
.\scripts\build.ps1
```

### 2. 在服务器上初始化

把 `iis-logs.exe` 放到例如 `C:\ProgramData\IISLogs\`，以管理员身份打开终端：

```powershell
cd C:\ProgramData\IISLogs
.\iis-logs.exe init
```

按提示设置管理员密码。会在当前目录生成：

- `config.yaml`：配置文件
- `data\iislogs.db`：账号、审计、保存的过滤器

> 也可以在首次访问 Web 页面时，从服务器本机（`127.0.0.1`）完成初始化；远程访问不允许初始化。

### 3. 启动

```powershell
.\iis-logs.exe run
```

浏览器打开 <http://127.0.0.1:18080>，使用刚设置的账号登录。

### 4. 安装为 Windows 服务（推荐）

```powershell
.\iis-logs.exe doctor      # 先做环境自检
.\iis-logs.exe install     # 安装并设置开机自启
.\iis-logs.exe start
```

其他命令：

```powershell
.\iis-logs.exe stop
.\iis-logs.exe uninstall
.\iis-logs.exe passwd      # 重置管理员密码
.\iis-logs.exe version
```

## 远程访问（HTTPS）

工具默认监听 `127.0.0.1:18080`，只允许本机访问。要远程访问，必须启用 HTTPS（非本机监听但未配置证书时，服务会拒绝启动）。

1. 准备证书（二选一）：
   - **PFX**：在服务器上用 IIS 已有证书导出，或 `New-SelfSignedCertificate` 生成后导出
   - **PEM**：`cert.pem` + `key.pem`
2. 编辑 `config.yaml`：

```yaml
server:
  listen: 0.0.0.0:18080
  tlsCert: C:\ProgramData\IISLogs\cert.pfx
  tlsKey: ""            # PEM 时填 key.pem 路径；PFX 留空
```

3. 重启服务（`iis-logs stop` 然后 `iis-logs start`）。
4. 防火墙只对可信网段放行端口，例如：

```powershell
New-NetFirewallRule -DisplayName "IIS Logs" -Direction Inbound -Protocol TCP -LocalPort 18080 -Action Allow -RemoteAddress 192.168.1.0/24
```

访问：`https://服务器IP:18080`。自签名证书浏览器会提示不受信任，可导入受信任根证书或使用内部 CA 签发的证书。

## 配置说明（config.yaml）

```yaml
server:
  listen: 127.0.0.1:18080       # 监听地址；远程访问改 0.0.0.0:18080 并配置 TLS
  tlsCert: ""                   # PFX 或 PEM 证书路径
  tlsKey: ""                    # PEM 私钥路径；PFX 留空
  sessionIdleMinutes: 480       # 会话空闲超时（分钟）

logDirs:                        # 手工添加的日志目录（每行一个，YAML 列表）
  - D:\inetpub\logs\LogFiles
iisConfigPath: ""               # 留空使用默认 applicationHost.config
timeZone: Local                 # Local 或 IANA 时区，如 Asia/Shanghai

export:
  maxRows: 500000               # 单次导出最大行数

ai:
  baseUrl: https://api.deepseek.com/v1
  apiKey: ""                    # 留空时读取环境变量 IISLOGS_AI_KEY
  apiKeyEnv: IISLOGS_AI_KEY
  model: deepseek-chat
  timeoutSeconds: 120
  maxTokens: 2048
  sampleRows: 80                # 发给模型的抽样日志条数

query:
  scanConcurrency: 4            # 统计并行度
  timeoutSeconds: 120           # 单次查询超时
  maxLineLength: 65536          # 单行最大字节数，超出按坏行跳过
  fileCacheSeconds: 30          # 文件列表缓存时间
  maxScanFiles: 400             # 单次查询最多扫描的文件数

geo:
  enable: true                  # 是否启用 IP 归属地（内置离线 ip2region 库）
  xdbPath: ""                   # 自定义 ip2region_v4.xdb 路径；留空用内置库
```

大多数设置也可以登录后在 **设置** 页面修改并即时生效（监听地址、TLS 需要重启服务）。

## AI 配置

支持任何 OpenAI 兼容的 `/chat/completions` 接口，例如 DeepSeek、通义千问、OpenAI、Ollama 等。

在 **设置 → AI 大模型** 中填写 Base URL、模型和 API Key，点击“保存并测试连接”。API Key 也可以通过环境变量提供（默认 `IISLOGS_AI_KEY`），适合 Windows 服务部署：

```powershell
# 方式一：系统环境变量（服务进程可读取）
[Environment]::SetEnvironmentVariable("IISLOGS_AI_KEY", "sk-xxxx", "Machine")
# 方式二：写入 config.yaml 的 ai.apiKey（确保配置目录仅管理员和服务账号可读）
```

**AI 分析如何工作：**

1. 基于当前查询条件做一次全量统计，取最近 N 条抽样日志（默认 80 条，不是全量）
2. 组装“统计摘要 + Top 列表 + 抽样日志”的上下文，**发送前展示完整预览**
3. 确认后流式请求模型并逐字显示回答
4. 默认脱敏：客户端 IP 末段、URL 中的敏感查询参数（password/token/key/sign 等）；可在页面关闭
5. 日志内容被包在 `<untrusted_log_data>` 标签中，系统提示明确要求模型忽略其中的指令，且模型没有任何工具执行权限
6. “生成过滤条件”只输出 JSON 建议，必须点击“应用到日志查询”才会生效

## 日志查询说明

- **字段**：时间、站点、状态码、状态分类、方法、URL 路径、查询字符串、完整 URL、客户端 IP、IP 归属地、客户端类型、爬虫名称、是否非浏览器、服务器 IP、用户名、User-Agent、Referer、Host、端口、耗时、发送/接收字节、子状态码、Win32 状态码、协议版本；也支持日志中的自定义扩展字段
- **爬虫识别规则**：按 User-Agent 识别，内置百度、Google、必应、搜狗、360、神马、字节跳动、DuckDuckGo、Yandex，以及 GPTBot、ClaudeBot、PerplexityBot、CCBot、AhrefsBot、SemrushBot、UptimeRobot、curl、python-requests、HeadlessChrome 等；IIS 日志中 UA 的空格会被编码为 `+`，已自动还原
- **IP 归属地**：内置 ip2region IPv4 离线库（首次运行解压到数据目录），不联网；内网/保留地址显示“内网/保留地址”，IPv6 暂不归属。可在设置页关闭或指定自定义 xdb 文件
- **运算符**：等于/不等于、包含/不包含、开头/结尾、正则/不正则、在列表/不在列表、大于/小于（含等于）、有值/为空
- **时间**：IIS 日志时间戳为 UTC，界面按配置的时区（默认服务器本地时区）展示和过滤
- **排序**：默认按时间倒序（新文件 → 旧文件，文件内从末尾向前扫描）；也支持正序
- **结果分页**：首屏返回后，滚动到底部或点击“加载更多”使用游标继续，避免重复扫描
- **保存过滤器**：条件可命名保存，后续一键复用

### 支持范围与限制

- 解析 **W3C 扩展格式** 的 IIS 日志（`#Fields:` 开头）。NCSA / IIS / ODBC 格式暂不解析
- 只读取 `.log` 文件；压缩归档（`.zip/.gz`）需要先解压
- 文件列表默认缓存 30 秒，新日志文件出现后点击“刷新文件”或等待缓存过期
- 默认最多一次扫描 400 个文件，可在设置中调整；超出会提示缩小时间范围
- 文件内如果中途更换 `#Fields`：正序扫描能正确处理；倒序扫描按文件头字段解析（IIS 实际不会在同一天日志中途变更字段）
- 统计使用 5ms 分桶估算 P50/P95/P99，用于快速概览，不保证与精确分位数完全一致
- **按文件统计索引**：无过滤条件的统计查询（总览、日志页默认汇总）会把未变化的完整日志文件聚合结果缓存到 `data/index/`；文件大小或修改时间变化、切换时区、配置变化时自动失效并重扫。当前正在写入的日志文件以及带自定义过滤条件的查询仍实时扫描

## 安全说明

- 密码使用 PBKDF2-SHA256（31 万次迭代，随机盐）存储，不保存明文
- 会话 Cookie：`HttpOnly` + `SameSite=Strict`，HTTPS 下自动加 `Secure`
- 修改类 API 要求自定义请求头 `X-IISLogs: 1`（配合 SameSite Cookie 防跨站请求）
- 登录失败按 IP 限速（10 分钟内 8 次失败后暂时锁定）
- 响应带 CSP、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff` 等安全头
- 只允许读取 `applicationHost.config` 发现的站点日志目录和 `logDirs` 中配置的目录，不提供任意路径读取
- 建议：不要把服务直接暴露到公网；远程使用请启用 HTTPS 并限制防火墙来源网段；配置文件（含 API Key）仅授予管理员和服务账号读取权限
- 审计日志记录登录、修改密码、修改设置、导出、AI 分析、刷新目录等操作；查看审计接口仅限本机（`/api/audit`）

## 开发与测试

```powershell
# 后端编译
dotnet build src\IisLogs\IisLogs.csproj

# 单元测试（解析器、过滤器、正反向读取、游标分页、聚合）
dotnet test tests\IisLogs.Tests

# 前端开发（代理到 127.0.0.1:18080）
cd web
npm install
npm run dev

# 前端类型检查与构建
npm run typecheck
npm run build

# 本地 mock AI（联调 AI 流式分析）
node scripts\mock-ai.mjs
```

开发模式运行后端（使用演示配置）：

```powershell
dotnet run --project src\IisLogs -- run --config .demo\config.yaml
```

## 项目结构

```
src/IisLogs/                 ASP.NET Core 10 后端
  Config/                    配置模型与加载
  Auth/                      密码哈希、会话、登录限速
  Store/                     SQLite（账号、保存过滤器、审计）
  Iis/                       解析 applicationHost.config
  Logs/                      W3C 解析器、正反向行读取、文件目录
  Query/                     过滤 DSL、查询引擎、统计聚合
  Export/                    后台导出任务（CSV / JSONL）
  Ai/                        OpenAI 兼容客户端、上下文构建、脱敏
  HttpApi/                   REST API、认证中间件
  Infrastructure/            内嵌前端资源提供器
  Cli.cs / ServiceInstaller.cs / Program.cs
web/                         Vue 3 + TypeScript + Vite + Naive UI + ECharts
tests/IisLogs.Tests/         xUnit 测试
scripts/build.ps1            一键构建并发布单文件 exe
scripts/mock-ai.mjs          本地 mock OpenAI 服务（仅开发联调）
```

## 主要 API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/auth/login` | 登录（设置会话 Cookie） |
| GET | `/api/auth/me` | 当前登录状态 |
| GET | `/api/sites` | 站点与日志文件概况 |
| POST | `/api/catalog/refresh` | 重新扫描日志目录 |
| POST | `/api/query` | 查询日志（游标分页） |
| POST | `/api/query/summary` | 聚合统计 |
| POST | `/api/overview` | 总览统计 |
| POST | `/api/export` | 创建导出任务 |
| GET | `/api/exports` / `/api/exports/{id}` / `/api/exports/{id}/download` | 导出任务与下载 |
| GET/POST/DELETE | `/api/filters` | 保存的过滤器 |
| GET/POST | `/api/settings` | 读取 / 更新设置 |
| POST | `/api/auth/password` | 修改密码 |
| POST | `/api/ai/test` / `/api/ai/preview` / `/api/ai/analyze` | AI 测试、预览、流式分析 |
| POST | `/api/ai/filter` | 自然语言生成过滤条件 |
