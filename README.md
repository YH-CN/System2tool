# System2Tool

**将企业 Web 系统的接口转为 AI Agent 可调用的工具。用同一份规格运行 CLI 命令和 MCP 服务。**

即使缺少完整的 API 文档，System2Tool 也能从已授权访问的页面、表单和接口描述中识别可用操作，按站点和业务域生成 JSON 规格。开发者可以先在命令行验证工具，再通过 MCP 将选定的工具接入 Claude Desktop、Cursor 或自建 Agent。整个过程无需控制浏览器或鼠标。

[快速上手](#快速上手) · [质量报告和工具筛选](#质量报告和工具筛选) · [业务功能覆盖检查](#业务功能覆盖检查) · [已知限制与边界](#已知限制与边界)

## 从业务页面到 Agent 工具

以工时系统为例，假设你希望 Agent 回答「这个月还有多少计划工时？」。如果任务列表提供计划工时和已用工时，你可以先用 CLI 检查查询结果，再通过 MCP 向 Agent 提供这项查询能力。Agent 根据两列数据计算差额，无需获得填写或修改日志的权限。

| 阶段 | System2Tool 提供的能力 |
| --- | --- |
| 识别接口 | 读取 OpenAPI、Swagger、GraphQL 等接口描述，也支持传统网页中的表格和表单 |
| 生成规格 | 将参数、请求方式和操作类型保存到 `specs/<site>/<domain>.json` |
| 验证工具 | 通过 CLI 检查参数与返回结果，结合质量报告核对未覆盖的业务功能 |
| 接入 Agent | 按业务域启动 MCP stdio 服务，工具较多时支持按需搜索和查看详情 |

**使用边界**　识别到列表查询，不代表已经支持新增或保存。默认只开放标记为只读的工具。接入生产系统前，请核对操作分类和实际返回结果。

## 核心特性

- **多源无 GUI 协议级发现**（`generic_discover.py`）：
  - 自动探测协议登录（DES 表单、JSON 登录、带隐藏 CSRF 的 HTML/LDAP 表单）并自动捕获 `<meta name="csrf-token">`。
  - 多文档 OpenAPI 3.x / Swagger 解析（自动合并路径级与操作级参数，保留 `path` / `query` / `header` / `cookie` 参数位置与 `requestBody` 编码类型，完整记录跳过方法如 `HEAD` / `OPTIONS` 的追溯原因）。
  - GraphQL Introspection、前端 JS 路由与 HTTP 方法上下文推断、多路复用 JSON 网关拆解、动态 `$.getScript` RPC 存根与调用点参数签名提取。
  - **联邦单点登录（SSO）子系统自动发现与免密自动续签**（`multipage_sso.py`）：扫描门户网站时自动识别门户栏目或跳转入口挂载的跨域 SSO 关联子网站（如 `302 Location: ...?ticket=...`），自动换取子站会话并**为子站单独生成独立目录 `specs/<sub_site>/<domain>.json`**；子站会话过期（含 HTTP 401/403 或 HTTP 200 前端 `<script>location.href='.../login...'` 跳转）时自动回主站续签 Ticket 并透明重试。
  - **传统多页 HTML/jQuery 后台无前缀接口与 SSR 表格提取**：自动爬取安全导航菜单页（自动跳过 `logout`/`delete` 等副作用链接），提取 `$.ajax`、`.autocomplete`、异步树组件以及 **服务端渲染 `<form>` 搜索表单 + `<table>` 数据表**（`protocol="ssr_html_table"`，调用时自动将 HTML 表格解析为结构化 JSON 行），并原生兼容同名多 Path Cookie（无 `CookieConflict`）。
  - **编译器级 JS 静态分析**（`js_ast_discover.py`）：用 `tree-sitter-javascript` 做真实 AST 数据流分析，而不是正则刮字符串，用于 Webpack/Vite 打包后的单页应用。
  - **L3 无头 CDP 被动录制**（`headless_cdp.py`）：纯网络层录制前端实际发出的请求，无视觉、无鼠标坐标控制，带零写防火墙。
- **严格安全与权限边界**（`spec_runtime.py`）：
  - **三态安全分级**：区分 `read_only`（确认只读）、`write`（写操作）、`unknown`（副作用未确认）；未知操作绝不默认标为只读，也不在发现阶段自动发起采样请求。
  - **清单与执行同源授权**：`tools/list` 与 `tools/call` / `site-run` 共用同一授权集合（`--domain`、`--filter`、`--verified-only`、`--allow-writes`、`--allow-unknown`），越权、缺参、类型错误、不支持的媒体类型均在**发出网络请求前**本地拦截。
  - **TLS 默认强校验**：默认校验证书，支持 `--ca-bundle` 配置企业私有根证书，仅在显式传入 `--insecure` 时允许自签名证书。
  - **精准错误上报**：统一 CLI 与 MCP 错误结构，拦截、HTTP 4xx/5xx 以及 HTTP 200 内嵌业务错误均在 MCP 中准确标记 `isError: true`。
- **两级规格拆分 + 大域按需检索元工具模式**（`adapters.py`）：
  - 按网站与业务域生成 `specs/<site>/_index.json`（含可审计的 `quality_report`）与 `specs/<site>/<domain>.json`，原子目录替换清理旧域，并自动保留 `specs/<site>/_overrides.json` 中的人工修订。
  - 支持 `--mode direct | search | auto`：当单域授权工具较多（`auto` 默认 >80 个，或显式 `--mode search`）时，自动暴露 `search_tools` / `describe_tool` / `call_tool` 三个精简元工具，避免撑爆大模型上下文。
- **凭证与规格分离**：账号密码只从 `.env.local` 或环境变量读，会话 Cookie 缓存到 `.sessions/`，**密码、原始 Cookie、Token 永远不会进入工具 schema**，也就不会出现在发给模型的上下文里。

## 快速上手

需要 Python 3.11。

```powershell
# 安装依赖（尚无虚拟环境时先执行 python -m venv .venv）
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r requirements.txt

# 0. 跑内置离线沙箱回归测试（无需联网、不接触任何真实系统）
& $py -m unittest discover -s tests -v

# 1. 对目标网站一键发现接口，生成 specs/<site>/<domain>.json
#    标准 HTTPS/HTTP 直接运行；内网自签名 HTTPS 需显式加 --insecure 或 --ca-bundle
& $py s2t.py discover --site mysite --url https://app.example.com --user <username> --password <password>

# 2. 查看该网站的业务域拆分与质量报告
& $py s2t.py site-domains mysite

# 3. 查看授权工具清单（加 --all-ops 可看到被默认拦截的 write / unknown 条目）
& $py s2t.py site-tools mysite --domain <domain_name>

# 4. 零代码 CLI 调用（请求前自动校验必填项、类型与权限边界）
& $py s2t.py site-run mysite <tool_name> --args-json '{}'

# 5. 启动标准 MCP stdio 服务（大系统推荐 --mode auto 或 --mode search）
& $py s2t.py site-mcp mysite --domain <domain_name> --mode auto
```

接进 Claude Desktop / Cursor 等 MCP 客户端时，配置大致如下：

```json
{
  "mcpServers": {
    "mysite": {
      "command": "python",
      "args": ["s2t.py", "site-mcp", "mysite", "--mode", "auto"],
      "cwd": "D:/path/to/System2Tool"
    }
  }
}
```

Windows 可直接用仓库里的 `s2t.cmd`（基于 `%~dp0` 相对路径，无需改配置）。

写操作默认全部拦截，需要显式放行：

```powershell
& $py s2t.py site-tools mysite --all-ops                  # 先看有哪些写操作
& $py s2t.py site-run mysite <write_tool> --args-json '{...}' --allow-writes
```

## 质量报告和工具筛选

- CLI 与 MCP 的 `--verified-only` 要求 `tier=verified` 且 `verification_status=verified_ok`。仅有 Schema、采样失败或尚未测试的工具均被排除。`site-tools` 不允许同时指定 `--all-ops` 和 `--verified-only`。
- 采样与执行共用业务错误判断，包括显式失败标志和带错误消息的数字字符串错误码。采样通过只表示当次响应通过检查，不能保证所有参数组合均有效。旧规格中的验证结果不会自动重算。
- `quality_report.coverage.count_ratio` 是工具数除以 `--baseline-ops`，可大于 1。没有基准数量时为 null。仅凭数量无法核对操作身份，因此 `coverage_ratio` 保持 `"unknown"`。
- 输入参数使用 JSON Schema Draft 2020-12 校验。外部引用不会联网解析，无法解析时拒绝调用。

## 业务功能覆盖检查

先用 `audit-navigation` 批量检查已有的本地菜单 HTML 片段。可以一次传入多个展开状态，不需要按栏目编写规则。

```powershell
& .\.venv\Scripts\python.exe s2t.py audit-navigation <你的菜单HTML快照>.html --site-dir specs/<site> --output out/navigation.json
```

输入是你从浏览器"另存为"下来的菜单 HTML 快照，本命令不联网。实际输入支持嵌套 li、menuitem、treeitem 和链接或按钮。按名称路径合并，若同级存在重名项需人工核对。仅当站内绝对路径与规格中的 ssr_html 来源一致时才列为页面候选。branch_observed 表示观察到子项，unresolved 表示缺少关联证据。未展开的菜单无法推断内部内容。页面关联不代表业务操作通过。该命令不运行网页脚本，不访问站点。

在本目录运行以下命令，仅读取已有规格，不连接系统或提交表单。

```powershell
& .\.venv\Scripts\python.exe s2t.py check-coverage checklists/sample_app.json --site-dir specs/<site> --output out/coverage.json --strict
```

清单按业务动作维护。每项的 tools 是人工确认的候选工具名，空数组表示暂未建立映射。新增工具或重新生成规格后，应复核映射。检查不会自动从截图推导接口。

| 状态 | 含义 |
|---|---|
| missing | 缺少匹配的工具映射，无法据此断言网站没有该功能 |
| candidate | 有候选工具，缺少业务验证或操作类型不明 |
| blocked | 已映射工具不支持执行或验证失败，且没有更好的候选 |
| verified | 操作类型一致、等级为 verified、状态为 verified_ok，且工具的 verified_actions 数组包含该业务动作 ID |

verified_actions 由独立的业务验收结果提供，普通接口采样不会自动生成。测试夹具中的保存成功仅模拟证据，不代表真实写入成功。严格模式在任一动作未验证时返回 1，仍输出报告。

## 菜单关联与中文检索

生成规格时会从已有首页 HTML 中的 nav 元素读取菜单，按链接与 SSR 表格或 HTML 表单的来源页精确关联。结果保存在工具的 menu_paths 和站点索引的 quality_report.navigation 中。未找到菜单时标记 not_observed。unresolved 表示缺少来源页匹配，页面匹配也不代表按钮操作已验证。

使用 `site-tools SITE --search "栏目 → 菜单"` 或 MCP 的 search_tools 搜索。--filter 仍用于限制授权范围，--search 只在列出的工具中检索。纯脚本加载的菜单、无来源页的请求和未暴露的保存动作不会自动补全。

运行 `python -m unittest discover -s tests -p test_fresh_navigation.py` 可在临时空目录验证模拟页面、缺页和另一组业务名称。此测试使用 MockTransport，不读取历史站点规格。

## 已知限制与边界

这个工具承认自己的能力上限，不承诺"一键覆盖全部接口"：

- **发现数量不等于接口全部发现**。生成 50 个工具不等于系统只有 50 个接口，也不保证每个都能调通。`coverage_ratio` 因此在没有人工基准时保持 `"unknown"`。
- **未展开的菜单、纯前端渲染、需要多步业务前置条件才能触发的接口**，静态分析无法补齐。
- **写操作的安全分级靠静态判定**，`unknown` 表示"没说它不是只读，但也没确认"，默认拦截——这是刻意的保守设计，不是缺陷。
- 内置测试使用 `httpx.MockTransport` 离线跑，**未对任何真实系统做过端到端验收**，不能据此推算生产环境成功率。
- 详见 [`docs/interface-discovery-review.md`](docs/interface-discovery-review.md)，里面记录了项目自身的一次接口发现质量审查（含未修复的采样遗漏问题）。

## 目录结构

```
s2t.py                     CLI + MCP 统一入口
system2tool/
  adapters.py              同一份契约 -> CLI 命令 & MCP 工具
  generic_discover.py      协议级接口发现主引擎
  multipage_sso.py         联邦 SSO 发现/续签 + 多页 HTML/jQuery 提取
  js_ast_discover.py       tree-sitter AST 静态分析（SPA 路由/RPC）
  headless_cdp.py          无头 CDP 被动网络录制
  spec_runtime.py          规格加载、参数校验、授权边界、执行
  session.py               凭证/会话隔离层
  core.py                  内置能力与组合工作流注册表
  coverage.py              业务动作覆盖检查（离线）
  navigation_audit.py      菜单快照与工具溯源比对（离线）
  form_census.py           表单元数据普查
  linkage_probe.py         表单联动状态机探测
specs/<site>/              发现产物（按业务域拆分的工具规格）
checklists/                人工维护的业务动作清单
tests/                     离线回归测试
```

## 安全须知

- 只在你拥有合法授权访问的系统上使用。这个工具会以你提供的账号身份真实调用接口。
- 写操作默认拦截，务必先用 `site-tools --all-ops` 看清有哪些写操作，再决定放行哪些。
- `.env.local`、`.sessions/`、`specs/`、`catalog/` 已在 `.gitignore` 中排除，**不要把跑出来的真实凭证和内部系统规格提交到公开仓库**。

## License

Apache-2.0
