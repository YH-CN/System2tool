# System2Tool Kit（独立可测试版）

## 菜单关联与中文检索

生成规格时会从已有首页 HTML 中的 nav 元素读取菜单，按链接与 SSR 表格或 HTML 表单的来源页精确关联。结果保存在工具的 menu_paths 和站点索引的 quality_report.navigation 中。未找到菜单时标记 not_observed。unresolved 表示缺少来源页匹配，页面匹配也不代表按钮操作已验证。

使用 `site-tools SITE --search "栏目 → 菜单"` 或 MCP 的 search_tools 搜索。--filter 仍用于限制授权范围，--search 只在列出的工具中检索。纯脚本加载的菜单、无来源页的请求和未暴露的保存动作不会自动补全。

运行 `python -m unittest discover -s tests -p test_fresh_navigation.py` 可在临时空目录验证模拟页面、缺页和另一组业务名称。此测试使用 MockTransport，不读取历史站点规格。

无 GUI 企业系统接口自动发现与 **CLI / MCP 同源双生** 工具包，不依赖特定大模型，可直接配合任意 Agent 测试使用。

## 核心特性
- **多源无 GUI 协议级发现**（`generic_discover.py`）：
  - 自动探测协议登录（DES 表单、JSON 登录、带隐藏 CSRF 的 HTML/LDAP 表单）并自动捕获 `<meta name="csrf-token">`。
  - 多文档 OpenAPI 3.x / Swagger 解析（自动合并路径级与操作级参数，保留 `path` / `query` / `header` / `cookie` 参数位置与 `requestBody` 编码类型，完整记录跳过方法如 `HEAD` / `OPTIONS` 的追溯原因）。
  - GraphQL Introspection、前端 JS 路由与 HTTP 方法上下文推断、多路复用 JSON 网关拆解、动态 `$.getScript` RPC 存根与调用点参数签名提取。
  - **联邦单点登录（SSO）子系统自动发现与免密自动续签**（`multipage_sso.py`）：扫描门户网站时自动识别门户栏目或跳转入口挂载的跨域 SSO 关联子网站（如 `302 Location: ...?ticket=...`），自动换取子站会话并**为子站单独生成独立目录 `specs/<sub_site>/<domain>.json`**；子站会话过期（含 HTTP 401/403 或 HTTP 200 前端 `<script>location.href='.../login...'` 跳转）时自动回主站续签 Ticket 并透明重试。
  - **传统多页 HTML/jQuery 后台无前缀接口与 SSR 表格提取**：自动爬取安全导航菜单页（自动跳过 `logout`/`delete` 等副作用链接），提取 `$.ajax`、`.autocomplete`、异步树组件以及 **服务端渲染 `<form>` 搜索表单 + `<table>` 数据表**（`protocol="ssr_html_table"`，调用时自动将 HTML 表格解析为结构化 JSON 行），并原生兼容同名多 Path Cookie（无 `CookieConflict`）。
- **严格安全与权限边界**（`spec_runtime.py`）：
  - **三态安全分级**：区分 `read_only`（确认只读）、`write`（写操作）、`unknown`（副作用未确认）；未知操作绝不默认标为只读，也不在发现阶段自动发起采样请求。
  - **清单与执行同源授权**：`tools/list` 与 `tools/call` / `site-run` 共用同一授权集合（`--domain`、`--filter`、`--verified-only`、`--allow-writes`、`--allow-unknown`），越权、缺参、类型错误、不支持的媒体类型均在**发出网络请求前**本地拦截。
  - **TLS 默认强校验**：默认校验证书，支持 `--ca-bundle` 配置企业私有根证书，仅在显式传入 `--insecure` 时允许自签名证书。
  - **精准错误上报**：统一 CLI 与 MCP 错误结构，拦截、HTTP 4xx/5xx 以及 HTTP 200 内嵌业务错误均在 MCP 中准确标记 `isError: true`。
- **两级规格拆分 + 大域按需检索元工具模式**（`adapters.py`）：
  - 按网站与业务域生成 `specs/<site>/_index.json`（含可审计的 `quality_report`）与 `specs/<site>/<domain>.json`，原子目录替换清理旧域，并自动保留 `specs/<site>/_overrides.json` 中的人工修订。
  - 支持 `--mode direct | search | auto`：当单域授权工具较多（`auto` 默认 >80 个，或显式 `--mode search`）时，自动暴露 `search_tools` / `describe_tool` / `call_tool` 三个精简元工具，避免撑爆大模型上下文。

## 质量报告和工具筛选

- CLI 与 MCP 的 `--verified-only` 要求 `tier=verified` 且 `verification_status=verified_ok`。仅有 Schema、采样失败或尚未测试的工具均被排除。`site-tools` 不允许同时指定 `--all-ops` 和 `--verified-only`。
- 采样与执行共用业务错误判断，包括显式失败标志和带错误消息的数字字符串错误码。采样通过只表示当次响应通过检查，不能保证所有参数组合均有效。旧规格中的验证结果不会自动重算。
- `quality_report.coverage.count_ratio` 是工具数除以 `--baseline-ops`，可大于 1。没有基准数量时为 null。仅凭数量无法核对操作身份，因此 `coverage_ratio` 保持 `"unknown"`。
- 输入参数使用 JSON Schema Draft 2020-12 校验。外部引用不会联网解析，无法解析时拒绝调用。

## 业务功能覆盖检查

先用 `audit-navigation` 批量检查已有的本地菜单 HTML 片段。可以一次传入多个展开状态，不需要按栏目编写规则。

```powershell
& .\.venv\Scripts\python.exe s2t.py audit-navigation examples/menu.html --site-dir specs/example_site --output out/navigation.json
```

示例只转录截图中的可见文字。实际输入支持嵌套 li、menuitem、treeitem 和链接或按钮。按名称路径合并，若同级存在重名项需人工核对。仅当站内绝对路径与规格中的 ssr_html 来源一致时才列为页面候选。branch_observed 表示观察到子项，unresolved 表示缺少关联证据。未展开的菜单无法推断内部内容。页面关联不代表业务操作通过。该命令不运行网页脚本，不访问站点。

在本目录运行以下命令，仅读取已有规格，不连接系统或提交表单。

```powershell
& .\.venv\Scripts\python.exe s2t.py check-coverage checklists/sample_app.json --site-dir specs/example_site --output out/coverage.json --strict
```

清单按业务动作维护。每项的 tools 是人工确认的候选工具名，空数组表示暂未建立映射。新增工具或重新生成规格后，应复核映射。检查不会自动从截图推导接口。

| 状态 | 含义 |
|---|---|
| missing | 缺少匹配的工具映射，无法据此断言网站没有该功能 |
| candidate | 有候选工具，缺少业务验证或操作类型不明 |
| blocked | 已映射工具不支持执行或验证失败，且没有更好的候选 |
| verified | 操作类型一致、等级为 verified、状态为 verified_ok，且工具的 verified_actions 数组包含该业务动作 ID |

verified_actions 由独立的业务验收结果提供，普通接口采样不会自动生成。测试夹具中的保存成功仅模拟证据，不代表真实写入成功。严格模式在任一动作未验证时返回 1，仍输出报告。

## 快速上手

在项目目录使用 Python 3.11。首次使用或更新依赖后运行以下安装命令。

```powershell
# 尚无虚拟环境时执行 python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r requirements.txt

# 0. 运行内置离线沙箱回归测试套件（无需联网）
& $py -m unittest discover -s tests -v

# 1. 对目标网站一键发现接口并生成 specs/<site>/<domain>.json
# （标准 HTTPS/HTTP 直接运行；若为无企业 CA 的内网自签名 HTTPS，需显式加 --insecure 或 --ca-bundle）
& $py s2t.py discover --site <site_name> --url <base_url> --user <username> --password <password>

# 2. 查看该网站的业务域拆分与质量报告（区分已识别、已生成、已验证、默认授权）
& $py s2t.py site-domains <site_name>

# 3. 查看授权工具清单（加 --all-ops 可同时查看被默认拦截的 write / unknown / unsupported 条目）
& $py s2t.py site-tools <site_name> --domain <domain_name>

# 4. 零代码 CLI 调用工具（请求前自动校验必填项、类型与权限边界）
& $py s2t.py site-run <site_name> <tool_name> --args-json '{}'

# 5. 启动标准 MCP stdio 服务（大型系统推荐使用 --mode auto 或 --mode search）
& $py s2t.py site-mcp <site_name> --domain <domain_name> --mode auto
```
