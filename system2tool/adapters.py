"""Unified Dual Adapter: One Shared Contract -> Both Typed CLI & Standard MCP Server.

Unifies both Python capabilities (`REGISTRY`) and zero-code site specs (`specs/<site>/<domain>.json`)
onto the exact same MCP JSON-RPC 2.0 processor (`handle_mcp_jsonrpc_message` / `run_mcp_stdio_loop`),
with consistent pre-flight validation, authorization boundaries, TLS controls, and error semantics.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional, Tuple, get_args, get_origin

import click
from pydantic import ValidationError

from .core import CapabilitySpec, REGISTRY
from .coverage import check_coverage
from .navigation_audit import audit_navigation, menu_matches
from .scanner import CATALOG_DIR, run_full_scan
from .spec_runtime import handle_mcp_jsonrpc_message, run_mcp_stdio_loop


def invoke_capability(name: str, raw_args: Dict[str, Any]) -> Dict[str, Any]:
    if name not in REGISTRY:
        return {"ok": False, "status": "not_found", "tool": name, "error": f"Unknown capability: {name}"}
    spec = REGISTRY[name]
    if not isinstance(raw_args, dict):
        return {"ok": False, "status": "validation_error", "tool": name, "error": "Arguments must be a JSON object"}
    try:
        validated = spec.input_model.model_validate(raw_args)
    except ValidationError as exc:
        errs = [f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors()]
        return {
            "ok": False,
            "status": "validation_error",
            "tool": name,
            "error": "; ".join(errs),
            "errors": errs,
        }
    out = spec.handler(validated)
    if isinstance(out, dict) and "ok" not in out:
        is_err = out.get("status") in ("error", "http_error", "business_error", "validation_error", "blocked_write_operation")
        return {"ok": not is_err, **out}
    return out


# ============================================================================
# 1. DYNAMIC CLI ADAPTER (Click)
# ============================================================================

def _make_click_command_for_spec(spec: CapabilitySpec) -> click.Command:
    params = []
    for field_name, field_info in spec.input_model.model_fields.items():
        opt_name = "--" + field_name.replace("_", "-")
        ann = field_info.annotation
        origin = get_origin(ann)
        help_text = field_info.description or ""
        required = field_info.is_required()
        default = None if required else field_info.default

        if ann is bool:
            params.append(
                click.Option(
                    [f"{opt_name}/--no-{field_name.replace('_', '-')}"],
                    default=bool(default),
                    show_default=True,
                    help=help_text,
                )
            )
        elif ann is int:
            params.append(
                click.Option([opt_name], type=int, required=required, default=default, show_default=not required, help=help_text)
            )
        elif str(origin).endswith("Literal"):
            choices = [str(x) for x in get_args(ann)]
            params.append(
                click.Option(
                    [opt_name],
                    type=click.Choice(choices),
                    required=required,
                    default=default,
                    show_default=not required,
                    help=help_text,
                )
            )
        elif origin in (list, dict):
            params.append(
                click.Option(
                    [opt_name],
                    type=str,
                    required=False,
                    default=None,
                    help=f"{help_text} (传入 JSON 字符串，如 '[\"1\"]')",
                )
            )
        else:
            params.append(
                click.Option([opt_name], type=str, required=required, default=default, show_default=not required, help=help_text)
            )

    def _callback(**kwargs: Any) -> None:
        cleaned: Dict[str, Any] = {}
        for k, v in kwargs.items():
            f_info = spec.input_model.model_fields[k]
            if get_origin(f_info.annotation) in (list, dict):
                if v is not None:
                    cleaned[k] = json.loads(v)
            else:
                cleaned[k] = v
        res = invoke_capability(spec.name, cleaned)
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        if isinstance(res, dict) and not res.get("ok", True):
            sys.exit(1)

    return click.Command(
        name=spec.name,
        help=f"[{spec.kind.upper()} | {spec.system}] {spec.summary}",
        params=params,
        callback=_callback,
    )


def _resolve_tiers(verified_only: bool) -> Optional[Tuple[str, ...]]:
    return ("verified",) if verified_only else None


def build_cli() -> click.Group:
    @click.group(help="System2Tool: 无 GUI 企业接口自动发现 + 独立工作流 + CLI/MCP 一体化运行时")
    def cli() -> None:
        pass

    @cli.command("scan", help="无浏览器/无鼠标协议级全量扫描企业系统接口，更新 catalog/discovered_apis.json")
    def cmd_scan() -> None:
        out = run_full_scan()
        data = json.loads(out.read_text(encoding="utf-8"))
        click.echo(
            json.dumps(
                {
                    "catalog_path": str(out),
                    "oa_summary": data["systems"]["oa"]["summary"],
                    "gitlab_summary": data["systems"]["gitlab"]["summary"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    @cli.command("catalog", help="在已发现的 6500+ 原始原子接口清单中按关键字检索")
    @click.option("--search", "-s", default="", help="搜索关键字（如：budget, purchase, cap4, patent, project）")
    @click.option("--limit", "-n", default=25, type=int, show_default=True, help="每类最多展示条数")
    def cmd_catalog(search: str, limit: int) -> None:
        path = CATALOG_DIR / "discovered_apis.json"
        if not path.exists():
            run_full_scan()
        cat = json.loads(path.read_text(encoding="utf-8"))
        oa = cat["systems"]["oa"]
        kw = search.lower()

        menus = [m for m in oa["business_menus"] if kw in m["menu_path"].lower() or kw in m["url"].lower()][:limit]
        rests = [r for r in oa["rest_endpoints"] if kw in r["path"].lower()][:limit]
        dos = [d for d in oa["controller_do_endpoints"] if kw in d["path"].lower()][:limit]
        rpcs = []
        for mgr in oa["rpc_managers"]:
            for m in mgr["readonly_methods"]:
                full = f"{mgr['manager']}.{m}"
                if kw in full.lower():
                    rpcs.append(full)
                    if len(rpcs) >= limit:
                        break
            if len(rpcs) >= limit:
                break
        git_eps = [e["path"] for e in cat["systems"]["gitlab"]["endpoints"] if kw in e["path"].lower()][:limit]

        click.echo(
            json.dumps(
                {
                    "query": search,
                    "oa_menus": menus,
                    "oa_rest_endpoints": rests,
                    "oa_do_endpoints": dos,
                    "oa_readonly_rpc_methods": rpcs,
                    "gitlab_endpoints": git_eps,
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    @cli.command("list", help="列出当前统一注册的全部原子能力与独立组合工作流（CLI 与 MCP 完全同源）")
    def cmd_list() -> None:
        items = [
            {
                "name": s.name,
                "kind": s.kind,
                "system": s.system,
                "read_only": s.read_only,
                "summary": s.summary,
            }
            for s in REGISTRY.values()
        ]
        click.echo(json.dumps({"count": len(items), "capabilities": items}, ensure_ascii=False, indent=2))

    @cli.group("run", help="执行任意原子接口能力或独立组合工作流（所有参数由同一契约自动生成）")
    def run_group() -> None:
        pass

    for spec in REGISTRY.values():
        run_group.add_command(_make_click_command_for_spec(spec))

    @cli.command("mcp", help="以标准 MCP (stdio JSON-RPC 2.0) 协议启动内置增强能力服务")
    def cmd_mcp() -> None:
        serve_mcp_stdio()

    @cli.command("login", help="【免重新扫描】使用使用者自己的账号密码一键登录已打包站点（支持直接登录与 OA 单点登录换票）")
    @click.option("--user", default="", help="登录账号（如不传则读取 .env.local 中的 S2T_USERNAME）")
    @click.option("--password", default="", help="登录密码（如不传则读取 .env.local 中的 S2T_PASSWORD）")
    @click.option("--site", default="", help="可选：指定单个站点名；默认自动登录当前工具包 specs/ 下的全部站点")
    @click.option("--save/--no-save", default=True, show_default=True, help="是否将账号密码保存到本地 .env.local 以便后续会话过期时自动重登")
    def cmd_login(user: str, password: str, site: str, save: bool) -> None:
        from .spec_runtime import login_site_session

        res = login_site_session(site_name=site, username=user, password=password, save_env=save)
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        if not res.get("ok", False):
            sys.exit(1)

    @cli.command("discover", help="【零手写代码】给定任意网址与账号密码，自动挖全接口（含单点登录关联子系统）并按业务域拆分 specs/<site>/<domain>.json")
    @click.option("--site", required=True, help="站点简称（如 myapp、gitlab、oa）")
    @click.option("--url", required=True, help="目标网站根地址（如 https://app.example.com）")
    @click.option("--user", default="", help="登录用户名（可选）")
    @click.option("--password", default="", help="登录密码（可选）")
    @click.option("--ca-bundle", default="", help="企业私有 CA 根证书路径（默认开启标准 TLS 证书校验）")
    @click.option("--insecure", is_flag=True, default=False, help="显式关闭 TLS 证书校验（仅用于内网无 CA 的自签名 HTTPS）")
    @click.option("--baseline-ops", type=int, default=None, help="可选：维护方确认的基准接口总数，用于计算真实覆盖率")
    @click.option("--follow-sso/--no-follow-sso", default=True, show_default=True, help="自动发现并通过 SSO 票据挖掘门户挂载的单点登录独立子网站")
    @click.option("--headless/--no-headless", "headless_cdp", default=None, help="开启/关闭 L3 无头 Chromium CDP 纯网络层被动录制与零写防火墙（默认按站点自动开启）")
    def cmd_discover(
        site: str,
        url: str,
        user: str,
        password: str,
        ca_bundle: str,
        insecure: bool,
        baseline_ops: Optional[int],
        follow_sso: bool,
        headless_cdp: Optional[bool],
    ) -> None:
        from .generic_discover import discover_site_spec

        out = discover_site_spec(
            site_name=site,
            base_url=url,
            username=user,
            password=password,
            verify_ssl=not insecure,
            ca_bundle=ca_bundle,
            baseline_operations=baseline_ops,
            follow_sso=follow_sso,
            enable_headless_cdp=headless_cdp,
        )
        idx = json.loads(out.read_text(encoding="utf-8"))
        click.echo(
            json.dumps(
                {
                    "spec_index": str(out),
                    "verify_ssl": idx["verify_ssl"],
                    "ca_bundle": idx.get("ca_bundle"),
                    "auth": idx["auth"],
                    "csrf_captured": idx.get("csrf_captured", False),
                    "summary": idx["summary"],
                    "federated_sso_sites": idx.get("federated_sso_sites", []),
                    "quality_report": idx["quality_report"],
                    "domains": idx["domains"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    @cli.command("site-domains", help="查看某网站按业务域自动拆分后的分类清单、关联单点登录子站与质量报告")
    @click.argument("site")
    def cmd_site_domains(site: str) -> None:
        from .spec_runtime import load_site_index

        idx = load_site_index(site)
        click.echo(
            json.dumps(
                {
                    "site": idx["site"],
                    "base_url": idx["base_url"],
                    "verify_ssl": idx.get("verify_ssl", True),
                    "summary": idx["summary"],
                    "federated_sso_sites": idx.get("federated_sso_sites", []),
                    "quality_report": idx.get("quality_report"),
                    "domains": idx["domains"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    @cli.command("site-tools", help="查看 specs/<site>/[<domain>.json] 中已授权或候选工具及其入参/出参结构")
    @click.argument("site")
    @click.option("--domain", "-d", default="", help="按业务域过滤（先用 site-domains 查看可用域）")
    @click.option("--filter", "name_filter", default="", help="按工具名/描述关键字过滤")
    @click.option("--all-ops", is_flag=True, default=False, help="展示全部已生成工具（含 write / unknown / unsupported）")
    @click.option("--allow-writes", is_flag=True, default=False, help="在授权集合中包含 write 操作")
    @click.option("--allow-unknown", is_flag=True, default=False, help="在授权集合中包含 safety=unknown 的候选操作")
    @click.option("--verified-only", is_flag=True, default=False, help="仅包含已验证或拥有明确 Schema 的高质量工具")
    @click.option("--search", default="", help="在结果内按菜单路径、名称或描述检索，不改变授权范围")
    def cmd_site_tools(
        search: str,
        site: str,
        domain: str,
        name_filter: str,
        all_ops: bool,
        allow_writes: bool,
        allow_unknown: bool,
        verified_only: bool,
    ) -> None:
        if all_ops and verified_only:
            raise click.UsageError("Cannot combine --all-ops and --verified-only.")
        from .spec_runtime import build_authorized_toolset

        _, auth_map, all_map = build_authorized_toolset(
            site,
            domain=domain,
            allow_writes=allow_writes,
            allow_unknown=allow_unknown,
            name_filter=name_filter,
            tiers=_resolve_tiers(verified_only),
        )
        source_tools = list(all_map.values()) if all_ops else list(auth_map.values())
        if search:
            source_tools = [t for t in source_tools if menu_matches(t, search)
                            or search.casefold() in (t["name"] + " " + t["summary"]).casefold()]
        summary = [
            {
                "name": t["name"],
                "domain": t.get("domain", domain or "general"),
                "protocol": t.get("protocol", "rest"),
                "endpoint": f"{t['method']} {t['path']}",
                "safety": t.get("safety", "read_only" if t.get("read_only") else "write"),
                "tier": t.get("tier", "candidate"),
                "verification_status": t.get("verification_status", "not_tested"),
                "execution_support": t.get("execution_support", "supported"),
                "authorized_by_current_policy": t["name"] in auth_map,
                "menu_paths": t.get("menu_paths", []),
                "summary": t["summary"],
                "input_params": list((t["input_schema"].get("properties") or {}).keys()),
                "required": t["input_schema"].get("required") or [],
                "observed_output_shape": t.get("observed_output_shape"),
            }
            for t in source_tools
        ]
        click.echo(
            json.dumps(
                {
                    "site": site,
                    "domain": domain or "*",
                    "showing": "all_generated" if all_ops else "authorized_only",
                    "count": len(summary),
                    "tools": summary,
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    @cli.command("site-run", help="【零代码动态 CLI】校验参数与权限边界后直接执行 specs/<site>/ 中的工具")
    @click.argument("site")
    @click.argument("tool_name")
    @click.option("--domain", "-d", default="", help="可选：限定授权业务域")
    @click.option("--filter", "name_filter", default="", help="可选：限定授权名称过滤集")
    @click.option("--allow-writes", is_flag=True, default=False, help="显式授权执行写操作")
    @click.option("--allow-unknown", is_flag=True, default=False, help="显式授权执行未确认副作用 (safety=unknown) 的操作")
    @click.option("--verified-only", is_flag=True, default=False, help="仅允许执行 verified / schema_defined 级别工具")
    @click.option("--args-json", default="{}", help="JSON 格式业务入参（如 '{\"firm_id\": 2}'）")
    def cmd_site_run(
        site: str,
        tool_name: str,
        domain: str,
        name_filter: str,
        allow_writes: bool,
        allow_unknown: bool,
        verified_only: bool,
        args_json: str,
    ) -> None:
        from .spec_runtime import execute_spec_tool

        try:
            parsed_args = json.loads(args_json)
        except json.JSONDecodeError as exc:
            err_res = {"ok": False, "status": "validation_error", "tool": tool_name, "error": f"Invalid --args-json: {exc}"}
            click.echo(json.dumps(err_res, ensure_ascii=False, indent=2))
            sys.exit(1)

        res = execute_spec_tool(
            site,
            tool_name,
            parsed_args,
            allow_writes=allow_writes,
            allow_unknown=allow_unknown,
            domain=domain,
            name_filter=name_filter,
            tiers=_resolve_tiers(verified_only),
        )
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        if not res.get("ok", False):
            sys.exit(1)

    @cli.command("site-mcp", help="【零代码动态 MCP】按网站/业务域暴露标准 MCP stdio 服务（支持按需检索元工具模式）")
    @click.argument("site")
    @click.option("--domain", "-d", default="", help="仅暴露该业务域的精简 MCP（如 budget_c4 / collab / graphql）")
    @click.option("--filter", "name_filter", default="", help="按工具名/描述关键字限定授权子集")
    @click.option("--allow-writes", is_flag=True, default=False, help="显式授权暴露并执行写操作")
    @click.option("--allow-unknown", is_flag=True, default=False, help="显式授权暴露并执行 safety=unknown 的操作")
    @click.option("--verified-only", is_flag=True, default=False, help="仅暴露 verified / schema_defined 高可信工具")
    @click.option(
        "--mode",
        type=click.Choice(["direct", "search", "auto"]),
        default="direct",
        show_default=True,
        help="direct=直接列出全部授权工具；search=暴露 search_tools/describe_tool/call_tool 三个按需检索元工具；auto=超过80个工具自动切换 search",
    )
    def cmd_site_mcp(
        site: str,
        domain: str,
        name_filter: str,
        allow_writes: bool,
        allow_unknown: bool,
        verified_only: bool,
        mode: str,
    ) -> None:
        from .spec_runtime import serve_site_mcp_stdio

        serve_site_mcp_stdio(
            site,
            include_writes=allow_writes,
            include_unknown=allow_unknown,
            domain=domain,
            name_filter=name_filter,
            tiers=_resolve_tiers(verified_only),
            mode=mode,
        )

    cli.add_command(check_coverage)
    cli.add_command(audit_navigation)

    return cli


# ============================================================================
# 2. UNIFIED MCP SERVER ADAPTER FOR PYTHON CAPABILITIES (shares spec_runtime loop)
# ============================================================================

def get_mcp_tools_manifest() -> list[Dict[str, Any]]:
    tools = []
    for spec in REGISTRY.values():
        schema = spec.input_model.model_json_schema()
        tools.append(
            {
                "name": spec.name,
                "description": f"[{spec.kind.upper()} | {spec.system}] {spec.summary}",
                "inputSchema": {
                    "type": "object",
                    "properties": schema.get("properties", {}),
                    "required": schema.get("required", []),
                },
                "annotations": {
                    "readOnlyHint": spec.read_only,
                    "openWorldHint": False,
                },
            }
        )
    return tools


def handle_mcp_request(msg: Dict[str, Any]) -> Dict[str, Any] | None:
    return handle_mcp_jsonrpc_message(
        msg,
        server_name="system2tool",
        list_tools_fn=get_mcp_tools_manifest,
        call_tool_fn=invoke_capability,
    )


def serve_mcp_stdio() -> None:
    run_mcp_stdio_loop(
        server_name="system2tool",
        list_tools_fn=get_mcp_tools_manifest,
        call_tool_fn=invoke_capability,
    )
