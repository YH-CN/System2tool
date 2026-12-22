"""Non-GUI Protocol & Static JS/Webpack/RPC API Discovery Scanner.

Discovers atomic APIs across undocumented enterprise web systems without launching a GUI browser
or controlling the mouse:
1. Global & plugin RPC stub introspection (`/seeyon/ajaxStub.js`, `/seeyon/ajax.do?managerName=...`)
2. Authorized business menu & CAP4/Report4 module extraction (`portalManager.getPortalMenus`)
3. Frontend HTML & Webpack/Babel JS asset scanning (including chained `"".concat(...)` route reconstruction)
4. Automatic read-only vs mutation safety classification.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import httpx

from .session import GitLabSessionManager, OASessionManager, ROOT_DIR

CATALOG_DIR = ROOT_DIR / "catalog"

READONLY_PREFIXES = (
    "get", "find", "query", "list", "search", "select", "load",
    "show", "count", "check", "is", "has", "view", "fetch", "stat", "read",
)
MUTATION_KEYWORDS = (
    "delete", "remove", "del", "save", "update", "create", "add", "insert",
    "submit", "send", "repeal", "cancel", "audit", "approve", "batch",
    "upload", "import", "bind", "modify", "clear", "reset", "unlock", "lock",
)


def classify_readonly(name_or_path: str, default: bool = False) -> bool:
    lower = name_or_path.lower()
    tail = lower.rsplit("/", 1)[-1].rsplit(".", 1)[-1].rsplit("=", 1)[-1]
    if any(k in tail for k in MUTATION_KEYWORDS):
        return False
    if tail.startswith(READONLY_PREFIXES) or any(k in lower for k in ("/query/", "/stats/", "/config/", "unflowlist", "listpending", "listdone", "listsent")):
        return True
    return default


def extract_babel_concat_routes(js_text: str) -> Set[str]:
    """Reconstruct parameterized API routes from Webpack/Babel `"".concat(...)` chains."""
    routes: Set[str] = set()
    skip_vars = {
        "_ctxPath", "n", "e", "t", "a.seeyonPath",
        "window.location.origin", "this.columnApi.seeyonPath",
    }
    for m in re.finditer(r'""(?:\.concat\([^\)]{1,140}\))+', js_text):
        chain = m.group(0)
        if "/rest/" not in chain and ".do" not in chain and "/cap4/" not in chain:
            continue
        parts = re.findall(r"\.concat\(([^\)]{1,140})\)", chain)
        reconstructed = ""
        for p in parts:
            tokens = re.findall(r'"([^"]*)"|\'([^\']*)\'|([A-Za-z0-9_\.\$]+)', p)
            for s1, s2, var in tokens:
                if s1 or s2:
                    reconstructed += s1 or s2
                elif var and var not in skip_vars:
                    slot = var.split(".")[-1]
                    reconstructed += "{" + slot + "}"
        if ("/rest/" in reconstructed or ".do" in reconstructed) and "<" not in reconstructed:
            routes.add(reconstructed)
    return routes


def extract_js_endpoints(js_text: str) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """Extract (rest_routes, do_routes, rpc_calls, dynamic_manager_urls) from HTML/JS text."""
    rest_routes: Set[str] = set()
    do_routes: Set[str] = set()
    rpc_calls: Set[str] = set()
    dyn_mgr_urls: Set[str] = set()

    for u in re.findall(r'["\'`]((?:/seeyon)?/rest/[A-Za-z0-9_/\-\{\}\$\?=&]+)["\'`]', js_text):
        rest_routes.add(u)
    for u in extract_babel_concat_routes(js_text):
        if "/rest/" in u:
            rest_routes.add(u)
        elif ".do" in u:
            do_routes.add(u)

    for u in re.findall(r'(?:/seeyon)?/[A-Za-z0-9_/\-]+\.do(?:\?method=[A-Za-z0-9_]+)?', js_text):
        do_routes.add(u)

    for mgr, method in re.findall(
        r'callBackendMethod\s*\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']',
        js_text,
    ):
        rpc_calls.add(f"{mgr}.{method}")

    for u in re.findall(r'/seeyon/ajax\.do\?managerName=[A-Za-z0-9_,]+', js_text):
        dyn_mgr_urls.add(u)

    return rest_routes, do_routes, rpc_calls, dyn_mgr_urls


def parse_rjs_stubs(stub_js: str) -> Dict[str, List[str]]:
    """Parse Seeyon `RJS.extend({jsonGateway:ajaxUrl+"...", ...})` RPC manager definitions."""
    managers: Dict[str, List[str]] = {}
    blocks = re.findall(
        r'var\s+([A-Za-z0-9_]+)\s*=\s*RJS\.extend\(\{\s*jsonGateway:ajaxUrl\+"([^"]+)"(.*?)\}\);',
        stub_js,
        re.S,
    )
    for _var_name, gw_name, body in blocks:
        methods = sorted(set(re.findall(r"([A-Za-z0-9_]+):function\(\)", body)))
        managers[gw_name] = methods
    return managers


def flatten_oa_menus(nodes: List[Dict[str, Any]], path_prefix: str = "") -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for n in nodes or []:
        if not isinstance(n, dict):
            continue
        name = (n.get("name") or "").strip()
        full_path = f"{path_prefix}/{name}" if path_prefix else name
        url = (n.get("url") or "").strip()
        if url:
            kind = "page"
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            if "capUnflowList" in url:
                kind = "cap4_unflow_archive"
            elif "report4Result.do" in url:
                kind = "report4_query"
            elif "newColl" in url:
                kind = "workflow_template_create"
            elif "collaboration.do?method=list" in url:
                kind = "collaboration_list"
            items.append(
                {
                    "menu_path": full_path,
                    "name": name,
                    "kind": kind,
                    "url": url,
                    "read_only_entry": kind != "workflow_template_create",
                    "params": params,
                }
            )
        if n.get("items"):
            items.extend(flatten_oa_menus(n["items"], full_path))
    return items


def scan_oa_system() -> Dict[str, Any]:
    t0 = time.time()
    oa = OASessionManager()
    with oa.get_client() as client:
        # 1. Fetch authorized portal menu tree via RPC
        r_menus = client.post(
            "/seeyon/ajax.do?method=ajaxAction&managerName=portalManager",
            data={"managerMethod": "getPortalMenus", "arguments": json.dumps(["1"])},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        r_menus.raise_for_status()
        menu_entries = flatten_oa_menus(r_menus.json())

        # 2. Fetch global RPC stub registry (/seeyon/ajaxStub.js)
        r_stub = client.get("/seeyon/ajaxStub.js")
        r_stub.raise_for_status()
        rpc_managers = parse_rjs_stubs(r_stub.text)

        # 3. Multi-hop BFS asset discovery (depth <= 3, zero GUI!)
        # Follows menu HTML -> JS bundles -> lazy-loaded dialog/sub-SPA HTML -> sub-SPA JS chunks -> plugin JS
        from collections import deque

        skip_asset_kw = ("jquery", "polyfill", "echarts", "chunk-vendors", "vendor.js", "manifest.js", "html5shiv", "respond.min")
        queue: deque[Tuple[str, int]] = deque()
        visited_assets: Set[str] = set()

        def enqueue(url_str: str, depth: int, base: str = "") -> None:
            if depth > 3 or not url_str or "{{" in url_str:
                return
            full = urllib.parse.urljoin(base or (oa.base_url + "/seeyon/"), url_str)
            if not full.startswith(oa.base_url):
                return
            low = full.lower()
            if any(k in low for k in skip_asset_kw):
                return
            # Normalize cache-busting query params for dedup on static .js/.html
            clean_key = full.split("?")[0] if (".js" in low or ".html" in low) and "pageDesign/tpl/index.html" not in full else full
            if clean_key in visited_assets:
                return
            visited_assets.add(clean_key)
            queue.append((full, depth))

        seed_pages: List[str] = [
            "/seeyon/main.do?method=main",
            "/seeyon/common/cap4/template/display/pc/form/dist/index.html",
            "/seeyon/common/cap4/template/designPortalSpace/dist/capServe/PortalDataAPI.js",
        ]
        seen_ctrl: Set[str] = set()
        first_template_id = None
        for entry in menu_entries:
            if entry["kind"] == "workflow_template_create" and not first_template_id:
                first_template_id = entry["params"].get("templateId")
            if not entry["read_only_entry"]:
                continue
            ctrl_key = entry["url"].split("?")[0]
            if ctrl_key not in seen_ctrl:
                seen_ctrl.add(ctrl_key)
                u = entry["url"] if entry["url"].startswith("/seeyon") else "/seeyon" + entry["url"]
                seed_pages.append(u)

        for sp in seed_pages:
            enqueue(sp, 0)

        # Also pull extendFilePaths + relationShipId from a sample CAP4 form metadata to seed plugin & relation SPAs
        if first_template_id:
            try:
                r_nc = client.get(
                    f"/seeyon/collaboration/collaboration.do?method=newColl&from=templateNewColl&templateId={first_template_id}&showTab=true"
                )
                m_src = re.search(r"name='zwIframe'\s+src=\"([^\"]+)\"", r_nc.text)
                if m_src:
                    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(m_src.group(1)).query))
                    ce = client.post(
                        "/seeyon/rest/cap4/form/createOrEdit",
                        json={"moduleId": q.get("moduleId"), "moduleType": "1", "rightId": q.get("rightId"), "viewState": "1", "operateType": "0", "forceDb": True},
                    ).json().get("data", {}).get("data", {})
                    for ep in (ce.get("formInfo") or {}).get("extendFilePaths") or []:
                        if isinstance(ep, str) and ep.endswith(".js"):
                            enqueue(ep, 1)
                    # Seed tpRelationList lazy SPA automatically if any relationShipId is known
                    p_rel = json.dumps({"platform": 1, "app": 67, "category": "tpRelationList", "bizId": "", "formId": str((ce.get("content") or {}).get("contentTemplateId", "")), "sourceId": "0"})
                    enqueue(f"/seeyon/rest/cap4/pageDesign/tpl/index.html?p={urllib.parse.quote(p_rel)}", 1)
            except Exception:
                pass

        for entry in menu_entries:
            if entry["kind"] == "cap4_unflow_archive":
                b_id = entry["params"].get("businessId")
                m_id = entry["params"].get("moduleId")
                if b_id and m_id:
                    enqueue(f"/seeyon/rest/cap4/unflow/{b_id}/{m_id}/1/index.umd.min.js", 1)
                    break

        rest_routes: Set[str] = set()
        do_routes: Set[str] = set()
        observed_rpc_calls: Set[str] = set()
        dyn_mgr_urls: Set[str] = set()
        scanned_js_count = 0
        scanned_html_count = 0

        while queue and (scanned_js_count + scanned_html_count) < 220:
            asset_url, depth = queue.popleft()
            try:
                resp = client.get(asset_url)
                if resp.status_code != 200:
                    continue
                txt = resp.text
                base_u = str(resp.url)
                if ".js" in asset_url.lower() or "method=jsData" in asset_url:
                    scanned_js_count += 1
                else:
                    scanned_html_count += 1

                r1, d1, c1, m1 = extract_js_endpoints(txt)
                rest_routes |= r1
                do_routes |= d1
                observed_rpc_calls |= c1
                dyn_mgr_urls |= m1

                if depth < 3:
                    # 1. Standard <script src="...">
                    for s in re.findall(r'src=["\']([^"\']+)["\']', txt):
                        if ".js" in s or "method=jsData" in s:
                            enqueue(s, depth + 1, base_u)
                        elif "ajax.do?managerName=" in s:
                            dyn_mgr_urls.add(s if s.startswith("/seeyon") else "/seeyon/" + s.lstrip("/"))
                    # 2. Embedded CAP4/Report4 SPA index.html
                    for spa_m in re.findall(r'(/rest/cap4/(?:unflow|report)/[0-9\-]+/[0-9\-]+/1/index\.html)', txt):
                        enqueue("/seeyon" + spa_m, depth + 1, base_u)
                    # 3. Lazy-loaded dialog HTML / JS strings inside JS bundles
                    for lazy_u in re.findall(r'["\'`]((?:/seeyon)?/(?:common/cap4|apps_res)/[A-Za-z0-9_/\-\.]+\.(?:html|js))["\'`]', txt):
                        target_u = lazy_u if lazy_u.startswith("/seeyon") else "/seeyon" + lazy_u
                        enqueue(target_u, depth + 1, base_u)
            except Exception:
                continue

        # 4. Introspect dynamic plugin RPC managers (e.g. budgetanalysisManager, parameterManager)
        plugin_managers: Dict[str, List[str]] = {}
        for dm_url in sorted(dyn_mgr_urls):
            try:
                rdm = client.get(dm_url)
                if rdm.status_code == 200:
                    parsed = parse_rjs_stubs(rdm.text)
                    plugin_managers.update(parsed)
                    rpc_managers.update(parsed)
            except Exception:
                continue

    # Assemble structured catalog
    rpc_catalog = []
    total_rpc_methods = 0
    readonly_rpc_methods = 0
    for mgr_name in sorted(rpc_managers):
        methods = rpc_managers[mgr_name]
        total_rpc_methods += len(methods)
        ro_list = [m for m in methods if classify_readonly(m)]
        readonly_rpc_methods += len(ro_list)
        rpc_catalog.append(
            {
                "manager": mgr_name,
                "gateway": f"/seeyon/ajax.do?method=ajaxAction&managerName={mgr_name}",
                "source": "plugin_dynamic_stub" if mgr_name in plugin_managers else "global_ajaxStub",
                "total_methods": len(methods),
                "readonly_methods": ro_list,
                "write_or_other_methods": [m for m in methods if m not in ro_list],
            }
        )

    rest_catalog = [
        {
            "path": p if p.startswith("/seeyon") else f"/seeyon{p}",
            "read_only_candidate": classify_readonly(p, default=True),
        }
        for p in sorted(rest_routes)
    ]
    do_catalog = [
        {
            "path": p if p.startswith("/seeyon") else f"/seeyon{p}",
            "read_only_candidate": classify_readonly(p, default=False),
        }
        for p in sorted(do_routes)
    ]

    elapsed = round(time.time() - t0, 2)
    return {
        "system": "seeyon_oa_v8_1sp2",
        "base_url": oa.base_url,
        "discovery_mode": "protocol_http_and_static_js_ast_concat (zero_gui)",
        "elapsed_seconds": elapsed,
        "summary": {
            "authorized_menus": len(menu_entries),
            "cap4_unflow_archives": sum(1 for x in menu_entries if x["kind"] == "cap4_unflow_archive"),
            "report4_queries": sum(1 for x in menu_entries if x["kind"] == "report4_query"),
            "workflow_templates": sum(1 for x in menu_entries if x["kind"] == "workflow_template_create"),
            "scanned_seed_pages": len(seed_pages),
            "scanned_js_bundles": scanned_js_count,
            "rest_endpoints_count": len(rest_catalog),
            "controller_do_endpoints_count": len(do_catalog),
            "rpc_managers_count": len(rpc_managers),
            "rpc_total_methods_count": total_rpc_methods,
            "rpc_readonly_methods_count": readonly_rpc_methods,
            "frontend_explicit_rpc_calls_count": len(observed_rpc_calls),
        },
        "business_menus": menu_entries,
        "rest_endpoints": rest_catalog,
        "controller_do_endpoints": do_catalog,
        "frontend_explicit_rpc_calls": sorted(observed_rpc_calls),
        "rpc_managers": rpc_catalog,
    }


def probe_standard_specs(client: httpx.Client) -> Dict[str, Any]:
    """System-agnostic Layer-1 probe for standard OpenAPI/Swagger (including grouped swagger-config) and GraphQL."""
    openapi_found: List[str] = []
    candidate_paths: List[str] = [
        "/openapi.json",
        "/api/openapi.json",
        "/api/v3/openapi.json",
        "/api/v2/openapi.json",
        "/api/v1/openapi.json",
        "/v2/swagger.json",
        "/spec.json",
        "/api-docs",
        "/openapi.yaml",
        "/swagger.json",
        "/v3/api-docs",
        "/api/v4/openapi.yaml",
        "/help/api/openapi/openapi_v2.yaml",
    ]
    # Check Swagger UI initializer JS (`/swagger-initializer.js` or landing HTML) for `SwaggerUIBundle({ url: ... })`
    for init_p in ("/swagger-initializer.js", "/"):
        try:
            ri = client.get(init_p)
            if ri.status_code == 200 and ("SwaggerUIBundle" in ri.text or "swagger" in ri.text.lower()):
                base_host = (client.base_url.host or "").lower()
                for m_spec in re.findall(
                    r'["\'`]((?:https?://[^"\'`\s,]+)?/[A-Za-z0-9_/\-\.]*(?:openapi|swagger|spec|api-docs)\.(?:json|yaml|yml))["\'`]',
                    ri.text,
                    flags=re.I,
                ):
                    if m_spec.startswith(("http://", "https://")):
                        pu = urllib.parse.urlparse(m_spec)
                        if (pu.hostname or "").lower() == base_host and pu.path not in candidate_paths:
                            candidate_paths.append(pu.path)
                    elif m_spec not in candidate_paths:
                        candidate_paths.append(m_spec)
                # Also catch comma-separated `host=https://host/api/v3/openapi.json` mappings in Swagger OSS bundles
                for m_oss in re.findall(r"(https?://[A-Za-z0-9\.\-:]+(/[A-Za-z0-9_/\-\.]+\.(?:json|yaml)))", ri.text):
                    pu = urllib.parse.urlparse(m_oss[0])
                    if (pu.hostname or "").lower() == base_host and m_oss[1] not in candidate_paths:
                        candidate_paths.append(m_oss[1])
        except httpx.ConnectError as exc:
            if "SSL" in str(exc).upper() or "CERTIFICATE" in str(exc).upper():
                raise
        except Exception:
            continue

    # Also check Springdoc / Swagger multi-document config index
    for cfg_path in ("/v3/api-docs/swagger-config", "/swagger-resources"):
        try:
            rcfg = client.get(cfg_path)
            if rcfg.status_code == 200 and "json" in (rcfg.headers.get("content-type") or "").lower():
                cfg_data = rcfg.json()
                urls = cfg_data.get("urls") if isinstance(cfg_data, dict) else (cfg_data if isinstance(cfg_data, list) else [])
                for item in urls or []:
                    if isinstance(item, dict) and isinstance(item.get("url"), str) and item["url"] not in candidate_paths:
                        candidate_paths.append(item["url"])
        except httpx.ConnectError as exc:
            if "SSL" in str(exc).upper() or "CERTIFICATE" in str(exc).upper():
                raise
        except Exception:
            continue

    for path in candidate_paths:
        try:
            r = client.get(path)
            if r.status_code == 200 and any(k in r.text[:400] for k in ("openapi", "swagger", '"paths"', "paths:")):
                openapi_found.append(path)
        except httpx.ConnectError as exc:
            if "SSL" in str(exc).upper() or "CERTIFICATE" in str(exc).upper():
                raise
            continue
        except Exception:
            continue

    graphql_info: Dict[str, Any] = {"endpoint": None, "queries": [], "mutations": []}
    introspection_query = {
        "query": "{ __schema { queryType { fields { name description args { name } } } mutationType { fields { name description args { name } } } } }"
    }
    for gpath in ("/api/graphql", "/graphql"):
        try:
            rg = client.post(gpath, json=introspection_query)
            if rg.status_code == 200:
                schema = (rg.json().get("data") or {}).get("__schema")
                if isinstance(schema, dict):
                    q_fields = (schema.get("queryType") or {}).get("fields") or []
                    m_fields = (schema.get("mutationType") or {}).get("fields") or []
                    graphql_info = {
                        "endpoint": gpath,
                        "queries": [
                            {
                                "name": f["name"],
                                "args": [a["name"] for a in (f.get("args") or [])],
                                "description": (f.get("description") or "")[:120],
                            }
                            for f in q_fields
                        ],
                        "mutations": [
                            {
                                "name": f["name"],
                                "args": [a["name"] for a in (f.get("args") or [])],
                                "description": (f.get("description") or "")[:120],
                            }
                            for f in m_fields
                        ],
                    }
                    break
        except Exception:
            continue

    return {"openapi_specs": openapi_found, "graphql": graphql_info}


def scan_gitlab_system() -> Dict[str, Any]:
    t0 = time.time()
    git = GitLabSessionManager()
    with git.get_client() as client:
        ver = client.get("/api/v4/version").json()

        # Layer 1: Standard protocol introspection (OpenAPI / GraphQL)
        std_specs = probe_standard_specs(client)

        # Layer 2: Multi-entry + multi-hop Webpack bundle & async chunk discovery
        entry_pages = [
            "/",
            "/explore/projects",
            "/dashboard/projects",
            "/dashboard/groups",
            "/dashboard/issues",
            "/dashboard/merge_requests",
            "/dashboard/todos",
            "/-/profile",
        ]
        js_assets: Set[str] = set()
        for ep in entry_pages:
            try:
                html = client.get(ep).text
                for s in re.findall(r'src=["\'](/assets/webpack/[^"\']+\.js)["\']', html):
                    if "monaco" not in s and "echarts" not in s:
                        js_assets.add(s)
            except Exception:
                continue

        api_paths: Set[str] = {
            "/api/v4/user",
            "/api/v4/version",
            "/api/v4/projects",
            "/api/v4/groups",
            "/api/v4/issues",
            "/api/v4/merge_requests",
            "/api/v4/todos",
            "/api/graphql",
        }
        scanned_js = 0
        for js in sorted(js_assets)[:40]:
            try:
                txt = client.get(js).text
                scanned_js += 1
                for m in re.findall(r'/api/(?:v4|:version)/[A-Za-z0-9_/\-\:\{\}\$]+', txt):
                    api_paths.add(m.replace(":version", "v4"))
                for m in re.findall(r'["\'`](/api/v4/[^"\'`\s<>]{2,120})["\'`]', txt):
                    api_paths.add(m)
            except Exception:
                continue

    gql = std_specs["graphql"]
    return {
        "system": "gitlab_ce_ee",
        "base_url": git.base_url,
        "version": ver,
        "discovery_mode": "protocol_introspection_and_multihop_webpack (zero_gui)",
        "elapsed_seconds": round(time.time() - t0, 2),
        "summary": {
            "openapi_specs_found": len(std_specs["openapi_specs"]),
            "graphql_introspection_enabled": bool(gql["endpoint"]),
            "graphql_query_root_fields": len(gql["queries"]),
            "graphql_mutation_root_fields": len(gql["mutations"]),
            "scanned_entry_pages": len(entry_pages),
            "scanned_webpack_bundles": scanned_js,
            "rest_endpoints_count": len(api_paths),
        },
        "graphql_schema": gql,
        "endpoints": [
            {"path": p, "read_only_candidate": classify_readonly(p, default=True)}
            for p in sorted(api_paths)
        ],
    }


def run_full_scan() -> Path:
    CATALOG_DIR.mkdir(parents=True, exist_ok=True)
    oa_cat = scan_oa_system()
    git_cat = scan_gitlab_system()
    combined = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "systems": {
            "oa": oa_cat,
            "gitlab": git_cat,
        },
    }
    out_path = CATALOG_DIR / "discovered_apis.json"
    out_path.write_text(json.dumps(combined, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path
