"""Generic Multi-Path Cookie Jar, Federated SSO Discovery/Renewal, and Multi-Page HTML/jQuery Extractor.

Addresses three widespread enterprise web patterns without site-specific hardcoding:
1. Multi-path cookies (`JSESSIONID_EXT` set simultaneously on `/` and `/web/frame`) without `httpx.CookieConflict`.
2. Federated Portal -> Sub-System SSO (`302 Location: http://sub.corp/oalogin?ticket=...`) discovery and automatic
   passwordless ticket renewal when the sub-system session expires.
3. Traditional multi-page HTML + jQuery/Bootstrap/JSP admin apps lacking `/api/` prefixes or OpenAPI:
   - Server-Side Rendered (SSR) search `<form>` + `<table>` pages -> structured JSON table tools (`protocol="ssr_html_table"`).
   - `$.ajax` / `$.get` / `$.post` / `$.getJSON` calls with `data: {k: v}` parameter dictionaries.
   - `.autocomplete(url, {extraParams: {...}})` JSON lookup endpoints (`GET`).
   - Async tree/grid data loaders (`zTree`, `bootstrapTable`, `jqGrid`).
"""
from __future__ import annotations

import base64
import html as html_lib
import ipaddress
import json
import re
import ssl
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import httpx

PUBLIC_BOOKMARK_DOMAINS = (
    "baidu.com",
    "sina.com",
    "sina.com.cn",
    "12306.cn",
    "ctrip.com",
    "seeyon.com",
    "yonyou.com",
    "icoremail.net",
    "qq.com",
    "163.com",
    "gov.cn",
)

DANGEROUS_CRAWL_KEYWORDS = (
    "logout",
    "signout",
    "sign_out",
    "logoff",
    "delete",
    "remove",
    "destroy",
    "drop",
    "reset",
    "clear",
    "repeal",
    "cancel",
)

STATIC_ASSET_EXTENSIONS = (
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".pdf",
    ".zip",
    ".rar",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
)

VENDOR_JS_KEYWORDS = (
    "jquery",
    "bootstrap",
    "icheck",
    "html5shiv",
    "respond",
    "layer",
    "morris",
    "wdatepicker",
    "my97",
    "echarts",
    "monaco",
    "polyfill",
    "vendor",
    "ztree",
    "laytpl",
    "layui",
)


# ============================================================================
# 1. MULTI-PATH COOKIE JAR SERIALIZATION (Zero `httpx.CookieConflict`)
# ============================================================================

def save_client_cookies(site_name: str, cookies: httpx.Cookies, session_dir: Path) -> None:
    session_dir.mkdir(parents=True, exist_ok=True)
    jar_entries: List[Dict[str, str]] = []
    flat_latest: Dict[str, str] = {}
    for c in cookies.jar:
        jar_entries.append(
            {
                "name": str(c.name),
                "value": str(c.value),
                "domain": str(c.domain or ""),
                "path": str(c.path or "/"),
            }
        )
        flat_latest[str(c.name)] = str(c.value)
    if jar_entries:
        (session_dir / f"{site_name}_cookies_jar.json").write_text(
            json.dumps(jar_entries, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (session_dir / f"{site_name}_cookies.json").write_text(
            json.dumps(flat_latest, ensure_ascii=False, indent=2), encoding="utf-8"
        )


def load_client_cookies(
    site_name: str,
    session_dir: Path,
    extra_cookies: Optional[Dict[str, str]] = None,
) -> Tuple[httpx.Cookies, Set[str]]:
    jar = httpx.Cookies()
    protected_names: Set[str] = set()
    jar_file = session_dir / f"{site_name}_cookies_jar.json"
    flat_file = session_dir / f"{site_name}_cookies.json"

    if jar_file.exists():
        try:
            entries = json.loads(jar_file.read_text(encoding="utf-8"))
            for e in entries:
                if isinstance(e, dict) and e.get("name"):
                    nm = str(e["name"])
                    protected_names.add(nm)
                    jar.set(nm, str(e.get("value", "")), domain=str(e.get("domain") or ""), path=str(e.get("path") or "/"))
        except Exception:
            pass
    elif flat_file.exists():
        try:
            flat = json.loads(flat_file.read_text(encoding="utf-8"))
            for k, v in flat.items():
                protected_names.add(str(k))
                jar.set(str(k), str(v))
        except Exception:
            pass

    if extra_cookies:
        for ck, cv in extra_cookies.items():
            if ck not in protected_names:
                jar.set(str(ck), str(cv))

    return jar, protected_names


# ============================================================================
# 2. SSR HTML DATA TABLE PARSER (`<table>` -> Structured JSON Rows)
# ============================================================================

def _clean_cell_text(raw_html: str) -> str:
    no_script = re.sub(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", " ", raw_html, flags=re.I | re.S)
    no_tags = re.sub(r"<[^>]+>", " ", no_script)
    unescaped = html_lib.unescape(no_tags).replace("\xa0", " ")
    return re.sub(r"\s+", " ", unescaped).strip()


def parse_ssr_html_table_response(html_text: str) -> Dict[str, Any]:
    """Extract structured `{columns, row_count, rows, pagination_text}` from an SSR HTML table page."""
    tables = re.findall(r"<table\b[^>]*>(.*?)</table>", html_text, flags=re.I | re.S)
    best_headers: List[str] = []
    best_rows: List[Dict[str, str]] = []
    pagination_text = ""

    for tbl in tables:
        # Skip nested layout tables that themselves contain inner `<table`
        if "<table" in tbl.lower():
            continue
        trs = re.findall(r"<tr\b[^>]*>(.*?)</tr>", tbl, flags=re.I | re.S)
        if not trs:
            continue

        headers: List[str] = []
        header_idx = -1
        for idx, tr in enumerate(trs):
            ths = re.findall(r"<th\b[^>]*>(.*?)</th>", tr, flags=re.I | re.S)
            if len(ths) >= 2:
                cleaned = [_clean_cell_text(x) for x in ths]
                headers = [h if h else f"col_{i}" for i, h in enumerate(cleaned)]
                header_idx = idx
                break

        if not headers or len(headers) <= len(best_headers):
            continue

        rows: List[Dict[str, str]] = []
        for tr in trs[header_idx + 1 :]:
            if any(k in tr for k in ("首页", "上一页", "下一页", "末页", "每页")):
                p_txt = _clean_cell_text(tr)
                m_pg = re.search(r"(第\s*\d+\s*/\s*\d+\s*页\s*共\s*\d+\s*条记录)", p_txt)
                pagination_text = m_pg.group(1) if m_pg else p_txt[:120]
                continue
            tds = re.findall(r"<td\b[^>]*>(.*?)</td>", tr, flags=re.I | re.S)
            if not tds:
                continue
            vals = [_clean_cell_text(x) for x in tds]
            if len(vals) == 1 and vals[0] in ("", "暂无数据", "无数据", "没有找到匹配的记录"):
                continue
            if len(vals) >= max(2, len(headers) - 1):
                row_obj: Dict[str, str] = {}
                for i, h in enumerate(headers):
                    if i < len(vals):
                        row_obj[h] = vals[i]
                rows.append(row_obj)

        best_headers = headers
        best_rows = rows

    if not pagination_text:
        m_any_pg = re.search(r"(第\s*[\d\s/&nbsp;]+页\s*共\s*[\d\s&nbsp;]+条记录)", html_text)
        if m_any_pg:
            pagination_text = _clean_cell_text(m_any_pg.group(1))

    return {
        "columns": best_headers,
        "row_count": len(best_rows),
        "rows": best_rows,
        "pagination": pagination_text or None,
    }


# ============================================================================
# 3. GENERIC MULTI-PAGE HTML + JQUERY AJAX / FORM / AUTOCOMPLETE EXTRACTOR
# ============================================================================

def _is_safe_navigation_href(path_and_query: str) -> bool:
    low = path_and_query.lower()
    path_only = low.split("?", 1)[0]
    if any(path_only.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
        return False
    if path_only.endswith(".js"):
        return False
    if any(kw in low for kw in DANGEROUS_CRAWL_KEYWORDS):
        return False
    return True


def _normalize_js_url_expr(raw_expr: str) -> Optional[str]:
    expr = raw_expr.strip()
    # Strip common JS context prefix concatenation: `contextpath + "/web/..."` or `_ctxPath + '/...'`
    m = re.search(r'(?:[A-Za-z0-9_\.]+\s*\+\s*)?["\'](/[^"\']+)["\']', expr)
    if not m:
        return None
    u = m.group(1).strip()
    if not u.startswith("/") or u.startswith("//"):
        return None
    if any(u.lower().split("?", 1)[0].endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
        return None
    return u.split("?", 1)[0]


def _extract_js_object_keys(obj_literal: str) -> List[str]:
    keys: List[str] = []
    for k in re.findall(r'(?:^|[,{])\s*["\']?([A-Za-z_][A-Za-z0-9_]*)["\']?\s*:', obj_literal):
        if k not in ("function", "return", "try", "catch") and k not in keys:
            keys.append(k)
    return keys


def _extract_ajax_and_widgets_from_text(
    text: str,
    classify_safety_fn: Callable[[str, str, str], str],
    make_tool_name_fn: Callable[[str, str], str],
) -> List[Dict[str, Any]]:
    discovered: List[Dict[str, Any]] = []

    # 1. `$.ajax({ ... })` blocks (supports both literal URLs and local `url = "..."` branch variables)
    for m in re.finditer(r"\$\.ajax\s*\(\s*\{(.*?)\}\s*\)", text, flags=re.S):
        block = m.group(1)
        if len(block) > 2500:
            continue
        m_url = re.search(r"\burl\s*:\s*([^,\n\}]+)", block)
        if not m_url:
            continue
        raw_url_expr = m_url.group(1).strip()
        candidate_paths: List[str] = []
        direct_p = _normalize_js_url_expr(raw_url_expr)
        if direct_p:
            candidate_paths.append(direct_p)
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_url_expr):
            preceding = text[max(0, m.start() - 500) : m.start()]
            for assign_expr in re.findall(
                rf"\b{re.escape(raw_url_expr)}\s*=\s*([^;\n]+)",
                preceding,
            ):
                ap = _normalize_js_url_expr(assign_expr)
                if ap and ap not in candidate_paths:
                    candidate_paths.append(ap)
        if not candidate_paths:
            continue

        m_type = re.search(r"\b(?:type|method)\s*:\s*['\"](get|post|put|delete|patch)['\"]", block, flags=re.I)
        http_m = m_type.group(1).upper() if m_type else "GET"
        m_ct = re.search(r"\bcontentType\s*:\s*['\"]([^'\"]+)['\"]", block, flags=re.I)
        is_json_body = bool(m_ct and "json" in m_ct.group(1).lower()) or "JSON.stringify" in block

        param_keys: List[str] = []
        m_data = re.search(r"\bdata\s*:\s*\{([^{}]{0,800})\}", block, flags=re.S)
        if m_data:
            param_keys = _extract_js_object_keys(m_data.group(1))

        loc = "query" if http_m == "GET" else "body"
        props = {k: {"type": "string", "description": f"{loc} parameter `{k}`"} for k in param_keys}
        locs = {k: loc for k in param_keys}
        req_ct = None if http_m == "GET" else ("application/json" if is_json_body else "application/x-www-form-urlencoded")
        safety_src = "multiplexed_json" if http_m == "POST" else "js_static"

        for path in candidate_paths:
            safety = classify_safety_fn(http_m, path, safety_src)
            discovered.append(
                {
                    "name": make_tool_name_fn(http_m.lower(), path),
                    "protocol": "rest",
                    "source": "jquery_ajax",
                    "method": http_m,
                    "path": path,
                    "summary": f"Discovered AJAX {http_m} {path}",
                    "safety": safety,
                    "read_only": safety == "read_only",
                    "tier": "schema_defined" if param_keys else "candidate",
                    "verification_status": "not_tested",
                    "execution_support": "supported",
                    "unsupported_reason": None,
                    "request_content_type": req_ct,
                    "param_locations": dict(locs),
                    "input_schema": {"type": "object", "properties": dict(props), "required": []},
                    "output_schema": None,
                    "observed_output_shape": None,
                }
            )

    # 2. jQuery `.autocomplete(url, { extraParams: { ... } })` -> always GET JSON
    for m in re.finditer(r"\.autocomplete\s*\(\s*([^,\n]+)\s*,\s*\{(.*?)\}\s*\)", text, flags=re.S):
        path = _normalize_js_url_expr(m.group(1))
        if not path:
            continue
        block = m.group(2)
        param_keys = ["q"]
        m_extra = re.search(r"\bextraParams\s*:\s*\{(.*?)\}\s*(?:,\s*parse|\})", block, flags=re.S)
        if m_extra:
            for ek in _extract_js_object_keys(m_extra.group(1)):
                if ek not in param_keys:
                    param_keys.append(ek)
        props = {k: {"type": "string", "description": f"autocomplete query parameter `{k}`"} for k in param_keys}
        locs = {k: "query" for k in param_keys}
        discovered.append(
            {
                "name": make_tool_name_fn("get", path),
                "protocol": "rest",
                "source": "jquery_autocomplete",
                "method": "GET",
                "path": path,
                "summary": f"Autocomplete JSON lookup GET {path}",
                "safety": "read_only",
                "read_only": True,
                "tier": "schema_defined",
                "verification_status": "not_tested",
                "execution_support": "supported",
                "unsupported_reason": None,
                "request_content_type": None,
                "param_locations": locs,
                "input_schema": {"type": "object", "properties": props, "required": []},
                "output_schema": None,
                "observed_output_shape": None,
            }
        )

    # 3. zTree / async widget `async: { ... url: ..., otherParam: {...} }`
    for m in re.finditer(r"\basync\s*:\s*\{([^{}]{0,600})\}", text, flags=re.S):
        block = m.group(1)
        m_url = re.search(r"\burl\s*:\s*([^,\n\}]+)", block)
        if not m_url:
            continue
        path = _normalize_js_url_expr(m_url.group(1))
        if not path:
            continue
        param_keys = []
        m_op = re.search(r"\botherParam\s*:\s*\{([^{}]{0,300})\}", block, flags=re.S)
        if m_op:
            param_keys = _extract_js_object_keys(m_op.group(1))
        safety = classify_safety_fn("POST", path, "multiplexed_json")
        props = {k: {"type": "string", "description": f"tree filter parameter `{k}`"} for k in param_keys}
        locs = {k: "body" for k in param_keys}
        discovered.append(
            {
                "name": make_tool_name_fn("post", path),
                "protocol": "rest",
                "source": "async_widget",
                "method": "POST",
                "path": path,
                "summary": f"Async widget data loader POST {path}",
                "safety": safety,
                "read_only": safety == "read_only",
                "tier": "schema_defined" if param_keys else "candidate",
                "verification_status": "not_tested",
                "execution_support": "supported",
                "unsupported_reason": None,
                "request_content_type": "application/x-www-form-urlencoded",
                "param_locations": locs,
                "input_schema": {"type": "object", "properties": props, "required": []},
                "output_schema": None,
                "observed_output_shape": None,
            }
        )

    return discovered


def _extract_ssr_form_table_tool(
    page_url_path: str,
    html_text: str,
    make_tool_name_fn: Callable[[str, str], str],
) -> Optional[Dict[str, Any]]:
    """If an HTML page pairs a search/query `<form>` with a `<th>` data `<table>`, synthesize an `ssr_html_table` tool."""
    parsed_table = parse_ssr_html_table_response(html_text)
    if len(parsed_table["columns"]) < 2:
        return None

    forms = re.findall(r"(<form\b([^>]*)>(.*?)</form>)", html_text, flags=re.I | re.S)
    search_form: Optional[Tuple[str, str]] = None
    pagination_inputs: Dict[str, str] = {}

    for _full_f, attrs, body in forms:
        id_or_name = " ".join(re.findall(r'(?:id|name)=["\']([^"\']+)["\']', attrs, flags=re.I)).lower()
        if "dpf" in id_or_name or "pageform" in id_or_name:
            for inp in re.finditer(r"<input\b([^>]+)>", body, flags=re.I):
                ia = inp.group(1)
                nm = re.search(r'name=["\']([^"\']+)["\']', ia, flags=re.I)
                vm = re.search(r'value=["\']([^"\']*)["\']', ia, flags=re.I)
                if nm and any(k in nm.group(1).lower() for k in ("showpage", "perlist", "page", "limit", "size")):
                    pagination_inputs[nm.group(1)] = vm.group(1) if vm else ""
            continue
        if any(k in id_or_name for k in ("search", "query", "filter", "find", "listForm")):
            search_form = (attrs, body)

    if search_form is None:
        return None

    f_attrs, f_body = search_form
    m_act = re.search(r'action=["\']([^"\']+)["\']', f_attrs, flags=re.I)
    raw_action = m_act.group(1).strip() if m_act else page_url_path
    action_path = urllib.parse.urljoin(page_url_path, raw_action).split("?", 1)[0]
    if any(kw in action_path.lower() for kw in DANGEROUS_CRAWL_KEYWORDS):
        return None

    m_method = re.search(r'method=["\'](get|post)["\']', f_attrs, flags=re.I)
    http_m = m_method.group(1).upper() if m_method else "GET"
    loc = "query" if http_m == "GET" else "body"

    props: Dict[str, Any] = {}
    locs: Dict[str, str] = {}

    for inp in re.finditer(r"<input\b([^>]+)>", f_body, flags=re.I):
        ia = inp.group(1)
        m_t = re.search(r'type=["\']([^"\']+)["\']', ia, flags=re.I)
        itype = (m_t.group(1) if m_t else "text").lower()
        if itype in ("submit", "button", "reset", "image"):
            continue
        m_n = re.search(r'name=["\']([^"\']+)["\']', ia, flags=re.I)
        if not m_n:
            continue
        pname = m_n.group(1)
        m_ph = re.search(r'(?:placeholder|title)=["\']([^"\']+)["\']', ia, flags=re.I)
        desc = m_ph.group(1).strip() if m_ph else f"Search filter `{pname}`"
        props[pname] = {"type": "string", "description": desc}
        locs[pname] = loc

    for sel in re.finditer(r"<select\b([^>]*)>(.*?)</select>", f_body, flags=re.I | re.S):
        sa, sbody = sel.group(1), sel.group(2)
        m_n = re.search(r'name=["\']([^"\']+)["\']', sa, flags=re.I)
        if not m_n:
            continue
        pname = m_n.group(1)
        opts: List[str] = []
        opt_labels: List[str] = []
        for om in re.finditer(r'<option\b([^>]*)>(.*?)</option>', sbody, flags=re.I | re.S):
            oa, otext = om.group(1), _clean_cell_text(om.group(2))
            vm = re.search(r'value=["\']([^"\']*)["\']', oa, flags=re.I)
            val = vm.group(1) if vm else otext
            opts.append(val)
            if val or otext:
                opt_labels.append(f"{val}={otext}" if val != otext else val)
        p_schema: Dict[str, Any] = {
            "type": "string",
            "description": f"Select filter `{pname}` ({', '.join(opt_labels[:12])})",
        }
        if opts and len(opts) <= 25:
            p_schema["enum"] = list(dict.fromkeys(opts))
        props[pname] = p_schema
        locs[pname] = loc

    for pg_k, pg_default in pagination_inputs.items():
        if pg_k not in props:
            props[pg_k] = {"type": "string", "description": f"Optional pagination parameter (default '{pg_default}')"}
            locs[pg_k] = loc

    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.I | re.S)
    page_title = _clean_cell_text(title_m.group(1)) if title_m else ""
    tname = make_tool_name_fn("query", action_path)

    return {
        "name": tname,
        "protocol": "ssr_html_table",
        "source": f"ssr_html:{page_url_path}",
        "method": http_m,
        "path": action_path,
        "summary": (f"[{page_title}] " if page_title else "") + f"SSR table query `{action_path}` -> columns {parsed_table['columns']}",
        "safety": "read_only",
        "read_only": True,
        "tier": "verified",
        "verification_status": "verified_ok",
        "execution_support": "supported",
        "unsupported_reason": None,
        "request_content_type": "application/x-www-form-urlencoded" if http_m == "POST" else None,
        "param_locations": locs,
        "input_schema": {"type": "object", "properties": props, "required": []},
        "output_schema": {
            "type": "object",
            "properties": {
                "columns": {"type": "array", "items": {"type": "string"}},
                "row_count": {"type": "integer"},
                "rows": {"type": "array", "items": {"type": "object"}},
                "pagination": {"type": "string"},
            },
        },
        "observed_output_shape": {
            "columns": parsed_table["columns"],
            "sample_row_count": parsed_table["row_count"],
            "pagination": parsed_table["pagination"],
        },
    }


def _extract_html_submission_forms(
    page_url_path: str,
    html_text: str,
    make_tool_name_fn: Callable[[str, str], str],
) -> List[Dict[str, Any]]:
    """Extract mutation/submission HTML `<form>` endpoints (including `<textarea>`, `<select>`, validators & dynamic `form.action`)."""
    results: List[Dict[str, Any]] = []
    forms = re.findall(r"(<form\b([^>]*)>(.*?)</form>)", html_text, flags=re.I | re.S)
    if not forms:
        return results

    # Map field -> label from table layout cells `<td>Label：</td><td>...name="field"...`
    field_labels: Dict[str, str] = {}
    for td_label, td_ctrl in re.findall(
        r"<td\b[^>]*>(.*?)</td>\s*<td\b[^>]*>(.*?)</td>",
        html_text,
        flags=re.I | re.S,
    ):
        lbl = _clean_cell_text(td_label).rstrip(":：* ").strip()
        if lbl and len(lbl) <= 30:
            for nm in re.findall(r'\bname=["\']([^"\']+)["\']', td_ctrl, flags=re.I):
                field_labels.setdefault(nm, lbl)

    # Extract client-side validator metadata (`RequiredFieldValidator`, `maxstringlength`)
    required_fields_on_page: Set[str] = set()
    max_lengths: Dict[str, int] = {}
    for span_attrs in re.findall(r"<span\b([^>]+controltovalidate=[^>]+)>", html_text, flags=re.I):
        m_ctrl = re.search(r'controltovalidate=["\']([^"\']+)["\']', span_attrs, flags=re.I)
        if not m_ctrl:
            continue
        fname = m_ctrl.group(1)
        if "requiredfieldvalidator" in span_attrs.lower():
            required_fields_on_page.add(fname)
        m_max = re.search(r'maxstringlength\s*=\s*["\'](\d+)["\']', span_attrs, flags=re.I)
        if m_max:
            max_lengths[fname] = int(m_max.group(1))

    for _full_f, f_attrs, f_body in forms:
        names_and_ids = re.findall(r'(?:id|name)=["\']([^"\']+)["\']', f_attrs, flags=re.I)
        ident_low = " ".join(names_and_ids).lower()
        if any(k in ident_low for k in ("dpf", "pageform", "search", "query", "filter", "infoform")):
            continue

        m_method = re.search(r'method=["\'](get|post)["\']', f_attrs, flags=re.I)
        http_m = m_method.group(1).upper() if m_method else "GET"
        if http_m == "GET":
            m_get_act = re.search(r'action=["\']([^"\']+)["\']', f_attrs, flags=re.I)
            raw_get_act = (m_get_act.group(1).strip() if m_get_act else "")
            if not raw_get_act or raw_get_act.startswith(("#", "javascript:", "http://", "https://", "//")):
                continue
            get_act_path = urllib.parse.urljoin(page_url_path, raw_get_act).split("?", 1)[0]
            if any(kw in get_act_path.lower() for kw in DANGEROUS_CRAWL_KEYWORDS):
                continue
            g_props: Dict[str, Any] = {}
            g_locs: Dict[str, str] = {}
            for inp in re.finditer(r"<input\b([^>]+)>", f_body, flags=re.I):
                ia = inp.group(1)
                mt = re.search(r'type=["\']([^"\']+)["\']', ia, flags=re.I)
                if (mt.group(1).lower() if mt else "text") in ("submit", "button", "reset", "image"):
                    continue
                mn = re.search(r'name=["\']([^"\']+)["\']', ia, flags=re.I)
                if mn:
                    g_props[mn.group(1)] = {"type": "string", "description": f"query parameter `{mn.group(1)}`"}
                    g_locs[mn.group(1)] = "query"
            if g_props:
                results.append(
                    {
                        "name": make_tool_name_fn("get", get_act_path),
                        "protocol": "rest",
                        "source": f"html_get_form:{page_url_path}",
                        "method": "GET",
                        "path": get_act_path,
                        "summary": f"HTML GET form `{get_act_path}`",
                        "safety": "read_only",
                        "read_only": True,
                        "tier": "schema_defined",
                        "verification_status": "not_tested",
                        "execution_support": "supported",
                        "unsupported_reason": None,
                        "request_content_type": None,
                        "param_locations": g_locs,
                        "input_schema": {"type": "object", "properties": g_props, "required": []},
                        "output_schema": None,
                        "observed_output_shape": None,
                    }
                )
            continue

        m_enc = re.search(r'enctype=["\']([^"\']+)["\']', f_attrs, flags=re.I)
        enctype = (m_enc.group(1).lower() if m_enc else "application/x-www-form-urlencoded").strip()
        is_multipart = "multipart/form-data" in enctype

        # Resolve target action(s): dynamic JS `document.<formName>.action = "/..."` OR static `<form action="...">`
        action_paths: List[str] = []
        for fid in names_and_ids:
            for dyn_act in re.findall(
                rf'(?:document\.{re.escape(fid)}\.action\s*=|\$\(["\']#{re.escape(fid)}["\']\)\.attr\(["\']action["\']\s*,)\s*["\'](/[^"\']+)["\']',
                html_text,
            ):
                p_clean = urllib.parse.urljoin(page_url_path, dyn_act.strip()).split("?", 1)[0]
                if p_clean not in action_paths:
                    action_paths.append(p_clean)

        if not action_paths:
            m_act = re.search(r'action=["\']([^"\']+)["\']', f_attrs, flags=re.I)
            raw_act = (m_act.group(1).strip() if m_act else "")
            if raw_act and not raw_act.startswith(("#", "javascript:")):
                p_clean = urllib.parse.urljoin(page_url_path, raw_act).split("?", 1)[0]
                action_paths.append(p_clean)

        if not action_paths:
            continue

        props: Dict[str, Any] = {}
        locs: Dict[str, str] = {}
        form_req: List[str] = []

        for inp in re.finditer(r"<input\b([^>]+)>", f_body, flags=re.I):
            ia = inp.group(1)
            m_t = re.search(r'type=["\']([^"\']+)["\']', ia, flags=re.I)
            itype = (m_t.group(1) if m_t else "text").lower()
            if itype in ("submit", "button", "reset", "image"):
                continue
            if "readonly" in ia.lower() and "wdatepicker" not in ia.lower():
                continue
            m_n = re.search(r'name=["\']([^"\']+)["\']', ia, flags=re.I)
            if not m_n:
                continue
            pname = m_n.group(1)
            lbl = field_labels.get(pname)
            m_ph = re.search(r'(?:placeholder|title)=["\']([^"\']+)["\']', ia, flags=re.I)
            ph = m_ph.group(1).strip() if m_ph and m_ph.group(1).strip() else ""
            desc = f"{lbl}" + (f" ({ph})" if ph and ph != lbl else "") if lbl else (ph or f"Form field `{pname}`")
            f_schema: Dict[str, Any] = {"type": "string", "description": desc}
            if pname in max_lengths:
                f_schema["maxLength"] = max_lengths[pname]
            props[pname] = f_schema
            locs[pname] = "body"
            if pname in required_fields_on_page or re.search(r"\brequired\b", ia, flags=re.I):
                if pname not in form_req:
                    form_req.append(pname)

        for sel in re.finditer(r"<select\b([^>]*)>(.*?)</select>", f_body, flags=re.I | re.S):
            sa, sbody = sel.group(1), sel.group(2)
            m_n = re.search(r'name=["\']([^"\']+)["\']', sa, flags=re.I)
            if not m_n:
                continue
            pname = m_n.group(1)
            lbl = field_labels.get(pname, pname)
            opts: List[str] = []
            opt_labels: List[str] = []
            for om in re.finditer(r"<option\b([^>]*)>(.*?)</option>", sbody, flags=re.I | re.S):
                oa, otext = om.group(1), _clean_cell_text(om.group(2))
                vm = re.search(r'value=["\']([^"\']*)["\']', oa, flags=re.I)
                val = vm.group(1) if vm is not None else otext
                if val == "null":
                    continue
                if val != "" or pname not in required_fields_on_page:
                    opts.append(val)
                if val or otext:
                    opt_labels.append(f"{val}={otext}" if val != otext else val)
            s_schema: Dict[str, Any] = {
                "type": "string",
                "description": f"{lbl} ({', '.join(opt_labels[:15])})" if opt_labels else f"Select `{lbl}`",
            }
            if opts and 1 <= len(opts) <= 30 and "onchange='projectchange" not in sa.lower() and "taskid" not in pname.lower():
                s_schema["enum"] = list(dict.fromkeys(opts))
            props[pname] = s_schema
            locs[pname] = "body"
            if pname in required_fields_on_page and pname not in form_req:
                form_req.append(pname)

        for ta_attrs in re.findall(r"<textarea\b([^>]*)>", f_body, flags=re.I):
            m_n = re.search(r'name=["\']([^"\']+)["\']', ta_attrs, flags=re.I)
            if not m_n:
                continue
            pname = m_n.group(1)
            lbl = field_labels.get(pname) or f"Textarea `{pname}`"
            props[pname] = {"type": "string", "description": lbl}
            locs[pname] = "body"
            if pname in required_fields_on_page and pname not in form_req:
                form_req.append(pname)

        if not props:
            continue

        for act_path in action_paths:
            req_copy = list(form_req)
            tail_low = act_path.rsplit("/", 1)[-1].lower()
            if tail_low in ("edit", "update", "modify"):
                for pk_candidate in ("guid", "id"):
                    if pk_candidate in props and pk_candidate not in req_copy:
                        req_copy.append(pk_candidate)

            results.append(
                {
                    "name": make_tool_name_fn("post", act_path),
                    "protocol": "rest",
                    "source": f"html_form:{page_url_path}",
                    "method": "POST",
                    "path": act_path,
                    "summary": f"HTML Form submission POST `{act_path}` (from `{page_url_path}`)",
                    "safety": "write",
                    "read_only": False,
                    "tier": "unsupported" if is_multipart else "schema_defined",
                    "verification_status": "unsupported" if is_multipart else "not_tested",
                    "execution_support": "unsupported_content_type" if is_multipart else "supported",
                    "unsupported_reason": "Form uses multipart/form-data file upload" if is_multipart else None,
                    "request_content_type": "multipart/form-data" if is_multipart else "application/x-www-form-urlencoded",
                    "param_locations": dict(locs),
                    "input_schema": {"type": "object", "properties": dict(props), "required": req_copy},
                    "output_schema": None,
                    "observed_output_shape": None,
                }
            )

    return results


SAFE_DIALOG_VIEW_TAILS = (
    "list",
    "list.html",
    "new",
    "new.html",
    "toadd",
    "toadd.html",
    "add.html",
    "mycalendar",
    "mycalendar.html",
    "projectlist",
    "projectlist.html",
    "dashboard",
    "dashboard.html",
)


def _extract_safe_js_navigation_views(text: str) -> List[str]:
    """Extract read-only view / blank creation form pages opened via `layer.open`, `gDialog`, or `location.href`."""
    views: List[str] = []
    for raw_expr in re.findall(
        r'(?:content|location\.href|url)\s*[:=]\s*((?:[A-Za-z0-9_\.]+\s*\+\s*)?["\']/[^"\']+["\'])',
        text,
    ):
        p = _normalize_js_url_expr(raw_expr)
        if not p or not _is_safe_navigation_href(p):
            continue
        tail = p.rstrip("/").rsplit("/", 1)[-1].lower()
        if tail in SAFE_DIALOG_VIEW_TAILS and p not in views:
            views.append(p)
    return views


def crawl_multipage_html_and_jquery(
    client: httpx.Client,
    base_url: str,
    classify_safety_fn: Callable[[str, str, str], str],
    make_tool_name_fn: Callable[[str, str], str],
    landing_html: str = "",
    landing_url: str = "",
    sample_readonly_outputs: bool = True,
) -> List[Dict[str, Any]]:
    """Crawl same-origin HTML menu/dialog pages and custom JS scripts to extract SSR tables, HTML forms & jQuery AJAX."""
    tools_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    visited_pages: Set[str] = set()
    visited_js: Set[str] = set()
    page_queue: List[str] = []
    js_queue: List[str] = []

    def enqueue_url(raw_u: str, current_url: str) -> None:
        if not raw_u or raw_u.startswith(("javascript:", "mailto:", "#")):
            return
        full = urllib.parse.urljoin(current_url or (base_url + "/"), raw_u)
        if not full.startswith(base_url):
            return
        rel = full[len(base_url) :] or "/"
        path_only = rel.split("?", 1)[0]
        if path_only.lower().endswith(".js"):
            if not any(vk in path_only.lower() for vk in VENDOR_JS_KEYWORDS) and path_only not in visited_js:
                visited_js.add(path_only)
                js_queue.append(rel)
        elif _is_safe_navigation_href(rel) and path_only not in visited_pages:
            visited_pages.add(path_only)
            page_queue.append(rel)

    def harvest_html(page_rel: str, html_txt: str, full_page_url: str) -> None:
        page_path_clean = page_rel.split("?", 1)[0]
        for t in _extract_ajax_and_widgets_from_text(html_txt, classify_safety_fn, make_tool_name_fn):
            tools_by_key.setdefault((t["protocol"], t["method"], t["path"]), t)
        ssr_tool = _extract_ssr_form_table_tool(page_path_clean, html_txt, make_tool_name_fn)
        if ssr_tool:
            tools_by_key.setdefault((ssr_tool["protocol"], ssr_tool["method"], ssr_tool["path"]), ssr_tool)
        for form_tool in _extract_html_submission_forms(page_path_clean, html_txt, make_tool_name_fn):
            tools_by_key[(form_tool["protocol"], form_tool["method"], form_tool["path"])] = form_tool
        for href in re.findall(r'(?:href|src)=["\']([^"\'#]+)["\']', html_txt, flags=re.I):
            enqueue_url(href, full_page_url)
        for view_p in _extract_safe_js_navigation_views(html_txt):
            enqueue_url(view_p, full_page_url)

    if landing_html:
        l_rel = landing_url[len(base_url) :] if landing_url.startswith(base_url) else "/"
        visited_pages.add(l_rel.split("?", 1)[0] or "/")
        harvest_html(l_rel or "/", landing_html, landing_url or (base_url + "/"))

    p_idx = 0
    j_idx = 0
    max_pages = 60
    max_js = 45
    while (p_idx < len(page_queue) and p_idx < max_pages) or (j_idx < len(js_queue) and j_idx < max_js):
        batch_end = min(len(page_queue), p_idx + 12, max_pages)
        while p_idx < batch_end:
            rel_p = page_queue[p_idx]
            p_idx += 1
            if rel_p.lower().startswith("/cdn-cgi/"):
                continue
            try:
                rp = client.get(rel_p)
                if rp.status_code != 200:
                    continue
                ct = (rp.headers.get("content-type") or "").lower()
                # If a crawled same-origin navigation link returns pure `application/json` (e.g. REST resource / JSON feed!), register it directly as a verified REST GET tool!
                if "json" in ct and "html" not in ct:
                    from .headless_cdp import _generalize_runtime_path
                    parsed_rel = urllib.parse.urlparse(rel_p)
                    norm_jp, p_params = _generalize_runtime_path(parsed_rel.path or "/")
                    if not norm_jp.lower().endswith((".json", "manifest.json", "package.json")) or "openapi" not in norm_jp.lower():
                        q_dict = dict(urllib.parse.parse_qsl(parsed_rel.query, keep_blank_values=True))
                        t_key = ("rest", "GET", norm_jp)
                        existing = tools_by_key.get(t_key)
                        props = dict((existing["input_schema"]["properties"]) if existing else {})
                        locs = dict((existing["param_locations"]) if existing else {})
                        reqs = list((existing["input_schema"]["required"]) if existing else [])
                        for pp in p_params:
                            if pp not in props:
                                props[pp] = {"type": "string", "description": f"path parameter `{pp}`"}
                                locs[pp] = "path"
                                reqs.append(pp)
                        for qk in q_dict:
                            if qk not in props:
                                props[qk] = {"type": "string", "description": f"query parameter `{qk}`"}
                                locs[qk] = "query"
                        obs_shape = None
                        try:
                            jval = rp.json()
                            if isinstance(jval, list):
                                obs_shape = [
                                    {k: type(v).__name__ for k, v in list(jval[0].items())[:15]}
                                    if (jval and isinstance(jval[0], dict))
                                    else "unknown"
                                ]
                            elif isinstance(jval, dict):
                                obs_shape = {k: type(v).__name__ for k, v in list(jval.items())[:20]}
                        except Exception:
                            pass
                        tools_by_key[t_key] = {
                            "name": make_tool_name_fn("get", norm_jp),
                            "protocol": "rest",
                            "source": "crawled_json_endpoint",
                            "method": "GET",
                            "path": norm_jp,
                            "summary": f"Discovered JSON endpoint GET {norm_jp}",
                            "safety": "read_only",
                            "read_only": True,
                            "tier": "verified",
                            "verification_status": "verified_ok",
                            "execution_support": "supported",
                            "unsupported_reason": None,
                            "request_content_type": None,
                            "param_locations": locs,
                            "input_schema": {"type": "object", "properties": props, "required": reqs},
                            "output_schema": None,
                            "observed_output_shape": obs_shape,
                        }
                    continue
                if "html" in ct and "<rss" not in rp.text[:200].lower():
                    harvest_html(rel_p, rp.text, str(rp.url))
                elif any(x in ct for x in ("rss", "xml", "atom")) or rp.text.lstrip()[:60].lower().startswith(("<?xml", "<rss")):
                    parsed_rel = urllib.parse.urlparse(rel_p)
                    norm_xp = parsed_rel.path or "/"
                    t_key = ("rest", "GET", norm_xp)
                    tools_by_key.setdefault(
                        t_key,
                        {
                            "name": make_tool_name_fn("get", norm_xp),
                            "protocol": "rest",
                            "source": "crawled_xml_feed",
                            "method": "GET",
                            "path": norm_xp,
                            "summary": f"Discovered RSS/XML feed GET {norm_xp}",
                            "safety": "read_only",
                            "read_only": True,
                            "tier": "verified",
                            "verification_status": "verified_ok",
                            "execution_support": "supported",
                            "unsupported_reason": None,
                            "request_content_type": None,
                            "param_locations": {},
                            "input_schema": {"type": "object", "properties": {}, "required": []},
                            "output_schema": None,
                            "observed_output_shape": "xml_feed",
                        },
                    )
            except Exception:
                continue

        while j_idx < len(js_queue) and j_idx < max_js:
            rel_js = js_queue[j_idx]
            j_idx += 1
            try:
                rj = client.get(rel_js)
                if rj.status_code == 200:
                    for t in _extract_ajax_and_widgets_from_text(rj.text, classify_safety_fn, make_tool_name_fn):
                        tools_by_key.setdefault((t["protocol"], t["method"], t["path"]), t)
                    for view_p in _extract_safe_js_navigation_views(rj.text):
                        enqueue_url(view_p, base_url + "/")
            except Exception:
                continue

    out_tools = list(tools_by_key.values())

    # Safely sample zero-required-arg confirmed read_only JSON AJAX tools
    if sample_readonly_outputs:
        for t in out_tools:
            if (
                t["protocol"] == "rest"
                and t["safety"] == "read_only"
                and not (t["input_schema"].get("required") or [])
                and "{" not in t["path"]
            ):
                try:
                    if t["method"] == "GET":
                        rs = client.get(t["path"])
                    elif t["source"] == "jquery_ajax" and not (t["input_schema"].get("properties") or {}):
                        rs = client.post(t["path"])
                    else:
                        continue
                    if 200 <= rs.status_code < 300 and "json" in (rs.headers.get("content-type") or "").lower():
                        t["verification_status"] = "verified_ok"
                        t["tier"] = "verified"
                        val = rs.json()
                        t["observed_output_shape"] = {k: type(v).__name__ for k, v in list(val.items())[:20]} if isinstance(val, dict) else type(val).__name__
                except Exception:
                    continue

    return out_tools


# ============================================================================
# 4. FEDERATED SSO SUB-SYSTEM DISCOVERY & AUTO TICKET RENEWAL
# ============================================================================

def _is_internal_or_sso_target(parent_host: str, target_url: str) -> bool:
    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "").lower()
    if not host or host == parent_host.lower():
        return False
    if any(host == pub or host.endswith("." + pub) for pub in PUBLIC_BOOKMARK_DOMAINS):
        return False

    query_low = (parsed.query or "").lower()
    if any(k in query_low for k in ("ticket=", "token=", "sso", "code=", "auth=")):
        return True

    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        pass

    parent_parts = parent_host.lower().split(".")
    host_parts = host.split(".")
    if len(parent_parts) >= 2 and len(host_parts) >= 2 and parent_parts[-2:] == host_parts[-2:]:
        return True
    return "." not in host


def _derive_child_site_slug(target_url: str, used_slugs: Set[str]) -> str:
    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "subsite").lower()
    try:
        ipaddress.ip_address(host)
        base_slug = f"sso_{host.replace('.', '_')}"
    except ValueError:
        base_slug = re.sub(r"[^a-z0-9_]+", "_", host.split(".")[0]).strip("_") or "subsite"
    slug = base_slug
    idx = 2
    while slug in used_slugs:
        slug = f"{base_slug}_{idx}"
        idx += 1
    used_slugs.add(slug)
    return slug


def discover_federated_sso_targets(
    client: httpx.Client,
    parent_base_url: str,
    landing_html: str = "",
) -> List[Dict[str, str]]:
    """Discover federated sub-systems connected via portal SSO portlets or 302 SSO jump controllers."""
    parent_host = urllib.parse.urlparse(parent_base_url).hostname or ""
    candidates: List[Tuple[str, str]] = []  # (title, entry_path)
    seen_paths: Set[str] = set()

    def add_candidate(title: str, raw_link: str) -> None:
        if not raw_link:
            return
        if raw_link.startswith(("http://", "https://")):
            if not raw_link.startswith(parent_base_url):
                return
            rel = raw_link[len(parent_base_url) :]
        else:
            rel = raw_link if raw_link.startswith("/") else "/" + raw_link
        if rel not in seen_paths:
            seen_paths.add(rel)
            candidates.append((title or "SSO Sub-System", rel))

    # 1. Generic HTML SSO jump links
    if landing_html:
        for href, label in re.findall(
            r'<a[^>]+href=["\']([^"\']*(?:thirdpartyController|ssoLogin|/sso/|linkConnect)[^"\']*)["\'][^>]*>(.*?)</a>',
            landing_html,
            flags=re.I | re.S,
        ):
            add_candidate(_clean_cell_text(label), href)

    # 2. Seeyon VPortal dynamic spaces & `thirdSSOSection` / `linkSystem` portlets
    try:
        r_main = client.get("/seeyon/main.do?method=main")
        if r_main.status_code == 200 and "vPortal.portalNavList" in r_main.text:
            m_nav = re.search(r"vPortal\.portalNavList\s*=\s*(\[.*?\]);", r_main.text, flags=re.S)
            navs = json.loads(m_nav.group(1)) if m_nav else []
            for nav in navs:
                if nav.get("navType") != "space" or not nav.get("url"):
                    continue
                space_id = str(nav.get("id") or "")
                space_path = str(nav.get("url") or "")
                r_sp = client.post(
                    "/seeyon/ajax.do?method=ajaxAction&managerName=portalManager",
                    data={
                        "managerMethod": "getSpaceMenusAndSummaryForPortal",
                        "arguments": json.dumps([{"spaceId": space_id, "spacePath": space_path, "spaceType": "5"}]),
                    },
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
                if r_sp.status_code != 200:
                    continue
                sp_list = r_sp.json()
                for sp_obj in sp_list if isinstance(sp_list, list) else []:
                    owner_id = str(sp_obj.get("ownerId") or "")
                    sp_type = str(sp_obj.get("spaceType") or "personal_custom")
                    portlets = sp_obj.get("portlets") or {}
                    for col_items in portlets.values() if isinstance(portlets, dict) else []:
                        for panel in col_items if isinstance(col_items, list) else []:
                            entity_id = str(panel.get("id") or "")
                            for sec in panel.get("sections") or []:
                                sbd = str(sec.get("sbd") or "")
                                if "sso" not in sbd.lower() and "link" not in sbd.lower():
                                    continue
                                proj_arg = [
                                    {
                                        "sectionBeanId": sbd,
                                        "entityId": entity_id,
                                        "ordinal": str(sec.get("ordinal") or "0"),
                                        "spaceType": sp_type,
                                        "spaceId": space_id,
                                        "ownerId": owner_id,
                                        "x": str(panel.get("x") or "0"),
                                        "y": str(panel.get("y") or "0"),
                                        "width": "10",
                                    }
                                ]
                                r_proj = client.post(
                                    "/seeyon/ajax.do?method=ajaxAction&managerName=sectionManager",
                                    data={"managerMethod": "doProjection", "arguments": json.dumps(proj_arg)},
                                    headers={"X-Requested-With": "XMLHttpRequest"},
                                )
                                if r_proj.status_code == 200:
                                    items = ((r_proj.json() or {}).get("Data") or {}).get("items") or []
                                    for it in items:
                                        lnk = str(it.get("link") or "")
                                        if lnk and not lnk.startswith("/seeyon") and lnk.startswith("/"):
                                            lnk = "/seeyon" + lnk
                                        add_candidate(str(it.get("name") or it.get("title") or "SSO"), lnk)
    except Exception:
        pass

    # 3. Probe each candidate entry with `follow_redirects=False` to detect cross-origin SSO 302 targets
    targets: List[Dict[str, str]] = []
    seen_origins: Set[str] = set()
    used_slugs: Set[str] = set()

    for title, entry_path in candidates:
        try:
            r_jump = client.get(entry_path, follow_redirects=False)
            if r_jump.status_code not in (301, 302, 303, 307, 308):
                continue
            loc = r_jump.headers.get("location") or ""
            if not loc:
                continue
            full_target = urllib.parse.urljoin(parent_base_url + "/", loc)
            if not _is_internal_or_sso_target(parent_host, full_target):
                continue
            parsed = urllib.parse.urlparse(full_target)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            if origin in seen_origins:
                continue
            seen_origins.add(origin)
            child_slug = _derive_child_site_slug(full_target, used_slugs)
            targets.append(
                {
                    "site": child_slug,
                    "title": title,
                    "base_url": origin,
                    "sso_entry_path": entry_path,
                    "initial_sso_url": full_target,
                }
            )
        except Exception:
            continue

    return targets


def refresh_federated_sso_cookies(
    spec: Dict[str, Any],
    specs_dir: Path,
    session_dir: Path,
) -> bool:
    """Re-mint a fresh SSO ticket from `parent_site` and update `.sessions/<site>_cookies_jar.json`."""
    auth = spec.get("auth") or {}
    if auth.get("type") != "federated_sso_302":
        return False
    parent_site = auth.get("parent_site")
    sso_entry_path = auth.get("sso_entry_path")
    if not parent_site or not sso_entry_path:
        return False

    parent_idx_path = specs_dir / str(parent_site) / "_index.json"
    parent_base_url = auth.get("parent_base_url")
    parent_verify: bool | ssl.SSLContext = True
    if parent_idx_path.exists():
        p_idx = json.loads(parent_idx_path.read_text(encoding="utf-8"))
        parent_base_url = parent_base_url or p_idx.get("base_url")
        if p_idx.get("ca_bundle"):
            pca = Path(str(p_idx["ca_bundle"]))
            parent_verify = ssl.create_default_context(capath=str(pca)) if pca.is_dir() else ssl.create_default_context(cafile=str(pca))
        else:
            parent_verify = bool(p_idx.get("verify_ssl", True))
    if not parent_base_url:
        return False

    parent_jar, _ = load_client_cookies(str(parent_site), session_dir)
    with httpx.Client(base_url=str(parent_base_url), cookies=parent_jar, verify=parent_verify, follow_redirects=False, timeout=15.0) as p_client:
        r302 = p_client.get(str(sso_entry_path))
        if r302.status_code not in (301, 302, 303, 307, 308):
            return False
        sso_url = r302.headers.get("location") or ""
        if not sso_url:
            return False
        full_sso_url = urllib.parse.urljoin(str(parent_base_url) + "/", sso_url)

    child_verify: bool | ssl.SSLContext = bool(spec.get("verify_ssl", True))
    if spec.get("ca_bundle"):
        cca = Path(str(spec["ca_bundle"]))
        child_verify = ssl.create_default_context(capath=str(cca)) if cca.is_dir() else ssl.create_default_context(cafile=str(cca))

    desktop_ua = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }
    with httpx.Client(verify=child_verify, follow_redirects=True, timeout=15.0, headers=desktop_ua) as c_client:
        r_child = c_client.get(full_sso_url)
        if r_child.status_code == 200 and len(c_client.cookies.jar) > 0:
            save_client_cookies(spec["site"], c_client.cookies, session_dir)
            return True
    return False
